// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package gatewaystate owns the gateway's own durable state directory,
// gateway.state_directory (gateway-config/v2). It holds the mark of the clock
// the gateway's message envelopes are signed from, independent of evidence
// forwarding, the posture store of runtime-posture/v1, and the
// retained-critical store of gateway-api/v2 Site Health. It confers no
// authority, and any further state kept here needs its own contract and
// reason.
package gatewaystate

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/ori-platform/ori-gateway/internal/evidence/durable"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
)

const (
	markerName = ".ori-gateway-state-v1"
	markerBody = "ori-gateway state directory v1\n"
	lockName   = ".ori-gateway-state.lock"
	markName   = ".ori-signed-at-messages"
	// postureName is the posture store (gateway-config/v2 The posture store).
	postureName = ".ori-runtime-posture-v1"
	// retainedCriticalName is the retained-critical store (gateway-config/v2
	// The retained-critical store), bounded as the posture store is.
	retainedCriticalName = ".ori-retained-critical-v1"
	// lanPairingName is the LAN pairing store: lan-app-api/v1's durable
	// wrong-code counts and single redemptions, whose layout is the
	// lanpair package's (gateway-config/v3 gateway.state_directory).
	lanPairingName = ".ori-lan-pairing-v1"
	// PostureMaxBytes is the longest posture store: a longer one is
	// unavailable, decided by reading at most one byte more, and a write that
	// would make it longer fails.
	PostureMaxBytes = 16777216
	// markMaxBytes is the longest mark: a longer file is corrupt, decided by
	// reading at most one byte more.
	markMaxBytes = 64
)

// Open prepares the state directory at the clean form of dir under
// PrivateDirectory's rules. It must carry the state marker, or be empty but
// for the lock and staged marker files, as `install -d` or an interrupted
// adoption leaves it, and is then adopted by writing the marker. Anything
// else is refused, so the gateway never adopts a directory that is not its
// own.
func Open(dir string) (string, error) {
	dir, err := PrivateDirectory(dir, "gateway state directory")
	if err != nil {
		return "", err
	}
	if err := ensureMarker(dir); err != nil {
		return "", err
	}
	return dir, nil
}

// PrivateDirectory applies rule 2 of the state directory's start
// requirements (gateway-config/v2) to the clean form of dir, which label
// names in a refusal: it is created private (0700) when it does not exist,
// under parents granting no more than 0700; otherwise it must be a directory,
// not a symlink, owned by this process's user, with no group or other access.
// The path to it is then synced (SyncAncestors), so its own entry is
// durable. It returns the clean path.
func PrivateDirectory(dir, label string) (string, error) {
	dir = filepath.Clean(strings.TrimSpace(dir))
	if dir == "." || dir == "" || !filepath.IsAbs(dir) {
		return "", fmt.Errorf("%s must be an absolute path", label)
	}
	info, err := os.Lstat(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
			return "", fmt.Errorf("create %s parent directory: %w", label, err)
		}
		if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return "", fmt.Errorf("create %s: %w", label, err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return "", fmt.Errorf("protect %s: %w", label, err)
		}
		info, err = os.Lstat(dir)
		if err != nil {
			return "", fmt.Errorf("inspect %s: %w", label, err)
		}
	case err != nil:
		return "", fmt.Errorf("inspect %s: %w", label, err)
	}
	if info.Mode()&fs.ModeSymlink != 0 || !info.IsDir() {
		return "", fmt.Errorf("%s must be a directory, not a symlink or file", label)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s must not be accessible by group or other users", label)
	}
	if !OwnedByGateway(info) {
		return "", fmt.Errorf("%s must be owned by the user the gateway runs as", label)
	}
	if err := SyncAncestors(dir, label); err != nil {
		return "", err
	}
	return dir, nil
}

// OwnedByGateway reports whether info, read without following a link, is
// owned by the user the gateway runs as. Where the platform reports no owner,
// it is taken as the gateway's. Every private directory the gateway opens is
// held to it, the evidence queues included.
func OwnedByGateway(info os.FileInfo) bool {
	owner, ok := fileOwner(info)
	return !ok || owner == geteuid()
}

// SyncAncestors makes the path to dir durable, on every open: each level's
// entry is in its parent, so the parent is synced, and the climb goes on
// while that parent, judged on the path as written (never resolved), is a
// real directory owned by the gateway's user, the only kind of directory the
// gateway could have created. A link or a directory of another owner ends it
// after its own sync; a mount root, judged against the parent resolved, ends
// it before its parent, which holds no entry of it; so does the root. Nothing is recorded: a start refused or
// interrupted after creating levels has them synced by the next one. dir must
// be absolute and clean; label names it in an error. Every private directory
// the gateway opens takes this climb, the evidence queues included.
func SyncAncestors(dir, label string) error {
	for level := dir; ; {
		parent := filepath.Dir(level)
		if parent == level {
			return nil
		}
		// A mount root is never a level mkdir made, and its entry is not in
		// the filesystem below it: the climb ends there, before its parent.
		if mounted, err := MountRoot(level, parent); err != nil {
			return fmt.Errorf("inspect %s ancestor directory: %w", label, err)
		} else if mounted {
			return nil
		}
		if err := syncParent(parent); err != nil {
			return fmt.Errorf("sync %s ancestor directory: %w", label, err)
		}
		info, err := os.Lstat(parent)
		if err != nil {
			return fmt.Errorf("inspect %s ancestor directory: %w", label, err)
		}
		if owner, ok := fileOwner(info); !ok || owner != geteuid() || info.Mode()&fs.ModeSymlink != 0 {
			return nil
		}
		level = parent
	}
}

// MountRoot reports whether level is on another filesystem than the directory
// that holds it, parent resolved. Where
// the filesystem cannot be read (no Stat_t), nothing is a mount root, so the
// parent is still synced.
func MountRoot(level, parent string) (bool, error) {
	below, err := os.Lstat(level)
	if err != nil {
		return false, err
	}
	// The parent as the kernel resolves it holds level's entry: through a
	// link, its target.
	above, err := os.Stat(parent)
	if err != nil {
		return false, err
	}
	here, okHere := fileDevice(below)
	there, okThere := fileDevice(above)
	return okHere && okThere && here != there, nil
}

func ensureMarker(dir string) error {
	path := filepath.Join(dir, markerName)
	info, err := os.Lstat(path)
	switch {
	case err == nil:
		// Only a regular file is read, and no more of it than a marker
		// holds, so a link, a FIFO or a device never stalls the start.
		if !info.Mode().IsRegular() {
			return fmt.Errorf("gateway state directory marker is corrupt: not a regular file")
		}
		body, err := readAtMost(path, len(markerBody)+1)
		if err != nil {
			return fmt.Errorf("read gateway state directory marker: %w", err)
		}
		if body != markerBody {
			return fmt.Errorf("gateway state directory marker is corrupt")
		}
		return nil
	case !errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("read gateway state directory marker: %w", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read gateway state directory: %w", err)
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !adoptionLeftover(entry.Name()) {
			return fmt.Errorf("gateway state directory is not empty and is not a gateway state directory")
		}
	}
	if err := writeAtomically(dir, markerName, markerBody); err != nil {
		return fmt.Errorf("write gateway state directory marker: %w", err)
	}
	return nil
}

// readAtMost reads up to limit bytes of the file at path, refusing to follow
// a link.
func readAtMost(path string, limit int) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, int64(limit)))
	return string(body), err
}

// geteuid is the user the gateway runs as; a test stands in another.
var geteuid = os.Geteuid

// syncParent syncs one directory on the path to a private directory, and
// fileDevice reads the filesystem a directory is on; tests replace them.
var (
	syncParent = durable.SyncDirectory
	fileDevice = fileDeviceOf
)

// commitHook, when set by a test, runs before a staged file is renamed into
// place; an error stands for a write interrupted there.
var commitHook func(name string) error

// adoptionLeftover reports whether name is one an interrupted adoption may
// leave behind, as a regular file: the lock file, or a staged marker file.
func adoptionLeftover(name string) bool {
	return name == lockName || (strings.HasPrefix(name, markerName+".") && len(name) > len(markerName)+1)
}

// writeAtomically replaces dir/name with body through a staged file in dir,
// so an interrupted write leaves the old file or the new one, never part of
// one, and the rename is durable before it returns.
func writeAtomically(dir, name, body string) error {
	tmp, err := os.CreateTemp(dir, name+".*")
	if err != nil {
		return fmt.Errorf("stage: %w", err)
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		_ = tmp.Close()
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("protect: %w", err)
	}
	if _, err := tmp.WriteString(body); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close: %w", err)
	}
	if commitHook != nil {
		if err := commitHook(name); err != nil {
			return err
		}
	}
	if err := os.Rename(tmpName, filepath.Join(dir, name)); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	committed = true
	if err := durable.SyncDirectory(dir); err != nil {
		return fmt.Errorf("sync directory: %w", err)
	}
	return nil
}

// Owner is the gateway's exclusive hold on its state directory for the life
// of a run. It holds an OS lock on the directory, released by the OS if the
// process dies, so two gateways never share one signing clock; the mark it
// reads is the run's only one. Close releases the lock; it is called once
// every signer has stopped.
type Owner struct {
	dir  string
	lock *os.File
	mark *Mark
}

// Acquire opens the state directory, then takes its exclusive lock, then reads
// the signing clock's mark: the marker is in place before the lock file is
// created, and the mark is read only under the lock. A corrupt or unreadable
// mark refuses the start.
func Acquire(dir string) (*Owner, error) {
	owner, err := AcquireUnsigned(dir)
	if err != nil {
		return nil, err
	}
	mark, err := readMark(owner.dir)
	if err != nil {
		_ = owner.Close()
		return nil, err
	}
	owner.mark = mark
	return owner, nil
}

// AcquireUnsigned opens the state directory and takes its exclusive lock,
// as Acquire does, for a gateway that signs nothing: it never reads the
// signing clock's mark, whose rules bind only with authentication enabled
// (gateway-config/v2 gateway.state_directory), so an unusable mark never
// refuses a start that does not use it. Mark returns nil.
func AcquireUnsigned(dir string) (*Owner, error) {
	dir, err := Open(dir)
	if err != nil {
		return nil, err
	}
	lock, err := LockDirectory(dir, lockName, "gateway state")
	if err != nil {
		return nil, err
	}
	return &Owner{dir: dir, lock: lock}, nil
}

// Mark is the run's durable signing-clock mark.
func (o *Owner) Mark() *Mark { return o.mark }

// Close releases the exclusive lock. The caller has stopped every signer.
func (o *Owner) Close() error {
	if o == nil || o.lock == nil {
		return nil
	}
	err := o.lock.Close()
	o.lock = nil
	return err
}

// Mark is the persisted mark of the gateway's message signing clock, the file
// .ori-signed-at-messages. It satisfies mqttauth.DurableMark.
type Mark struct {
	dir   string
	found int64
	has   bool

	mu sync.Mutex
	// persisted is the highest mark this run wrote, -1 before its first.
	persisted int64
}

func readMark(dir string) (*Mark, error) {
	m := &Mark{dir: dir, persisted: -1}
	path := filepath.Join(dir, markName)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read gateway signing clock mark: %w", err)
	}
	if info.Mode()&fs.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("gateway signing clock mark is corrupt: not a regular file")
	}
	body, err := readAtMost(path, markMaxBytes+1)
	if err != nil {
		return nil, fmt.Errorf("read gateway signing clock mark: %w", err)
	}
	if len(body) > markMaxBytes {
		return nil, fmt.Errorf("gateway signing clock mark is corrupt: longer than %d bytes", markMaxBytes)
	}
	value, ok := parseMark(body)
	if !ok {
		return nil, fmt.Errorf("gateway signing clock mark is corrupt")
	}
	// Nothing counts as persisted by this run until it writes, so the start's
	// first write is never skipped: it proves the directory writable.
	m.found, m.has = value, true
	return m, nil
}

// parseMark reads a mark of at most markMaxBytes: a non-negative decimal number of milliseconds,
// possibly with leading zeros, a leading '+' and surrounding Unicode
// White_Space, below mqttauth.SigningCeiling.
func parseMark(body string) (int64, bool) {
	digits := strings.TrimPrefix(strings.TrimSpace(body), "+")
	if digits == "" || strings.Trim(digits, "0123456789") != "" {
		return 0, false
	}
	value, err := strconv.ParseInt(digits, 10, 64)
	if err != nil || value >= mqttauth.SigningCeiling {
		return 0, false
	}
	return value, true
}

// Found is the mark read at the start, if there was one.
func (m *Mark) Found() (int64, bool) { return m.found, m.has }

// Persist durably writes mark, unless a mark at or above it is already
// persisted, so the persisted mark never falls. A mark at or above the
// ceiling is refused.
func (m *Mark) Persist(mark int64) error {
	if mark < 0 || mark >= mqttauth.SigningCeiling {
		return fmt.Errorf("gateway signing clock mark %d is outside its range", mark)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if mark <= m.persisted {
		return nil
	}
	if err := writeAtomically(m.dir, markName, strconv.FormatInt(mark, 10)+"\n"); err != nil {
		return fmt.Errorf("persist gateway signing clock mark: %w", err)
	}
	m.persisted = mark
	return nil
}

// PostureStore is the posture store file in the state directory. It is
// read and written only under the run's exclusive lock, by one caller at a
// time; its encoding is the posture package's.
type PostureStore struct{ dir string }

// PostureStore returns the run's posture store.
func (o *Owner) PostureStore() *PostureStore { return &PostureStore{dir: o.dir} }

// Read returns the store's bytes, or nil when it does not exist. It never
// follows a symbolic link and reads at most one byte past the bound: a store
// that is not a regular file, is longer than the bound or cannot be read is
// an error, and the store is then unavailable.
func (s *PostureStore) Read() ([]byte, error) {
	return readStore(s.dir, postureName, "posture store")
}

// Write durably replaces the store with data through a staged file in the
// state directory, renamed over it, the directory then synced.
func (s *PostureStore) Write(data []byte) error {
	return writeStore(s.dir, postureName, "posture store", data)
}

// RetainedCriticalStore is the retained-critical store file in the state
// directory (gateway-config/v2 The retained-critical store). It is read and
// written under the posture store's storage rules, with its own file and
// staged files, only under the run's exclusive lock and by one caller at a
// time; its encoding is the site package's.
type RetainedCriticalStore struct{ dir string }

// RetainedCriticalStore returns the run's retained-critical store.
func (o *Owner) RetainedCriticalStore() *RetainedCriticalStore {
	return &RetainedCriticalStore{dir: o.dir}
}

// Read returns the store's bytes, or nil when it does not exist, under the
// rules PostureStore.Read follows.
func (s *RetainedCriticalStore) Read() ([]byte, error) {
	return readStore(s.dir, retainedCriticalName, "retained-critical store")
}

// Write durably replaces the store with data, as PostureStore.Write does.
func (s *RetainedCriticalStore) Write(data []byte) error {
	return writeStore(s.dir, retainedCriticalName, "retained-critical store", data)
}

// LanPairingStore is the LAN pairing store file in the state directory. It is
// read and written under the posture store's storage rules, with its own file
// and staged files, only under the run's exclusive lock and by one caller at
// a time; its encoding is the lanpair package's.
type LanPairingStore struct{ dir string }

// LanPairingStore returns the run's LAN pairing store.
func (o *Owner) LanPairingStore() *LanPairingStore { return &LanPairingStore{dir: o.dir} }

// Read returns the store's bytes, or nil when it does not exist, under the
// rules PostureStore.Read follows.
func (s *LanPairingStore) Read() ([]byte, error) {
	return readStore(s.dir, lanPairingName, "LAN pairing store")
}

// Write durably replaces the store with data, as PostureStore.Write does.
func (s *LanPairingStore) Write(data []byte) error {
	return writeStore(s.dir, lanPairingName, "LAN pairing store", data)
}

// lanReplyOutboxName is the LAN reply outbox's directory in the state
// directory.
const lanReplyOutboxName = "lan-reply-outbox"

// LanReplyOutboxDirectory opens the run's LAN reply outbox directory in the
// state directory, under rule 2 of the start requirements, as
// PrivateDirectory does, and returns its path. The outbox's files are the
// lanrelay package's; they are written only under the run's exclusive lock.
func (o *Owner) LanReplyOutboxDirectory() (string, error) {
	return PrivateDirectory(filepath.Join(o.dir, lanReplyOutboxName), "LAN reply outbox")
}

// readStore reads a store file under the posture store's storage rules: never
// through a symbolic link, only a regular file, and at most one byte past the
// bound. A store that does not exist reads as nil.
func readStore(dir, name, label string) ([]byte, error) {
	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", label, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", label)
	}
	body, err := readAtMost(path, PostureMaxBytes+1)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", label, err)
	}
	if len(body) > PostureMaxBytes {
		return nil, fmt.Errorf("%s is longer than %d bytes", label, PostureMaxBytes)
	}
	return []byte(body), nil
}

// writeStore durably replaces a store file through a staged file in the
// state directory, renamed over it, the directory then synced. A write that
// would make the store longer than the bound fails.
func writeStore(dir, name, label string, data []byte) error {
	if len(data) > PostureMaxBytes {
		return fmt.Errorf("%s write of %d bytes is over %d", label, len(data), PostureMaxBytes)
	}
	if err := writeAtomically(dir, name, string(data)); err != nil {
		return fmt.Errorf("write %s: %w", label, err)
	}
	return nil
}
