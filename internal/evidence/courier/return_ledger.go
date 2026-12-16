// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/ori-platform/ori-gateway/internal/evidence/durable"
)

// The staged-digest ledger keeps, per device and for the life of the
// identity, the digest of every authority artifact the gateway has staged,
// including those the return queue has since retired on the runtime's
// acknowledgement (evidence-transport/v2, Staging is idempotent by digest).
//
// Each device has one append-only file in the return queue directory, named
// for the SHA-256 of its device_id, of fixed-width records: one artifact-type
// byte, then the artifact's 32-byte SHA-256 digest. Nothing is ever removed
// from it, so it grows by one record for each distinct authority artifact the
// authority returns to the device.
//
// Custody acknowledgements are gateway-issued, not authority artifacts, and
// are never recorded: a re-admitted artifact may need its acknowledgement
// again.
//
// An evidence disposition is recorded under the third type byte. A gateway
// built before dispositions were carried knows only the first two and refuses
// to open a ledger holding the third.
const (
	stagedLedgerPrefix = ".ori-evidence-staged-"
	stagedRecordSize   = 1 + sha256.Size

	stagedReceipt      byte = 1
	stagedConfirmation byte = 2
	stagedDisposition  byte = 3
)

type stagedKey struct {
	kind   byte
	digest [sha256.Size]byte
}

type stagedFile struct {
	keys map[stagedKey]struct{}
	// size is the length of the file's whole records: a write always starts
	// here, so one that failed part-way is overwritten by the next.
	size int64
}

type stagedLedger struct {
	mu    sync.Mutex
	dir   string
	files map[string]*stagedFile
}

func stagedKind(kind ArtifactType) (byte, bool) {
	switch kind {
	case artifactDeliveryReceipt:
		return stagedReceipt, true
	case artifactEpochConfirmation:
		return stagedConfirmation, true
	case artifactEvidenceDisposition:
		return stagedDisposition, true
	default:
		return 0, false
	}
}

func stagedLedgerName(device string) string {
	sum := sha256.Sum256([]byte(device))
	return stagedLedgerPrefix + hex.EncodeToString(sum[:])
}

func newStagedKey(kind byte, payload []byte) stagedKey {
	return stagedKey{kind: kind, digest: sha256.Sum256(payload)}
}

// stagedRecordType reports whether kind is a ledger record type.
func stagedRecordType(kind byte) bool {
	return kind == stagedReceipt || kind == stagedConfirmation || kind == stagedDisposition
}

// openStagedLedger reads every ledger file in dir. A torn final record, left
// by a write that never returned, short or with a zero type byte, is dropped;
// anything else that is not a private regular file of whole records with a
// known type fails the open, as a corrupt queue record does.
func openStagedLedger(dir string) (*stagedLedger, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("evidence: read staged-digest ledger: %w", err)
	}
	l := &stagedLedger{dir: dir, files: make(map[string]*stagedFile)}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, stagedLedgerPrefix) {
			continue
		}
		suffix := strings.TrimPrefix(name, stagedLedgerPrefix)
		if decoded, err := hex.DecodeString(suffix); err != nil || len(decoded) != sha256.Size || hex.EncodeToString(decoded) != suffix {
			return nil, fmt.Errorf("evidence: unexpected staged-digest ledger name")
		}
		info, err := entry.Info()
		if err != nil {
			return nil, fmt.Errorf("evidence: inspect staged-digest ledger: %w", err)
		}
		if info.Mode()&fs.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("evidence: staged-digest ledger must be a regular file")
		}
		if info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("evidence: staged-digest ledger permissions are not private")
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("evidence: read staged-digest ledger: %w", err)
		}
		whole := len(raw) - len(raw)%stagedRecordSize
		// A final record whose type byte is zero is torn too. Each record
		// is synced before the next is appended past the file's end, so only
		// the last can be part written, and a part that never reached the
		// disk reads as zeros: a torn record holds its own bytes or zeros,
		// its type a known one or zero, never another. That holds on a file
		// system that never shows a crashed write's stale blocks (ext4's
		// default data=ordered, XFS, btrfs); ext4 data=writeback can, and a
		// type torn there refuses the open. A zero type before the last, or
		// any other unknown type, still fails the open.
		if whole > 0 && raw[whole-stagedRecordSize] == 0 {
			whole -= stagedRecordSize
		}
		file := &stagedFile{keys: make(map[stagedKey]struct{}, whole/stagedRecordSize), size: int64(whole)}
		for offset := 0; offset < whole; offset += stagedRecordSize {
			record := raw[offset : offset+stagedRecordSize]
			if !stagedRecordType(record[0]) {
				return nil, fmt.Errorf("evidence: staged-digest ledger record has an unknown type")
			}
			var key stagedKey
			key.kind = record[0]
			copy(key.digest[:], record[1:])
			file.keys[key] = struct{}{}
		}
		l.files[name] = file
	}
	return l, nil
}

// has reports whether device's ledger holds key.
func (l *stagedLedger) has(device string, key stagedKey) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	file := l.files[stagedLedgerName(device)]
	if file == nil {
		return false
	}
	_, ok := file.keys[key]
	return ok
}

// record makes key durable in device's ledger, once: it returns nil only when
// a later process start reads key back.
func (l *stagedLedger) record(device string, key stagedKey) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	name := stagedLedgerName(device)
	file := l.files[name]
	if file != nil {
		if _, ok := file.keys[key]; ok {
			return nil
		}
	}
	f, err := os.OpenFile(filepath.Join(l.dir, name), os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("evidence: open staged-digest ledger: %w", err)
	}
	defer f.Close()
	var size int64
	if file != nil {
		size = file.size
	}
	record := make([]byte, 0, stagedRecordSize)
	record = append(record, key.kind)
	record = append(record, key.digest[:]...)
	// Written at the end of the whole records, so a whole record replaces
	// any torn one an earlier write left.
	if _, err := f.WriteAt(record, size); err != nil {
		return fmt.Errorf("evidence: write staged-digest ledger: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("evidence: sync staged-digest ledger: %w", err)
	}
	if file == nil {
		// The file's directory entry is new to this process: made durable
		// before the first record is reported, and again after a failed
		// attempt, since nothing records that an earlier one succeeded.
		if err := durable.SyncDirectory(l.dir); err != nil {
			return fmt.Errorf("evidence: persist staged-digest ledger: %w", err)
		}
		file = &stagedFile{keys: make(map[stagedKey]struct{})}
		l.files[name] = file
	}
	file.keys[key] = struct{}{}
	file.size = size + stagedRecordSize
	return nil
}
