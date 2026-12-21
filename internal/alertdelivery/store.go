// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package alertdelivery

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ori-platform/ori-gateway/internal/evidence/durable"
	"github.com/ori-platform/ori-gateway/internal/gatewaystate"
	"github.com/ori-platform/ori-gateway/internal/viewlock"
)

const (
	// lockName is the store's lock file: the directory is held exclusively
	// for the run (gateway-config/v2 alert_delivery Start requirements).
	lockName = ".ori-alert-delivery.lock"
	// recordSuffix ends a committed record's file, named by the lowercase
	// hexadecimal SHA-256 of its exact bytes.
	recordSuffix = ".record"
	// holdSuffix ends a held record's hold file, beside its record.
	holdSuffix = ".hold"
	// stagedPrefix begins a staged file not yet committed (a record, hold,
	// rejected record or counters); one found when a store is read is
	// removed, since nothing relied on it.
	stagedPrefix = ".staged-"
	// probeName is the file a read and a write of the store are proved on.
	probeName = ".probe"
	// maxRecordBytes bounds what is read of one file: a record is at most
	// its topic's maximum.
	maxRecordBytes = 4096
)

// Store states for site health (gateway-api/v2 Alert-delivery custody).
const (
	StateAvailable   = "available"
	StateUnavailable = "unavailable"
	StateDisabled    = "disabled"
)

// errStore marks a store that cannot be read or written.
var errStore = errors.New("alertdelivery: custody store unavailable")

type held struct {
	device    string
	committed time.Time
	// hold is the record's bounded hold, nil until the receiver first holds
	// it back (alert-delivery-transport/v1 *Response*).
	hold *holdState
	// rejectingSeq, when not zero, is the rejected file a move cut short was
	// writing: the record's file is then named rejectingName(digest, seq).
	rejectingSeq int64
}

// holdState is a record's hold as its hold file records it: the wall-clock
// instant of the first held-back answer, the latest instant recorded at one,
// and that latest answer's reason.
type holdState struct {
	firstMS, lastMS int64
	reason          string
	// seen is the monotonic reading taken when lastMS was recorded or read,
	// so that within a run real elapsed time counts even while the wall
	// clock reads earlier than lastMS.
	seen time.Time
}

// Store is the gateway's durable custody queue: each record's exact bytes in
// a file of their own, bounded per device. It never removes a record: only
// the forwarding hop's contract retires one.
type Store struct {
	dir       string
	maxRecord int
	now       func() time.Time
	lock      *os.File

	// available is written under mu and read without it, so a reader such as
	// the heartbeat never waits on a commit's write.
	available atomic.Bool

	// syncDir syncs the queue directory; tests replace it.
	syncDir func(string) error
	// mono is the monotonic clock a hold's elapsed time also counts;
	// tests replace it.
	mono func() time.Time

	// mu publishes the view site health reads at every unlock, so site
	// health never waits on a write a section holds mu across.
	mu        viewlock.Mutex[storeView]
	held      map[string]held
	perDevice map[string]int

	// The rejected store, under mu; rejAvailable is read without it.
	rejDir       string
	rejAvailable atomic.Bool
	counters     counters
	rejIndex     map[string][]rejectedEntry
}

// Open opens the queue directory under rule 2 of the state directory's start
// requirements and holds it exclusively for the run; a refusal of either
// refuses the start. The records it holds are then read: a store that cannot
// be read opens unavailable, and every record that reaches it is
// store_unavailable until a read and a write of it succeed.
func Open(dir string, maxRecordsPerDevice int, now func() time.Time) (*Store, error) {
	if maxRecordsPerDevice < 1 {
		return nil, fmt.Errorf("alertdelivery: max_records_per_device must be positive")
	}
	if now == nil {
		now = time.Now
	}
	dir, err := gatewaystate.PrivateDirectory(dir, "alert-delivery queue directory")
	if err != nil {
		return nil, err
	}
	lock, err := gatewaystate.LockDirectory(dir, lockName, "alert-delivery queue")
	if err != nil {
		return nil, err
	}
	rejDir, err := gatewaystate.PrivateDirectory(filepath.Join(dir, rejectedDirName), "alert-delivery rejected store")
	if err != nil {
		_ = lock.Close()
		return nil, err
	}
	s := &Store{dir: dir, maxRecord: maxRecordsPerDevice, now: now, lock: lock, syncDir: durable.SyncDirectory, mono: time.Now, rejDir: rejDir}
	s.mu.Init(s.viewLocked)
	s.mu.Lock()
	// The rejected store is read first: custody needs it to finish or undo
	// a move cut short.
	s.rejAvailable.Store(s.openRejectedLocked() == nil)
	s.available.Store(s.reloadLocked() == nil)
	s.mu.Unlock()
	return s, nil
}

// Close releases the directory. Every commit has returned.
func (s *Store) Close() error {
	if s == nil || s.lock == nil {
		return nil
	}
	err := s.lock.Close()
	s.lock = nil
	return err
}

// reloadLocked reads every record the directory holds, after a probe write
// and read succeed, and syncs the directory before holding any: it is the
// read and the write that make the store available. A record whose bytes do not match their name, or that is not a
// record, leaves the store unavailable: the gateway never forgets a record it
// acknowledged, and never treats bytes it cannot account for as one.
func (s *Store) reloadLocked() error {
	if err := s.probe(); err != nil {
		return err
	}
	// A rejected store that could not be read is tried again first, so that
	// a move cut short is decided now rather than at a later send.
	s.rejectedReadyLocked()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return errStore
	}
	heldNow := map[string]held{}
	perDevice := map[string]int{}
	holds := []string{}
	var returned []string
	for _, entry := range entries {
		name := entry.Name()
		switch {
		case name == lockName || name == probeName:
			continue
		case strings.HasPrefix(name, stagedPrefix):
			if err := os.Remove(filepath.Join(s.dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return errStore
			}
			continue
		case strings.Contains(name, rejectingInfix):
			digest, seq, ok := parseRejectingName(name)
			if !ok {
				return errStore
			}
			if !s.rejAvailable.Load() {
				// Undecidable until the rejected store can be read.
				return errStore
			}
			if s.rejectedHasLocked(digest, seq) {
				// The move committed: the record has left custody.
				if err := os.Remove(filepath.Join(s.dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
					return errStore
				}
				continue
			}
			// The move did not commit: the record returns to custody, and is
			// read below under its own name.
			if err := os.Rename(filepath.Join(s.dir, name), filepath.Join(s.dir, digest+recordSuffix)); err != nil {
				return errStore
			}
			returned = append(returned, digest)
			continue
		case strings.HasSuffix(name, holdSuffix):
			holds = append(holds, strings.TrimSuffix(name, holdSuffix))
			continue
		case !strings.HasSuffix(name, recordSuffix):
			continue
		}
		digest := strings.TrimSuffix(name, recordSuffix)
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			return errStore
		}
		payload, err := readAtMost(filepath.Join(s.dir, name), maxRecordBytes)
		if err != nil {
			return errStore
		}
		sum := sha256.Sum256(payload)
		device, reason := form(payload)
		if hex.EncodeToString(sum[:]) != digest || reason != "" {
			return errStore
		}
		heldNow[digest] = held{device: device, committed: info.ModTime()}
		perDevice[device]++
	}
	if len(returned) > 0 {
		// Records returned to custody are read under their own names.
		if err := s.syncDir(s.dir); err != nil {
			return errStore
		}
		return s.reloadLocked()
	}
	for _, digest := range holds {
		path := filepath.Join(s.dir, digest+holdSuffix)
		h, ok := heldNow[digest]
		if !ok {
			// The hold of a record that has left custody.
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return errStore
			}
			continue
		}
		body, err := readAtMost(path, maxHoldBytes)
		if err != nil {
			return errStore
		}
		if h.hold, err = parseHold(body); err != nil {
			return err
		}
		h.hold.seen = s.mono()
		if old, ok := s.held[digest]; ok && old.hold != nil && old.hold.firstMS == h.hold.firstMS && !old.hold.seen.IsZero() {
			// Read again within a run: the hold in memory is at least as far
			// on as the file, and keeps its monotonic progress.
			h.hold = old.hold
		}
		heldNow[digest] = h
	}
	// A record renamed into place whose directory was never synced, by a
	// failed sync or a crash, is visible before it is durable: it is held,
	// and answered replayed, only once the directory is synced.
	if err := s.syncDir(s.dir); err != nil {
		return errStore
	}
	s.held, s.perDevice = heldNow, perDevice
	return nil
}

// probe writes and reads back the probe file.
func (s *Store) probe() error {
	path := filepath.Join(s.dir, probeName)
	body := fmt.Appendf(nil, "%d\n", s.now().UnixNano())
	if err := writeSynced(path, body); err != nil {
		return errStore
	}
	read, err := readAtMost(path, len(body))
	if err != nil || string(read) != string(body) {
		return errStore
	}
	return nil
}

// Commit applies check 7 to a record that passed checks 1 to 6, on device's
// topic: a digest already held is replayed, even with the device's share
// full; a full share is queue_full; otherwise the record is committed, its
// bytes written, synced, renamed into place and the directory synced, before
// it is queued. While the store cannot be read or written the record is
// store_unavailable, and nothing changes.
func (s *Store) Commit(device string, payload []byte) (verdict, digest string) {
	sum := sha256.Sum256(payload)
	digest = hex.EncodeToString(sum[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.available.Load() {
		if s.reloadLocked() != nil {
			return ReasonStoreUnavailable, digest
		}
		s.available.Store(true)
	}
	if _, ok := s.held[digest]; ok {
		return VerdictReplayed, digest
	}
	if s.perDevice[device] >= s.maxRecord {
		return ReasonQueueFull, digest
	}
	// The record is a staged file written and synced, renamed over the
	// record's name, then the directory synced.
	if _, err := s.writeFile(s.dir, digest, filepath.Join(s.dir, digest+recordSuffix), payload); err != nil {
		s.available.Store(false)
		return ReasonStoreUnavailable, digest
	}
	s.held[digest] = held{device: device, committed: s.now()}
	s.perDevice[device]++
	return VerdictQueued, digest
}

// stagedPattern is the os.CreateTemp pattern a write of name stages under: it
// begins with stagedPrefix, which every read of either store removes.
func stagedPattern(name string) string { return stagedPrefix + name + "-*" }

// writeFile writes body to dest through durable.WriteFile, staged in dir
// under stagedPrefix (so a staged file left by a crash is removed when the
// store is next read) and synced with s.syncDir. It is the stores' only
// staged write. renamed reports whether dest was replaced: an error with
// renamed set is the directory sync's, and dest is visible but perhaps not
// durable.
func (s *Store) writeFile(dir, name, dest string, body []byte) (renamed bool, err error) {
	err = durable.WriteFile(dir, stagedPattern(name), dest, body, durable.Labels{}, durable.Hooks{
		Rename: func(oldpath, newpath string) error {
			if err := os.Rename(oldpath, newpath); err != nil {
				return err
			}
			renamed = true
			return nil
		},
		SyncDirectory: s.syncDir,
	})
	return renamed, err
}

// Custody is one device's custody as site health reports it.
type Custody struct {
	QueuedCount int
	// OldestQueuedAgeMS is the oldest record's age on the gateway's clock, or
	// nil when none is held.
	OldestQueuedAgeMS *int64
	StoreState        string
	// Held is the number of the device's records in custody under a hold,
	// by the reason of the latest held-back answer, every HeldReasons key
	// present. A record whose hold has ended counts until it is moved out.
	Held map[string]int64
}

// HeldReasons are the reasons a receiver holds a record back.
var HeldReasons = []string{"key_not_enrolled", "not_owned"}

// Custody reports device's backlog and the store's state. While the store is
// unavailable the backlog is what it last read. It reads the published view,
// never waiting on a write.
func (s *Store) Custody(device string) Custody {
	c := Custody{StoreState: StateUnavailable, Held: make(map[string]int64, len(HeldReasons))}
	for _, reason := range HeldReasons {
		c.Held[reason] = 0
	}
	if s.available.Load() {
		c.StoreState = StateAvailable
	}
	d, ok := s.mu.View().devices[device]
	if !ok {
		return c
	}
	c.QueuedCount = d.queued
	for _, reason := range HeldReasons {
		c.Held[reason] = d.held[reason]
	}
	if d.queued > 0 {
		age := max(s.now().Sub(d.oldest).Milliseconds(), 0)
		c.OldestQueuedAgeMS = &age
	}
	return c
}

// storeView is the store's state as site health reports it, rebuilt whole
// under mu after every change.
type storeView struct {
	devices map[string]deviceView
}

type deviceView struct {
	queued   int
	oldest   time.Time
	held     map[string]int64
	rejected map[string]int64
	evicted  map[string]int64
}

// viewLocked builds the view from the store's state; mu is held.
func (s *Store) viewLocked() storeView {
	devices := map[string]deviceView{}
	at := func(device string) deviceView {
		d, ok := devices[device]
		if !ok {
			d = deviceView{held: map[string]int64{}, rejected: map[string]int64{}, evicted: map[string]int64{}}
		}
		return d
	}
	for _, h := range s.held {
		d := at(h.device)
		d.queued++
		if h.hold != nil {
			d.held[h.hold.reason]++
		}
		if d.oldest.IsZero() || h.committed.Before(d.oldest) {
			d.oldest = h.committed
		}
		devices[h.device] = d
	}
	for device, counts := range s.counters.Rejected {
		d := at(device)
		maps.Copy(d.rejected, counts)
		devices[device] = d
	}
	for device, counts := range s.counters.Evicted {
		d := at(device)
		maps.Copy(d.evicted, counts)
		devices[device] = d
	}
	return storeView{devices: devices}
}

// Available reports whether the store can be read and written, as its last
// read, write or commit found it. It never waits on a commit.
func (s *Store) Available() bool { return s.available.Load() }

func writeSynced(path string, body []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(body); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// readAtMost reads path, refusing a file longer than limit by reading at most
// one byte more.
func readAtMost(path string, limit int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(body) > limit {
		return nil, errStore
	}
	return body, nil
}

// maxHoldBytes bounds what is read of a hold file.
const maxHoldBytes = 128

// parseHold reads a hold file, written whole by a rename. One that does not
// read as a hold leaves the store unavailable, as a record that does not
// match its name does: the gateway never guesses when a hold began.
func parseHold(body []byte) (*holdState, error) {
	fields := strings.Fields(string(body))
	if len(fields) != 3 || string(body) != strings.Join(fields, " ")+"\n" {
		return nil, errStore
	}
	first, err1 := strconv.ParseInt(fields[0], 10, 64)
	last, err2 := strconv.ParseInt(fields[1], 10, 64)
	if err1 != nil || err2 != nil || first < 0 || last < first || !holdReasons[fields[2]] {
		return nil, errStore
	}
	return &holdState{firstMS: first, lastMS: last, reason: fields[2]}, nil
}

// Entry is one record in custody, as the forwarder reads it.
type Entry struct {
	// Digest is the lowercase hexadecimal SHA-256 of the record's bytes.
	Digest    string
	Device    string
	Committed time.Time
	// HoldEnded is whether the record is on a hold whose deadline had
	// passed when the list was read, as HoldEnded reports it.
	HoldEnded bool
}

// Entries lists the records in custody, oldest first. While the store is
// unavailable it lists what it last read.
func (s *Store) Entries() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Entry, 0, len(s.held))
	for digest, h := range s.held {
		e := Entry{Digest: digest, Device: h.device, Committed: h.committed}
		if h.hold != nil {
			e.HoldEnded = holdEnded(*h.hold, s.holdNowLocked(*h.hold))
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Committed.Equal(out[j].Committed) {
			return out[i].Committed.Before(out[j].Committed)
		}
		return out[i].Digest < out[j].Digest
	})
	return out
}

// Payload reads digest's record: its exact bytes, refused unless they are
// still the bytes the digest names. A move into the rejected store cut short
// is finished or undone first.
func (s *Store) Payload(digest string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.resolveMoveLocked(digest); err != nil {
		return nil, err
	}
	if _, ok := s.held[digest]; !ok {
		return nil, errStore
	}
	return s.payloadLocked(digest)
}

func (s *Store) payloadLocked(digest string) ([]byte, error) {
	payload, err := readAtMost(filepath.Join(s.dir, digest+recordSuffix), maxRecordBytes)
	if err != nil {
		return nil, errStore
	}
	sum := sha256.Sum256(payload)
	if hex.EncodeToString(sum[:]) != digest {
		return nil, errStore
	}
	return payload, nil
}

// Retire removes digest's record, and its hold, from custody: the receiver
// holds it. A record no longer held is already retired.
func (s *Store) Retire(digest string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.removeLocked(digest)
}

// removeLocked takes digest's record out of custody: its file removed and the
// directory synced. A removal that fails leaves the record held; one whose
// sync fails is out of custody here, and is answered again if it reappears.
func (s *Store) removeLocked(digest string) error {
	h, ok := s.held[digest]
	if !ok {
		return nil
	}
	file := digest + recordSuffix
	if h.rejectingSeq != 0 {
		file = rejectingName(digest, h.rejectingSeq)
	}
	if err := os.Remove(filepath.Join(s.dir, file)); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.available.Store(false)
		if h.rejectingSeq != 0 {
			// A move left mid-way is settled at the next read of the
			// rejected store, before anything evicts from it.
			s.rejAvailable.Store(false)
		}
		return errStore
	}
	delete(s.held, digest)
	s.perDevice[h.device]--
	if err := os.Remove(filepath.Join(s.dir, digest+holdSuffix)); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.available.Store(false)
		return errStore
	}
	if err := s.syncDir(s.dir); err != nil {
		s.available.Store(false)
		return errStore
	}
	return nil
}

// HoldBound is the longest the receiver's state may hold a record back:
// 7 days from the first held-back answer.
const HoldBound = 7 * 24 * time.Hour

const holdBoundMS = int64(HoldBound / time.Millisecond)

// holdReasons are the answers that hold a record back.
var holdReasons = map[string]bool{"key_not_enrolled": true, "not_owned": true}

// Hold records a held-back answer, 202 key_not_enrolled or 403 not_owned,
// for digest's record, durably beside it, and reports whether its hold has
// ended. The first such answer starts the hold; a later one only records its
// instant and reason, so no answer extends it.
func (s *Store) Hold(digest, reason string) (ended bool, err error) {
	if !holdReasons[reason] {
		return false, fmt.Errorf("alertdelivery: %q holds no record back", reason)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.held[digest]
	if !ok {
		return false, nil
	}
	now := s.now().UnixMilli()
	next := holdState{firstMS: now, lastMS: now, reason: reason, seen: s.mono()}
	if h.hold != nil {
		// The latest instant carries forward the time the hold has run, so
		// a restart keeps it.
		next = holdState{firstMS: h.hold.firstMS, lastMS: s.holdNowLocked(*h.hold), reason: reason, seen: s.mono()}
	}
	body := fmt.Appendf(nil, "%d %d %s\n", next.firstMS, next.lastMS, next.reason)
	renamed, err := s.writeFile(s.dir, digest+holdSuffix, filepath.Join(s.dir, digest+holdSuffix), body)
	if renamed {
		// Visible once renamed: the hold in memory is the hold on disk from
		// here, whether or not the sync that makes it durable succeeds, so a
		// failed sync never lets a later answer start it again.
		h.hold = &next
		s.held[digest] = h
	}
	if err != nil {
		s.available.Store(false)
		return false, errStore
	}
	return holdEnded(next, s.holdNowLocked(next)), nil
}

// HoldEnded reports whether digest's record is on a hold whose deadline has
// passed, and its last held-back reason. Time is measured to the later of the
// wall clock and the latest instant recorded plus the monotonic time since it
// was recorded or read: within a run a clock set back never extends a hold,
// and time the gateway was down counts by the wall clock.
func (s *Store) HoldEnded(digest string) (ended bool, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.held[digest]
	if !ok || h.hold == nil {
		return false, ""
	}
	return holdEnded(*h.hold, s.holdNowLocked(*h.hold)), h.hold.reason
}

// holdNowLocked is the instant a hold's elapsed time is measured to: the
// wall clock, or the latest instant recorded plus the monotonic time since,
// whichever is later.
func (s *Store) holdNowLocked(h holdState) int64 {
	now := s.now().UnixMilli()
	if !h.seen.IsZero() {
		now = max(now, h.lastMS+max(s.mono().Sub(h.seen).Milliseconds(), 0))
	}
	return max(now, h.lastMS)
}

func holdEnded(h holdState, nowMS int64) bool {
	return nowMS-h.firstMS >= holdBoundMS
}
