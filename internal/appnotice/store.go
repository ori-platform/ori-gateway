// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package appnotice

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ori-platform/ori-gateway/internal/canonb64"
	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/evidence/durable"
	"github.com/ori-platform/ori-gateway/internal/viewlock"
)

const (
	// noticeSuffix ends a held notice's file. The name before it is the
	// notice's slot, a decimal integer that says nothing of the notice: a
	// notice that evicts another is written over the evicted one's file.
	noticeSuffix = ".notice"
	// stagedPrefix begins a staged file not yet committed; one found when
	// the store is read is removed, since nothing relied on it.
	stagedPrefix = ".staged-"
	// probeName is the file a write and a read of the store are proved on.
	probeName = ".probe"
)

// maxFileBytes bounds what is read of one file. A held notice's record_b64
// is the text the notice carried, so within the notice topic's maximum
// (check 1), whatever its signatures member holds: a held file, that text
// and its own members, is within the maximum and fileMembersBytes.
var maxFileBytes = contracts.PayloadMaxima[contracts.FamilyRuntimeAppNotice] + fileMembersBytes

// fileMembersBytes bounds a held file's bytes outside record_b64: its member
// names, a device_id of at most 128 bytes, and integers of at most 16 digits.
const fileMembersBytes = 512

// The store's states, as site health reports them (app-notice/v1 Site
// health).
const (
	StateUnavailable = "unavailable"
	StateFull        = "full"
	StateAvailable   = "available"
)

// errStore marks a store that cannot be read or written.
var errStore = errors.New("appnotice: notice store unavailable")

// Held is one held notice as the LAN read answers it.
type Held struct {
	Seq int64
	Notice
	// ReceivedAtMS is the gateway's wall clock at the commit.
	ReceivedAtMS int64
}

// Page is one device's notices after a cursor, and the highest seq held.
type Page struct {
	HighestSeq int64
	Notices    []Held
}

type entry struct {
	Held
	slot   int
	served bool
}

// deviceNotices are one device's held notices, in ascending seq.
type deviceNotices struct {
	entries []*entry
	byAlert map[string]*entry
	served  int
}

func (d *deviceNotices) highest() int64 {
	if len(d.entries) == 0 {
		return 0
	}
	return d.entries[len(d.entries)-1].Seq
}

func (d *deviceNotices) full() bool { return len(d.entries) >= MaxPerDevice && d.served == 0 }

// heldFile is a held notice's file: exactly these members. The record is
// the runtime's, as record_b64 carried it; seq and received_at_ms are the
// store's and sit beside it, never inside it (app-notice/v1 The store). Its
// v is the file's own version, 2 since a notice carries its record: a file
// of the earlier form is not a held notice.
type heldFile struct {
	V            int    `json:"v"`
	DeviceID     string `json:"device_id"`
	Seq          int64  `json:"seq"`
	RecordB64    string `json:"record_b64"`
	ReceivedAtMS int64  `json:"received_at_ms"`
}

const heldFileVersion = 2

var heldFileMembers = []string{"v", "device_id", "seq", "record_b64", "received_at_ms"}

// Store is the gateway's app-notice store: each held notice in a file of its
// own in a directory of the state directory, at most MaxPerDevice for each
// device, read whole into memory. A notice is answered accepted only once
// its file is written, synced, renamed into place and the directory synced.
//
// A notice's seq is one above the device's highest held seq, so no counter
// is kept: a notice is only ever removed by the commit of a new one, which
// then holds the highest seq, and an evicted notice's file is replaced by
// its evictor's in one rename, so neither a crash nor a failed write leaves
// the highest seq given lower than it was. Served marks are kept in memory
// only: a mark lost at a restart leaves its notice unserved, never
// evictable.
type Store struct {
	dir string
	now func() time.Time
	// syncDir syncs the store directory, and remove removes a file of it;
	// tests replace them.
	syncDir func(string) error
	remove  func(string) error

	// available is written under mu and read without it, so the heartbeat
	// never waits on a commit's write.
	available atomic.Bool

	// mu publishes, at every unlock, each device's state for site health
	// while the store is available, a device it omits reading available; site
	// health reads it without mu, so it never waits on a write a section
	// holds mu across.
	mu      viewlock.Mutex[map[string]string]
	devices map[string]*deviceNotices
	slots   map[int]bool
	// undo holds each file a refused commit renamed into place, whose undo
	// is not yet known durable: the file's earlier content, the notice an
	// eviction replaced, or nil when it had none. The next read of the store
	// in this run restores each before reading, so no seq given is lost. It
	// is held in memory only: an undo still pending at a stop or crash is
	// not finished, so a commit whose undo is pending is withheld, never
	// answered refused. A republication while it is pending may be refused
	// store_unavailable, which a runtime that has recorded unconfirmed does
	// not record (app-notice/v1 What is recorded).
	undo map[string][]byte

	// The stop: once stopping, no write starts, and idle is closed once
	// none is outstanding.
	stopMu   sync.Mutex
	writes   int
	stopping bool
	idle     chan struct{}
	idleOnce sync.Once
}

// Open opens the store in dir, which the caller has opened under the state
// directory's rules, and reads what it holds. A store that cannot be read
// opens unavailable, and every notice is store_unavailable until a read and
// a write of it succeed.
func Open(dir string, now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	s := &Store{dir: dir, now: now, syncDir: durable.SyncDirectory, remove: os.Remove, undo: map[string][]byte{}, idle: make(chan struct{})}
	s.mu.Init(s.statesLocked)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.beginWrite() {
		s.available.Store(s.reloadLocked() == nil)
		s.endWrite()
	}
	return s
}

// beginWrite counts a write outstanding, unless the store is stopping.
func (s *Store) beginWrite() bool {
	s.stopMu.Lock()
	defer s.stopMu.Unlock()
	if s.stopping {
		return false
	}
	s.writes++
	return true
}

// endWrite ends a write, and marks the store idle once it is stopping with
// none outstanding.
func (s *Store) endWrite() {
	s.stopMu.Lock()
	defer s.stopMu.Unlock()
	s.writes--
	if s.stopping && s.writes == 0 {
		s.idleOnce.Do(func() { close(s.idle) })
	}
}

// isStopping reports whether Stop has been called.
func (s *Store) isStopping() bool {
	s.stopMu.Lock()
	defer s.stopMu.Unlock()
	return s.stopping
}

// Stop refuses every later commit and page, and every read of the store
// from disk, and returns a channel closed once no write is outstanding. It
// never waits itself.
func (s *Store) Stop() <-chan struct{} {
	s.stopMu.Lock()
	defer s.stopMu.Unlock()
	s.stopping = true
	if s.writes == 0 {
		s.idleOnce.Do(func() { close(s.idle) })
	}
	return s.idle
}

// Available reports whether the store was last read and written without
// fault.
func (s *Store) Available() bool { return s.available.Load() }

// readyLocked reports whether the store may be used: never once it is
// stopping, so after the stop decision no commit, held-alert_id answer or
// page is given; otherwise it reads the store again when it is unavailable,
// as a write, and a store whose read fails stays unavailable.
func (s *Store) readyLocked() bool {
	if s.isStopping() {
		return false
	}
	if s.available.Load() {
		return true
	}
	if !s.beginWrite() {
		return false
	}
	defer s.endWrite()
	if s.reloadLocked() != nil {
		return false
	}
	s.available.Store(true)
	return true
}

// Commit applies check 6 to a notice that passed checks 1 to 5 on device's
// topic, and returns the acknowledgement's outcome and reason, and the seq a
// new commit gave it (0 otherwise). While the store cannot be read or
// written the notice is store_unavailable (withheld instead while a failed
// commit's undo is not known durable); a held alert_id is accepted and
// changes nothing; a 501st notice evicts the device's served notice of
// lowest seq, or is store_full when none is served; otherwise the notice is
// committed under the next seq.
func (s *Store) Commit(device string, n Notice) (outcome, reason string, seq int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.readyLocked() {
		return OutcomeRefused, ReasonStoreUnavailable, 0
	}
	d := s.devices[device]
	if d == nil {
		d = &deviceNotices{byAlert: map[string]*entry{}}
	}
	if _, held := d.byAlert[n.AlertID]; held {
		return OutcomeAccepted, "", 0
	}
	// No seq above 2^53 - 1 is ever given: one would make the store
	// unreadable at its next read, and no read could name it.
	if d.highest() >= MaxSeq {
		return OutcomeRefused, ReasonStoreUnavailable, 0
	}
	var evicted *entry
	if len(d.entries) >= MaxPerDevice {
		for _, e := range d.entries {
			if e.served {
				evicted = e
				break
			}
		}
		if evicted == nil {
			return OutcomeRefused, ReasonStoreFull, 0
		}
	}
	// The next seq is taken before any eviction, so it is above every seq
	// held, the evicted one's included.
	held := Held{Seq: d.highest() + 1, Notice: n, ReceivedAtMS: s.now().UnixMilli()}
	slot := s.freeSlotLocked()
	if evicted != nil {
		// The evictor's file replaces the evicted one's in one rename.
		slot = evicted.slot
	}
	body, err := recordBody(device, held)
	var prior []byte
	if err == nil && evicted != nil {
		prior, err = recordBody(device, evicted.Held)
	}
	if err != nil || !s.beginWrite() {
		return OutcomeRefused, ReasonStoreUnavailable, 0
	}
	renamed, err := s.writeFile(slotName(slot), body)
	withheld := false
	if err != nil && renamed {
		// The file is in place but not durable, and the notice is refused, so
		// nothing may change (app-notice/v1 The store): the slot's earlier
		// content is put back, the evicted notice under an eviction, so its
		// seq stays given; otherwise the file is removed. While that undo is
		// not known durable the refusal is withheld (app-notice/v1 Judging a
		// notice): the runtime sees silence and republishes, and the
		// republication is answered from what the store then holds.
		withheld = !s.undoLocked(slotName(slot), prior)
	}
	s.endWrite()
	if err != nil {
		// What is on disk is read again before the store is used.
		s.available.Store(false)
		if withheld {
			return OutcomeWithheld, "", 0
		}
		return OutcomeRefused, ReasonStoreUnavailable, 0
	}
	if evicted != nil {
		d.remove(evicted)
	}
	e := &entry{Held: held, slot: slot}
	d.entries = append(d.entries, e)
	d.byAlert[n.AlertID] = e
	s.devices[device] = d
	s.slots[slot] = true
	return OutcomeAccepted, "", held.Seq
}

// undoLocked puts back prior as name's content, or removes name when prior
// is nil, and reports whether that is durable; when it is not, the undo is
// left for the next read.
func (s *Store) undoLocked(name string, prior []byte) bool {
	s.undo[name] = prior
	if s.restore(name, prior) != nil {
		return false
	}
	delete(s.undo, name)
	return true
}

// restore makes prior name's durable content, or removes name durably when
// prior is nil.
func (s *Store) restore(name string, prior []byte) error {
	if prior != nil {
		_, err := s.writeFile(name, prior)
		return err
	}
	if err := s.remove(filepath.Join(s.dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return s.syncDir(s.dir)
}

// recordBody is held's file under device.
func recordBody(device string, held Held) ([]byte, error) {
	return json.Marshal(heldFile{
		V: heldFileVersion, DeviceID: device, Seq: held.Seq,
		RecordB64: base64.StdEncoding.EncodeToString(held.Record), ReceivedAtMS: held.ReceivedAtMS,
	})
}

func (d *deviceNotices) remove(e *entry) {
	for i, held := range d.entries {
		if held == e {
			d.entries = append(d.entries[:i], d.entries[i+1:]...)
			break
		}
	}
	delete(d.byAlert, e.AlertID)
	if e.served {
		d.served--
	}
}

// freeSlotLocked is the lowest slot no file holds.
func (s *Store) freeSlotLocked() int {
	for slot := 0; ; slot++ {
		if !s.slots[slot] {
			return slot
		}
	}
}

func slotName(slot int) string { return strconv.Itoa(slot) + noticeSuffix }

// Page returns device's held notices whose seq is above after, in ascending
// seq, at most limit of them, and the highest seq held, or false while the
// store cannot be read. It serves nothing: Serve does, once the read is
// answered.
func (s *Store) Page(device string, after int64, limit int) (Page, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.readyLocked() {
		return Page{}, false
	}
	page := Page{Notices: []Held{}}
	d := s.devices[device]
	if d == nil {
		return page, true
	}
	page.HighestSeq = d.highest()
	first := sort.Search(len(d.entries), func(i int) bool { return d.entries[i].Seq > after })
	for _, e := range d.entries[first:min(len(d.entries), first+max(limit, 0))] {
		page.Notices = append(page.Notices, e.Held)
	}
	return page, true
}

// Serve marks served each of notices that device still holds, under the
// same seq and alert_id: a read answering them with HTTP 200 has served
// them (app-notice/v1 The store). A notice no longer held is skipped.
func (s *Store) Serve(device string, notices []Held) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.devices[device]
	if d == nil {
		return
	}
	for _, n := range notices {
		e := d.byAlert[n.AlertID]
		if e != nil && e.Seq == n.Seq && !e.served {
			e.served = true
			d.served++
		}
	}
}

// State is device's store state for site health: unavailable while the
// store cannot be read or written, full while it holds MaxPerDevice of the
// device's notices and none is served, and available otherwise. It reads the
// published states, never waiting on a write.
func (s *Store) State(device string) string {
	if !s.available.Load() {
		return StateUnavailable
	}
	if state, ok := s.mu.View()[device]; ok {
		return state
	}
	return StateAvailable
}

// statesLocked is each device's state that is not available; mu is held.
func (s *Store) statesLocked() map[string]string {
	states := map[string]string{}
	for device, d := range s.devices {
		switch {
		case d.highest() >= MaxSeq:
			// Commit refuses store_unavailable at the seq bound.
			states[device] = StateUnavailable
		case d.full():
			states[device] = StateFull
		}
	}
	return states
}

// reloadLocked reads every notice the directory holds, after a probe write
// and read succeed, and syncs the directory before holding any: it is the
// read and the write that make the store available. A notice file that
// cannot be read, is not a held notice, or repeats another's seq or
// alert_id, or a device holding more than MaxPerDevice, leaves the store
// unavailable: the gateway never forgets a notice it accepted. A served mark
// is kept across the read for a notice held under the same seq and
// alert_id.
func (s *Store) reloadLocked() error {
	if err := s.probe(); err != nil {
		return err
	}
	// A refused commit's undo is made durable before anything is read.
	for name, prior := range s.undo {
		if s.restore(name, prior) != nil {
			return errStore
		}
		delete(s.undo, name)
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return errStore
	}
	devices := map[string]*deviceNotices{}
	slots := map[int]bool{}
	for _, dirEntry := range entries {
		name := dirEntry.Name()
		if strings.HasPrefix(name, stagedPrefix) {
			if err := os.Remove(filepath.Join(s.dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return errStore
			}
			continue
		}
		slotText, ok := strings.CutSuffix(name, noticeSuffix)
		if !ok {
			continue
		}
		slot, err := strconv.Atoi(slotText)
		if err != nil || slot < 0 || slotName(slot) != name || !dirEntry.Type().IsRegular() {
			return errStore
		}
		body, err := readAtMost(filepath.Join(s.dir, name), maxFileBytes)
		if err != nil {
			return errStore
		}
		device, held, ok := parseRecord(body)
		if !ok {
			return errStore
		}
		d := devices[device]
		if d == nil {
			d = &deviceNotices{byAlert: map[string]*entry{}}
			devices[device] = d
		}
		if _, repeated := d.byAlert[held.AlertID]; repeated {
			return errStore
		}
		e := &entry{Held: held, slot: slot}
		if old := s.devices[device]; old != nil {
			if was := old.byAlert[held.AlertID]; was != nil && was.Seq == held.Seq && was.served {
				e.served = true
				d.served++
			}
		}
		d.entries = append(d.entries, e)
		d.byAlert[held.AlertID] = e
		slots[slot] = true
	}
	for _, d := range devices {
		sort.Slice(d.entries, func(i, j int) bool { return d.entries[i].Seq < d.entries[j].Seq })
		if len(d.entries) > MaxPerDevice {
			return errStore
		}
		for i := 1; i < len(d.entries); i++ {
			if d.entries[i].Seq == d.entries[i-1].Seq {
				return errStore
			}
		}
	}
	// A notice renamed into place whose directory was never synced, by a
	// failed sync or a crash, is visible before it is durable: it is held
	// only once the directory is synced.
	if err := s.syncDir(s.dir); err != nil {
		return errStore
	}
	s.devices, s.slots = devices, slots
	return nil
}

// parseRecord reads a held notice's file: exactly its members, under the
// Payload Member Rule's refusals, each in its form, its record read under
// check 5's rules for the file's device.
func parseRecord(body []byte) (string, Held, bool) {
	if contracts.AdmitPayloadWithMembers(heldFileMembers, body) != nil {
		return "", Held{}, false
	}
	// Every member is present and not null: a decode would leave an absent
	// or null member at its zero value, and received_at_ms 0 is in form. The
	// member rule refuses a case variant, and the decoder any other member.
	var raw map[string]json.RawMessage
	if json.Unmarshal(body, &raw) != nil {
		return "", Held{}, false
	}
	for _, name := range heldFileMembers {
		if value, ok := raw[name]; !ok || string(value) == "null" {
			return "", Held{}, false
		}
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var f heldFile
	if dec.Decode(&f) != nil {
		return "", Held{}, false
	}
	if f.V != heldFileVersion || f.Seq < 1 || f.Seq > MaxSeq || f.ReceivedAtMS < 0 {
		return "", Held{}, false
	}
	record, ok := canonb64.Std(f.RecordB64)
	if !ok {
		return "", Held{}, false
	}
	// The record's device_id is the file's, in node-state/v1's form, so an
	// empty or unformed device_id is refused there.
	notice, ok := parseNoticeRecord(record, f.DeviceID)
	if !ok {
		return "", Held{}, false
	}
	return f.DeviceID, Held{Seq: f.Seq, Notice: notice, ReceivedAtMS: f.ReceivedAtMS}, true
}

// probe writes the probe file and reads it back.
func (s *Store) probe() error {
	body := fmt.Appendf(nil, "%d\n", s.now().UnixNano())
	if _, err := s.writeFile(probeName, body); err != nil {
		return errStore
	}
	read, err := readAtMost(filepath.Join(s.dir, probeName), len(body))
	if err != nil || !bytes.Equal(read, body) {
		return errStore
	}
	return nil
}

// writeFile writes body to name in the store through durable.WriteFile,
// staged under stagedPrefix (so a staged file left by a crash is removed
// when the store is next read) and synced with s.syncDir. renamed reports
// that the file was renamed into place, so a failure after it left the file
// there. It is the store's only write.
func (s *Store) writeFile(name string, body []byte) (renamed bool, err error) {
	err = durable.WriteFile(s.dir, stagedPrefix+name+"-*", filepath.Join(s.dir, name), body, durable.Labels{},
		durable.Hooks{SyncDirectory: func(dir string) error {
			renamed = true
			return s.syncDir(dir)
		}})
	return renamed, err
}

// readAtMost reads a regular file, never through a link, failing when it is
// longer than limit.
func readAtMost(path string, limit int) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errStore
	}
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
