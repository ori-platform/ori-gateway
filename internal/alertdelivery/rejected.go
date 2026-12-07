// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package alertdelivery

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The rejected store, alert-delivery-transport/v1 *Response*: a record the
// receiver refuses, or whose hold ends, moves out of custody into it, with
// the answer and the time, in one step that commits before the record leaves
// custody. Payloads are kept 30 days where capacity permits; each device has
// a share of max_records_per_device payloads, and capacity eviction removes
// only rejected payloads, the device's oldest first. Durable counters, by
// device and reason, count rejections and capacity evictions, and neither
// ever decreases.
const (
	// rejectedDirName is the rejected store's directory, inside the queue
	// directory.
	rejectedDirName = "rejected"
	// rejectedSuffix ends a rejected payload's file, named
	// "<seq>-<digest>.rejected".
	rejectedSuffix = ".rejected"
	// countersName is the rejected store's counters file.
	countersName = "counters"
	// RejectedRetention is how long a rejected payload is kept.
	RejectedRetention = 30 * 24 * time.Hour
	// maxRejectedHeader bounds a rejected file's first line.
	maxRejectedHeader = 256
	// maxCountersBytes bounds what is read of the counters file.
	maxCountersBytes = 1 << 20
)

// RejectReasons are the reasons a record is rejected for: the 400 and 422
// refusals, and the two held-back reasons when a hold ends.
var RejectReasons = []string{
	"not_canonical", "malformed",
	"key_revoked", "signature_invalid", "transition_refused", "class_refused", "detail_refused",
	"key_not_enrolled", "not_owned",
}

var rejectReasons = func() map[string]bool {
	out := map[string]bool{}
	for _, r := range RejectReasons {
		out[r] = true
	}
	return out
}()

// counters is the counters file. Seq is the sequence of the last rejection
// counted: a rejected file numbered past it was committed but not yet
// counted, and is counted when the store is next read. Evicting names a
// payload whose eviction is counted and whose file may remain; it is removed
// uncounted when the store is next read.
type counters struct {
	Seq      int64                       `json:"seq"`
	Rejected map[string]map[string]int64 `json:"rejected"`
	Evicted  map[string]map[string]int64 `json:"evicted"`
	Evicting string                      `json:"evicting"`
}

type rejectedEntry struct {
	name       string
	seq        int64
	digest     string
	device     string
	reason     string
	rejectedMS int64
}

// rejectedMeta is a rejected file's first line, as JSON: the device, the
// reason, the answer's HTTP status (0 when a hold ended) and the wall-clock
// time of the rejection. The record's exact bytes follow it.
type rejectedMeta struct {
	Device       string `json:"device"`
	Reason       string `json:"reason"`
	Status       int    `json:"status"`
	RejectedAtMS int64  `json:"rejected_at_ms"`
}

func rejectedHeader(device, reason string, status int, atMS int64) []byte {
	line, _ := json.Marshal(rejectedMeta{Device: device, Reason: reason, Status: status, RejectedAtMS: atMS})
	return append(line, '\n')
}

func parseRejectedName(name string) (seq int64, digest string, ok bool) {
	base, found := strings.CutSuffix(name, rejectedSuffix)
	if !found {
		return 0, "", false
	}
	seqText, digest, found := strings.Cut(base, "-")
	if !found || len(digest) != 64 || strings.Trim(digest, "0123456789abcdef") != "" {
		return 0, "", false
	}
	seq, err := strconv.ParseInt(seqText, 10, 64)
	if err != nil || seq < 1 || strconv.FormatInt(seq, 10) != seqText {
		return 0, "", false
	}
	return seq, digest, true
}

func parseRejectedHeader(head []byte) (device, reason string, atMS int64, ok bool) {
	line, _, found := bytes.Cut(head, []byte("\n"))
	if !found {
		return "", "", 0, false
	}
	var m rejectedMeta
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&m) != nil || m.Device == "" || !rejectReasons[m.Reason] {
		return "", "", 0, false
	}
	return m.Device, m.Reason, m.RejectedAtMS, true
}

// openRejectedLocked reads the rejected store: the counters, then every
// rejected file, counting each committed past the counters' sequence and
// removing a counted eviction's leftover file. A store it cannot read stays
// unavailable, and a rejection waits in custody until it can.
func (s *Store) openRejectedLocked() error {
	c := counters{Rejected: map[string]map[string]int64{}, Evicted: map[string]map[string]int64{}}
	raw, err := readAtMost(filepath.Join(s.rejDir, countersName), maxCountersBytes)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return errStore
	default:
		if json.Unmarshal(raw, &c) != nil || c.Seq < 0 || c.Rejected == nil || c.Evicted == nil {
			return errStore
		}
	}
	dirty := false
	if c.Evicting != "" {
		if err := os.Remove(filepath.Join(s.rejDir, c.Evicting)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return errStore
		}
		c.Evicting, dirty = "", true
	}
	entries, err := os.ReadDir(s.rejDir)
	if err != nil {
		return errStore
	}
	index := map[string][]rejectedEntry{}
	byDigest := map[string]string{}
	var uncounted []rejectedEntry
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, stagedPrefix) {
			if err := os.Remove(filepath.Join(s.rejDir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return errStore
			}
			continue
		}
		seq, digest, ok := parseRejectedName(name)
		if !ok {
			continue
		}
		head, err := readHead(filepath.Join(s.rejDir, name), maxRejectedHeader)
		if err != nil {
			return errStore
		}
		device, reason, at, ok := parseRejectedHeader(head)
		if !ok {
			return errStore
		}
		e := rejectedEntry{name: name, seq: seq, digest: digest, device: device, reason: reason, rejectedMS: at}
		index[device] = append(index[device], e)
		byDigest[digest] = name
		if seq > c.Seq {
			uncounted = append(uncounted, e)
		}
	}
	sort.Slice(uncounted, func(i, j int) bool { return uncounted[i].seq < uncounted[j].seq })
	for _, e := range uncounted {
		bump(c.Rejected, e.device, e.reason)
		c.Seq, dirty = e.seq, true
	}
	for device := range index {
		sortRejected(index[device])
	}
	if err := s.syncDir(s.rejDir); err != nil {
		return errStore
	}
	if dirty {
		if err := s.writeCounters(c); err != nil {
			return err
		}
	}
	s.counters, s.rejIndex, s.rejByDigest = c, index, byDigest
	return nil
}

func bump(m map[string]map[string]int64, device, reason string) {
	if m[device] == nil {
		m[device] = map[string]int64{}
	}
	m[device][reason]++
}

func sortRejected(list []rejectedEntry) {
	sort.Slice(list, func(i, j int) bool { return list[i].seq < list[j].seq })
}

// writeCounters writes c whole: staged, synced, renamed, then the directory
// synced.
func (s *Store) writeCounters(c counters) error {
	body, err := json.Marshal(c)
	if err != nil {
		return errStore
	}
	staged := filepath.Join(s.rejDir, stagedPrefix+countersName)
	if err := writeSynced(staged, body); err != nil {
		_ = os.Remove(staged)
		return errStore
	}
	if err := os.Rename(staged, filepath.Join(s.rejDir, countersName)); err != nil {
		_ = os.Remove(staged)
		return errStore
	}
	if err := s.syncDir(s.rejDir); err != nil {
		return errStore
	}
	return nil
}

// rejectedReadyLocked reports whether the rejected store can be written,
// reading it again if it could not.
func (s *Store) rejectedReadyLocked() bool {
	if s.rejAvailable.Load() {
		return true
	}
	ok := s.openRejectedLocked() == nil
	s.rejAvailable.Store(ok)
	return ok
}

// Reject moves digest's record from custody to the rejected store under
// reason, with the answer's status (0 when its hold ended) and the time. The
// rejected file is committed first; the record then leaves custody. A record
// whose rejected file is already committed only leaves custody, uncounted
// again. While either store fails the record stays in custody.
func (s *Store) Reject(digest, reason string, status int) error {
	if !rejectReasons[reason] {
		return fmt.Errorf("alertdelivery: %q is no rejection reason", reason)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.held[digest]
	if !ok {
		return nil
	}
	if !s.rejectedReadyLocked() {
		return errStore
	}
	if _, done := s.rejByDigest[digest]; done {
		return s.removeLocked(digest)
	}
	payload, err := s.Payload(digest)
	if err != nil {
		s.available.Store(false)
		return err
	}
	for len(s.rejIndex[h.device]) >= s.maxRecord {
		if err := s.evictLocked(s.rejIndex[h.device][0], true); err != nil {
			return err
		}
	}
	now := s.now().UnixMilli()
	seq := s.counters.Seq + 1
	name := strconv.FormatInt(seq, 10) + "-" + digest + rejectedSuffix
	body := append(rejectedHeader(h.device, reason, status, now), payload...)
	staged := filepath.Join(s.rejDir, stagedPrefix+name)
	if err := writeSynced(staged, body); err != nil {
		_ = os.Remove(staged)
		s.rejAvailable.Store(false)
		return errStore
	}
	if err := os.Rename(staged, filepath.Join(s.rejDir, name)); err != nil {
		_ = os.Remove(staged)
		s.rejAvailable.Store(false)
		return errStore
	}
	if err := s.syncDir(s.rejDir); err != nil {
		// The file may be durable: read the store again before the next
		// rejection, which counts it if so.
		s.rejAvailable.Store(false)
		return errStore
	}
	// Committed. The count follows; a count lost to a failure here is made
	// when the store is next read, since the file is numbered past it.
	s.rejIndex[h.device] = append(s.rejIndex[h.device], rejectedEntry{
		name: name, seq: seq, digest: digest, device: h.device, reason: reason, rejectedMS: now,
	})
	s.rejByDigest[digest] = name
	next := s.counters
	next.Seq, next.Evicting = seq, ""
	next.Rejected = cloneCounts(s.counters.Rejected)
	bump(next.Rejected, h.device, reason)
	if err := s.writeCounters(next); err != nil {
		s.rejAvailable.Store(false)
	} else {
		s.counters = next
	}
	return s.removeLocked(digest)
}

// evictLocked removes a rejected payload: for capacity, counted first in
// the same counters write that names it, so a crash before the removal never
// counts it twice; for retention, uncounted.
func (s *Store) evictLocked(e rejectedEntry, capacity bool) error {
	if capacity {
		next := s.counters
		next.Evicting = e.name
		next.Evicted = cloneCounts(s.counters.Evicted)
		bump(next.Evicted, e.device, e.reason)
		if err := s.writeCounters(next); err != nil {
			s.rejAvailable.Store(false)
			return err
		}
		s.counters = next
	}
	if err := os.Remove(filepath.Join(s.rejDir, e.name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.rejAvailable.Store(false)
		return errStore
	}
	if err := s.syncDir(s.rejDir); err != nil {
		s.rejAvailable.Store(false)
		return errStore
	}
	list := s.rejIndex[e.device]
	for i := range list {
		if list[i].name == e.name {
			s.rejIndex[e.device] = append(list[:i:i], list[i+1:]...)
			break
		}
	}
	if s.rejByDigest[e.digest] == e.name {
		delete(s.rejByDigest, e.digest)
	}
	return nil
}

func cloneCounts(m map[string]map[string]int64) map[string]map[string]int64 {
	out := make(map[string]map[string]int64, len(m))
	for device, reasons := range m {
		inner := make(map[string]int64, len(reasons))
		for reason, n := range reasons {
			inner[reason] = n
		}
		out[device] = inner
	}
	return out
}

// ExpireRejected removes every rejected payload kept past its retention,
// counting none of them.
func (s *Store) ExpireRejected() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.rejectedReadyLocked() {
		return
	}
	cutoff := s.now().Add(-RejectedRetention).UnixMilli()
	for _, list := range s.rejIndex {
		for _, e := range append([]rejectedEntry(nil), list...) {
			if e.rejectedMS <= cutoff {
				if s.evictLocked(e, false) != nil {
					return
				}
			}
		}
	}
}

// Rejections is one device's rejected-store counts, every reason present.
type Rejections struct {
	Rejected   map[string]int64
	Evicted    map[string]int64
	StoreState string
}

// Rejections reports device's durable rejection and eviction counts and the
// rejected store's state.
func (s *Store) Rejections(device string) Rejections {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := Rejections{Rejected: map[string]int64{}, Evicted: map[string]int64{}, StoreState: StateUnavailable}
	if s.rejAvailable.Load() {
		r.StoreState = StateAvailable
	}
	for _, reason := range RejectReasons {
		r.Rejected[reason] = s.counters.Rejected[device][reason]
		r.Evicted[reason] = s.counters.Evicted[device][reason]
	}
	return r
}

// readHead reads at most limit bytes from the start of path.
func readHead(path string, limit int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, limit)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	return buf[:n], nil
}
