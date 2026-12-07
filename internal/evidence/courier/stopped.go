// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Stopped custody (evidence-transport/v2, Stopped scopes;
// gateway-evidence-carriage/v1, stopped_custody). A verified stop projection
// is kept as a durable stop record: one private file in the outbound queue
// directory, named for its scope, written atomically and never removed, since
// the gateway never clears a stop. A queued entry is in stopped custody
// exactly when a stop record covers it: an identity stop covers every entry of
// its device, in both lanes, and an epoch stop every entry of its device whose
// routing anchor_epoch_id is that epoch. Stopped custody is therefore derived
// from the stop records and the queue records alone, so the move is one
// atomic write: an interrupted move leaves every entry in exactly one state,
// and a restart reads the same state back. A stopped entry keeps its queue
// record, bytes, digest and order; it is never sent, archived or retired, and
// it counts toward the stopped-custody bounds, never toward active capacity.
// A later admission a stop record covers enters stopped custody directly,
// within the bounds.
const (
	stopFilePrefix    = ".ori-evidence-stop-"
	stopRecordVersion = 1

	// DefaultStoppedMaxItems and DefaultStoppedMaxBytes are gateway-config/v2's
	// stopped-custody totals, used when a queue is opened without them.
	DefaultStoppedMaxItems = 10000
	DefaultStoppedMaxBytes = int64(256 << 20)
)

var (
	// ErrStoppedCustodyFull refuses an admission a stop covers beyond a
	// stopped-custody bound: it receives no custody and neither
	// acknowledgement, and nothing is evicted (gateway-evidence-carriage/v1).
	ErrStoppedCustodyFull = errors.New("evidence: stopped custody is at its bound")
	// errEntryStopped refuses to retire, archive or hold an entry in stopped
	// custody.
	errEntryStopped = errors.New("evidence: queued artifact is in stopped custody")
)

// StopRecord is one durable stop: the scope of a verified stop projection.
type StopRecord struct {
	V        int    `json:"v"`
	DeviceID string `json:"device_id"`
	Scope    string `json:"scope"`
	// AnchorEpochID is the stopped epoch; for an identity stop, the epoch of
	// its triggering artifact, kept as the projection carried it.
	AnchorEpochID string `json:"anchor_epoch_id"`
}

// stopName is the file a stop's scope names: one per device for an identity
// stop, one per device and epoch for an epoch stop.
func stopName(deviceID, scope, anchorEpochID string) string {
	if scope == StopScopeIdentity {
		anchorEpochID = ""
	}
	key, _ := json.Marshal([]string{deviceID, scope, anchorEpochID})
	sum := sha256.Sum256(key)
	return stopFilePrefix + hex.EncodeToString(sum[:])
}

func (r StopRecord) name() string { return stopName(r.DeviceID, r.Scope, r.AnchorEpochID) }

func validateStopRecord(r StopRecord) error {
	switch {
	case r.V != stopRecordVersion:
		return fmt.Errorf("unsupported version")
	case r.DeviceID == "":
		return fmt.Errorf("no device")
	case r.Scope != StopScopeEpoch && r.Scope != StopScopeIdentity:
		return fmt.Errorf("scope is neither epoch nor identity")
	case !lowerHexDigest(r.AnchorEpochID, "sha256:"):
		return fmt.Errorf("anchor_epoch_id is not a digest")
	}
	return nil
}

// stoppedBounds are the stopped-custody bounds of gateway-config/v2.
type stoppedBounds struct {
	items, deviceItems int
	bytes, deviceBytes int64
}

// newStoppedBounds applies the defaults to the bounds opts carries: the
// totals' defaults, and each per-device bound's, its total divided equally
// across the configured devices.
func newStoppedBounds(opts QueueOptions) stoppedBounds {
	b := stoppedBounds{
		items: opts.StoppedMaxItems, bytes: opts.StoppedMaxBytes,
		deviceItems: opts.StoppedDeviceMaxItems, deviceBytes: opts.StoppedDeviceMaxBytes,
	}
	if b.items <= 0 {
		b.items = DefaultStoppedMaxItems
	}
	if b.bytes <= 0 {
		b.bytes = DefaultStoppedMaxBytes
	}
	devices := max(len(opts.Devices), 1)
	if b.deviceItems <= 0 {
		b.deviceItems = max(b.items/devices, 1)
	}
	if b.deviceBytes <= 0 {
		b.deviceBytes = max(b.bytes/int64(devices), 1)
	}
	return b
}

// recordEpoch is the routing anchor_epoch_id of a device artifact, or "" when
// it carries none in its routing domain.
func recordEpoch(payload []byte) string {
	var routing struct {
		AnchorEpochID string `json:"anchor_epoch_id"`
	}
	if err := decodeRouting(payload, &routing); err != nil || !validAnchorEpochID(routing.AnchorEpochID) {
		return ""
	}
	return routing.AnchorEpochID
}

// coveredLocked reports whether a stop record covers an entry of device whose
// routing anchor_epoch_id is epoch.
func (q *DurableQueue) coveredLocked(device, epoch string) bool {
	if _, ok := q.stops[stopName(device, StopScopeIdentity, "")]; ok {
		return true
	}
	if epoch == "" {
		return false
	}
	_, ok := q.stops[stopName(device, StopScopeEpoch, epoch)]
	return ok
}

// stoppedRefusalLocked refuses an admission into stopped custody of a record
// of size encoded bytes for device beyond any stopped-custody bound.
func (q *DurableQueue) stoppedRefusalLocked(device string, size int64) error {
	b := q.stoppedBounds
	if q.stoppedItems+1 > b.items || q.stoppedBytes+size > b.bytes ||
		q.stoppedDeviceItems[device]+1 > b.deviceItems || q.stoppedDeviceBytes[device]+size > b.deviceBytes {
		return ErrStoppedCustodyFull
	}
	return nil
}

// stoppedFullLocked reports whether retained stopped custody has reached or
// exceeds any stopped-custody bound.
func (q *DurableQueue) stoppedFullLocked() bool {
	b := q.stoppedBounds
	if q.stoppedItems >= b.items || q.stoppedBytes >= b.bytes {
		return true
	}
	for device, items := range q.stoppedDeviceItems {
		if items >= b.deviceItems || q.stoppedDeviceBytes[device] >= b.deviceBytes {
			return true
		}
	}
	return false
}

// ApplyStop durably records a verified stop and moves every queued entry it
// covers into stopped custody, whatever the bound: custody already accepted
// is never revoked (gateway-evidence-carriage/v1). The stop record is
// committed first; until it is, nothing moves. A stop already recorded
// changes nothing. It is the only way custody is stopped, and it is called
// only with a verified stop projection whose disposition is staged.
func (q *DurableQueue) ApplyStop(stop Stop) error {
	if q == nil {
		return fmt.Errorf("evidence: nil durable queue")
	}
	record := StopRecord{V: stopRecordVersion, DeviceID: stop.DeviceID, Scope: stop.Scope, AnchorEpochID: stop.AnchorEpochID}
	if err := validateStopRecord(record); err != nil {
		return fmt.Errorf("evidence: invalid stop: %w", err)
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.returnStore {
		return fmt.Errorf("evidence: the return queue holds no stopped custody")
	}
	name := record.name()
	if _, ok := q.stops[name]; ok {
		return nil
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("evidence: encode stop record: %w", err)
	}
	err = q.writeFileAtomic(name, encoded)
	if !landed(err) {
		return err
	}
	q.stops[name] = record
	for _, id := range q.order {
		if q.stopped[id] {
			continue
		}
		key := q.laneOf[id]
		if !q.coveredLocked(key.Device, q.epochOf[id]) {
			continue
		}
		size := q.sizes[id]
		q.unindexActiveLocked(id, size)
		q.indexStoppedLocked(id, key, size)
	}
	return err
}

// IsStopped reports whether the queued entry id is in stopped custody.
func (q *DurableQueue) IsStopped(id string) bool {
	if q == nil {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.stopped[id]
}

// StoppedCustodyStatus is one device's lane that holds stopped custody, as
// gateway-evidence-carriage/v1 projects it.
type StoppedCustodyStatus struct {
	DeviceID string
	Lane     Lane
	// Scope is identity when an identity stop covers the device, since it
	// governs every entry of that device, and epoch otherwise.
	Scope string
	Count int
}

// stoppedStatusLocked lists every lane holding stopped custody, sorted by
// device then lane, and whether stopped custody is at or beyond a bound.
func (q *DurableQueue) stoppedStatusLocked() ([]StoppedCustodyStatus, bool) {
	out := make([]StoppedCustodyStatus, 0, len(q.stoppedLane))
	for key, count := range q.stoppedLane {
		scope := StopScopeEpoch
		if _, ok := q.stops[stopName(key.Device, StopScopeIdentity, "")]; ok {
			scope = StopScopeIdentity
		}
		out = append(out, StoppedCustodyStatus{DeviceID: key.Device, Lane: key.Lane, Scope: scope, Count: count})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].DeviceID != out[j].DeviceID {
			return out[i].DeviceID < out[j].DeviceID
		}
		return out[i].Lane < out[j].Lane
	})
	return out, q.stoppedFullLocked()
}

// indexStoppedLocked counts an entry toward stopped custody.
func (q *DurableQueue) indexStoppedLocked(id string, key LaneKey, size int64) {
	q.stopped[id] = true
	q.stoppedLane[key]++
	q.stoppedDeviceItems[key.Device]++
	q.stoppedDeviceBytes[key.Device] += size
	q.stoppedItems++
	q.stoppedBytes += size
}

// loadStops reads every stop record before any queue record is indexed, so
// each record is counted in the state the stops decide. One that is not a
// private regular file holding a valid stop under its own name fails the
// open, as a corrupt queue record does.
func (q *DurableQueue) loadStops(entries []fs.DirEntry) error {
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, stopFilePrefix) {
			continue
		}
		if q.returnStore {
			return fmt.Errorf("evidence: the return queue holds a stop record")
		}
		path := filepath.Join(q.dir, name)
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("evidence: inspect stop record: %w", err)
		}
		if info.Mode()&fs.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("evidence: stop record must be a regular file")
		}
		if info.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("evidence: stop record permissions are not private")
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("evidence: read stop record: %w", err)
		}
		var record StopRecord
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&record); err != nil || decoder.Decode(&struct{}{}) != io.EOF {
			return fmt.Errorf("evidence: corrupt stop record")
		}
		if err := validateStopRecord(record); err != nil {
			return fmt.Errorf("evidence: invalid stop record: %w", err)
		}
		if record.name() != name {
			return fmt.Errorf("evidence: stop record name does not match its scope")
		}
		q.stops[name] = record
	}
	return nil
}
