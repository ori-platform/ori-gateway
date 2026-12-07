// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Declared carriage on the return path (gateway-evidence-carriage/v1, Return
// order is per device). A device's declared inbound carriage contract decides
// which of its authority artifacts enter its return lane: gateway-api/v1
// carries every authority artifact but an evidence disposition, and
// gateway-evidence-carriage/v1 carries all of them. An artifact the
// declaration cannot carry is kept in the return store outside every lane.
//
// Whether an entry is kept is never stored: it follows from the entry's type
// and its device's declaration, so a changed declaration moves the entries it
// cannot carry out of the lane by itself, each held once, in its place in
// the order the gateway received it. A configured device's declaration is
// its configuration's. A device not configured is staged as under its
// declaration when it was removed, which only its carriage record still
// holds: one private file per device in the return store directory, named
// for the SHA-256 of its device_id, holding exactly the declared contract.
// Every configured device's record is written at open, so it is the
// declaration the device was last configured under. A device with no record
// is gateway-api/v1, as an absent declaration is.
//
// Restaging is the one write a declaration change needs: kept artifacts
// staged again go after the entries already in the lane, in the order the
// gateway received them, so each is rewritten under a new queue sequence,
// last first. A start that stops part-way leaves the rest in front of those
// already rewritten, still in arrival order, and the next start, finding the
// record not yet updated, restages them all again. The record is written only
// once every restage has committed.
const (
	carriageRecordPrefix = ".ori-evidence-carriage-"

	carriageGatewayAPI = "gateway-api/v1"
	carriageVersioned  = "gateway-evidence-carriage/v1"
)

func carriageRecordName(device string) string {
	sum := sha256.Sum256([]byte(device))
	return carriageRecordPrefix + hex.EncodeToString(sum[:])
}

// carriesLocked reports whether device's declared inbound carriage contract
// carries an authority artifact of kind. The caller holds q.mu.
func (q *DurableQueue) carriesLocked(device string, kind ArtifactType) bool {
	return kind != artifactEvidenceDisposition || q.declaresVersionedLocked(device)
}

// declaresVersionedLocked reports whether device's declaration in force is
// gateway-evidence-carriage/v1: its configuration's when it is configured,
// and otherwise the one its carriage record holds from when it was removed.
func (q *DurableQueue) declaresVersionedLocked(device string) bool {
	if q.configured == nil || q.configured[device] {
		return q.versioned[device]
	}
	return q.carriage[carriageRecordName(device)] == carriageVersioned
}

// loadCarriage reads every carriage record in the return store directory.
// Anything that is not a private regular file holding exactly one of the two
// contracts, under a well-formed name, fails the open.
func (q *DurableQueue) loadCarriage() error {
	entries, err := os.ReadDir(q.dir)
	if err != nil {
		return fmt.Errorf("evidence: read carriage records: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, carriageRecordPrefix) {
			continue
		}
		suffix := strings.TrimPrefix(name, carriageRecordPrefix)
		if decoded, err := hex.DecodeString(suffix); err != nil || len(decoded) != sha256.Size || hex.EncodeToString(decoded) != suffix {
			return fmt.Errorf("evidence: unexpected carriage record name")
		}
		info, err := entry.Info()
		if err != nil {
			return fmt.Errorf("evidence: inspect carriage record: %w", err)
		}
		if info.Mode()&fs.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("evidence: carriage record must be a regular file")
		}
		if info.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("evidence: carriage record permissions are not private")
		}
		raw, err := os.ReadFile(filepath.Join(q.dir, name))
		if err != nil {
			return fmt.Errorf("evidence: read carriage record: %w", err)
		}
		if declared := string(raw); declared != carriageGatewayAPI && declared != carriageVersioned {
			return fmt.Errorf("evidence: carriage record holds no known contract")
		}
		q.carriage[name] = string(raw)
	}
	return nil
}

// applyCarriage brings the return store to each configured device's
// declaration, once its records are loaded: a device declared
// gateway-evidence-carriage/v1 whose record still holds gateway-api/v1 has its
// kept artifacts restaged, and then every configured device's record is
// written where it differs. Nothing is written for a device that is not
// configured: its record stays the declaration it was removed under.
func (q *DurableQueue) applyCarriage() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	devices := make([]string, 0, len(q.configured))
	for device := range q.configured {
		devices = append(devices, device)
	}
	slices.Sort(devices)
	for _, device := range devices {
		want := carriageGatewayAPI
		if q.versioned[device] {
			want = carriageVersioned
		}
		name := carriageRecordName(device)
		if q.carriage[name] == want {
			continue
		}
		if want == carriageVersioned && q.carriage[name] == carriageGatewayAPI {
			if err := q.restageLocked(device); err != nil {
				return err
			}
		}
		err := q.writeFileAtomic(name, []byte(want))
		if landed(err) {
			q.carriage[name] = want
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// restageLocked stages device's kept artifacts again, after every entry
// already in its lane, in the order the gateway received them: each is
// rewritten, byte for byte, under a new queue sequence, the last first. A new
// sequence can be a digit longer, so a restage that would take the store
// above its byte bound is refused before anything is written, and the store
// does not open, as one found above its bounds does not.
func (q *DurableQueue) restageLocked(device string) error {
	plan := q.restagePlanLocked(device)
	grown := q.bytes
	for _, w := range plan {
		record := q.entries[w.id]
		record.QueueSeq = w.seq
		encoded, err := json.Marshal(record)
		if err != nil {
			return fmt.Errorf("evidence: encode restaged record: %w", err)
		}
		grown += int64(len(encoded)) - q.sizes[w.id]
	}
	if grown > q.maxBytes {
		return fmt.Errorf("evidence: restaging would take the return store above its byte bound")
	}
	for _, w := range plan {
		if err := q.resequenceLocked(w.id, w.seq); err != nil {
			return err
		}
	}
	q.nextSeq += int64(len(plan))
	q.sortOrder()
	return nil
}

// restageWrite is one record a restage rewrites, and its new sequence.
type restageWrite struct {
	id  string
	seq int64
}

// restagePlanLocked returns the writes a restage of device makes, in the
// order it makes them: its kept artifacts, in arrival order, take the next
// sequences, and are written the last first, so any prefix of the plan
// leaves those not yet written in front, in arrival order.
func (q *DurableQueue) restagePlanLocked(device string) []restageWrite {
	var ids []string
	for _, id := range q.order {
		if q.laneOf[id].Device == device && q.entries[id].Type == artifactEvidenceDisposition {
			ids = append(ids, id)
		}
	}
	plan := make([]restageWrite, 0, len(ids))
	for i, id := range slices.Backward(ids) {
		plan = append(plan, restageWrite{id, q.nextSeq + int64(i)})
	}
	return plan
}

// resequenceLocked durably rewrites one lane entry's record under seq and
// recounts its encoded size.
func (q *DurableQueue) resequenceLocked(id string, seq int64) error {
	record := q.entries[id]
	record.QueueSeq = seq
	encoded, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("evidence: encode restaged record: %w", err)
	}
	if err := q.writeRecord(record, encoded); err != nil {
		return err
	}
	q.entries[id] = record
	key, delta := q.laneOf[id], int64(len(encoded))-q.sizes[id]
	q.sizes[id] += delta
	q.bytes += delta
	q.laneBytes[key] += delta
	q.deviceBytes[key.Device] += delta
	return nil
}

// recordRemovedCarriageLocked writes gateway-api/v1 as the carriage record of
// device, which is not configured, when it has none: the declaration its
// artifacts are already staged under. A record it has is left as it is. The
// caller holds q.mu.
func (q *DurableQueue) recordRemovedCarriageLocked(device string) error {
	name := carriageRecordName(device)
	if _, ok := q.carriage[name]; ok {
		return nil
	}
	err := q.writeFileAtomic(name, []byte(carriageGatewayAPI))
	if !landed(err) {
		return err
	}
	q.carriage[name] = carriageGatewayAPI
	return err
}

// keepsIncompatible reports whether the store keeps an artifact outside every
// lane, which return_path_incompatible reports.
func (q *DurableQueue) keepsIncompatible() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.kept) > 0
}
