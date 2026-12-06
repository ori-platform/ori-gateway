// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/ori-platform/ori-gateway/internal/evidence/faults"
	"github.com/ori-platform/ori-gateway/internal/operatorsocket"
)

// errRenamedUnsynced is an atomic write whose file is in place but whose
// directory was not synced: the write landed, and may not survive a crash.
var errRenamedUnsynced = errors.New("evidence: record renamed into place, directory not synced")

// OperatorStore is the outbound queue's incidents as the operator socket
// reads and acknowledges them (gateway-operator-socket/v1). Each call reads
// what it reports under the queue lock and returns with it released, so the
// socket holds no lock while it waits on a client.
type OperatorStore struct {
	q *DurableQueue
}

// OperatorStore returns the queue's operator store.
func (q *DurableQueue) OperatorStore() OperatorStore {
	return OperatorStore{q: q}
}

var _ operatorsocket.Store = OperatorStore{}

// Readable reports whether the queue's store can be read: whether its own
// store_unavailable is clear. Incidents are read from memory, loaded whole at
// open; a store the queue's last write, removal or probe found failing is
// reported unreadable until the queue next succeeds.
func (s OperatorStore) Readable() bool {
	return !s.q.faults.Holds(faults.StoreUnavailable, s.q.faultSource)
}

// unavailableLocked is ErrStoreUnavailable while the queue holds its own
// store_unavailable. Each call checks it again under the queue lock, which
// orders it after any write that noted the fault: an acknowledgement whose
// directory sync failed is never reported, or answered, as durable.
func (s OperatorStore) unavailableLocked() error {
	if s.q.faults.Holds(faults.StoreUnavailable, s.q.faultSource) {
		return fmt.Errorf("%w: the outbound store holds store_unavailable", operatorsocket.ErrStoreUnavailable)
	}
	return nil
}

// Incidents returns up to limit incidents after after, in the socket's key
// order, and whether another exists after them.
func (s OperatorStore) Incidents(after *operatorsocket.Key, limit int) ([]operatorsocket.Entry, bool, error) {
	q := s.q
	q.mu.Lock()
	defer q.mu.Unlock()
	if err := s.unavailableLocked(); err != nil {
		return nil, false, err
	}
	var entries []operatorsocket.Entry
	for _, incident := range q.incidents {
		entry := operatorEntry(incident)
		if after == nil || operatorsocket.Compare(entry.Key, *after) > 0 {
			entries = append(entries, entry)
		}
	}
	slices.SortFunc(entries, func(a, b operatorsocket.Entry) int { return operatorsocket.Compare(a.Key, b.Key) })
	if len(entries) > limit {
		return entries[:limit], true, nil
	}
	return entries, false, nil
}

// IncidentMembers returns the incident's entry and up to limit member
// digests from start, in archive order, and whether it holds more.
func (s OperatorStore) IncidentMembers(key operatorsocket.Key, start, limit int) (operatorsocket.Entry, []string, bool, error) {
	q := s.q
	q.mu.Lock()
	defer q.mu.Unlock()
	if err := s.unavailableLocked(); err != nil {
		return operatorsocket.Entry{}, nil, false, err
	}
	incident, ok := q.incidents[operatorIncidentName(key)]
	if !ok {
		return operatorsocket.Entry{}, nil, false, operatorsocket.ErrUnknownIncident
	}
	if start >= len(incident.Members) {
		return operatorEntry(incident), nil, false, nil
	}
	end := min(start+limit, len(incident.Members))
	return operatorEntry(incident), slices.Clone(incident.Members[start:end]), end < len(incident.Members), nil
}

// Acknowledge records uid's acknowledgement at atMS on an unacknowledged
// incident, covering the members it holds, and returns once the record is
// durable; on an acknowledged incident it records nothing and returns the
// acknowledgement held. A failed write is ErrStoreUnavailable: one that
// failed after its record was in place leaves the acknowledgement recorded,
// and the queue reports it so from then on.
func (s OperatorStore) Acknowledge(key operatorsocket.Key, uid uint32, atMS int64) (operatorsocket.Entry, error) {
	q := s.q
	q.mu.Lock()
	defer q.mu.Unlock()
	if err := s.unavailableLocked(); err != nil {
		return operatorsocket.Entry{}, err
	}
	name := operatorIncidentName(key)
	incident, ok := q.incidents[name]
	if !ok {
		return operatorsocket.Entry{}, operatorsocket.ErrUnknownIncident
	}
	if incident.acknowledged() {
		return operatorEntry(incident), nil
	}
	next := incident
	next.Acknowledgement = &operatorsocket.Acknowledgement{AtMS: atMS, UID: uid, Count: len(incident.Members)}
	encoded, err := json.Marshal(next)
	if err != nil {
		return operatorsocket.Entry{}, fmt.Errorf("evidence: encode incident: %w", err)
	}
	err = q.writeFileAtomic(name, encoded)
	if err == nil || errors.Is(err, errRenamedUnsynced) {
		q.incidents[name] = next
	}
	if err != nil {
		return operatorsocket.Entry{}, fmt.Errorf("%w: %w", operatorsocket.ErrStoreUnavailable, err)
	}
	return operatorEntry(next), nil
}

func operatorIncidentName(key operatorsocket.Key) string {
	return incidentName(key.DeviceID, key.AnchorEpochID, ArtifactType(key.ArtifactType), key.RefusalStatus, key.Reason)
}

func operatorEntry(r IncidentRecord) operatorsocket.Entry {
	entry := operatorsocket.Entry{
		Key: operatorsocket.Key{
			DeviceID: r.DeviceID, AnchorEpochID: r.AnchorEpochID, ArtifactType: string(r.ArtifactType),
			RefusalStatus: r.RefusalStatus, Reason: r.Reason,
		},
		Count: len(r.Members), FirstRefusedAtMS: r.FirstRefusedAtMS, LastRefusedAtMS: r.LastRefusedAtMS,
		FirstDigest: r.Members[0], LatestDigest: r.Members[len(r.Members)-1],
	}
	if r.acknowledged() {
		ack := *r.Acknowledgement
		entry.Acknowledgement = &ack
	}
	return entry
}
