// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/ori-platform/ori-gateway/internal/evidence/refusal"
	"github.com/ori-platform/ori-gateway/internal/operatorsocket"
)

// The incident archive (gateway-evidence-carriage/v1, incidents): an archived
// refusal leaves its lane and becomes a member of exactly one incident, which
// keeps its metadata and the digest of every distinct member, never the
// bytes, which the authority holds. Each incident is one private file in the
// outbound queue directory, named for its key, written atomically. Nothing is
// ever removed from it: it grows by one digest for each distinct refusal the
// authority retained, which the authority's per-identity allowance bounds.
const (
	incidentFilePrefix    = ".ori-evidence-incident-"
	incidentRecordVersion = 1
)

// IncidentRecord is one incident: the archived refusals that share its
// device, epoch, artifact type, refusal status and reason.
type IncidentRecord struct {
	V                int          `json:"v"`
	DeviceID         string       `json:"device_id"`
	AnchorEpochID    string       `json:"anchor_epoch_id"`
	ArtifactType     ArtifactType `json:"artifact_type"`
	RefusalStatus    int          `json:"refusal_status"`
	Reason           string       `json:"reason"`
	FirstRefusedAtMS int64        `json:"first_refused_at_ms"`
	LastRefusedAtMS  int64        `json:"last_refused_at_ms"`
	// Members are the distinct member digests in archive order: the first
	// is first_digest, the last latest_digest, and their number count.
	Members []string `json:"members"`
	// Acknowledgement is the last acknowledgement recorded through the
	// operator socket (gateway-operator-socket/v1), absent if none was. It
	// covers the members the incident held when it was recorded, its count;
	// a distinct member archived afterwards reopens the incident, which is
	// then unacknowledged (acknowledged). A record without one is written as
	// an earlier release wrote it.
	Acknowledgement *operatorsocket.Acknowledgement `json:"acknowledgement,omitempty"`
}

// acknowledged reports whether the incident is acknowledged: whether its
// acknowledgement covers every member it holds.
func (r IncidentRecord) acknowledged() bool {
	return r.Acknowledgement != nil && r.Acknowledgement.Count == len(r.Members)
}

// incidentName is the file an incident's key names.
func incidentName(deviceID, anchorEpochID string, kind ArtifactType, status int, reason string) string {
	key, _ := json.Marshal([]any{deviceID, anchorEpochID, string(kind), status, reason})
	sum := sha256.Sum256(key)
	return incidentFilePrefix + hex.EncodeToString(sum[:])
}

func (r IncidentRecord) name() string {
	return incidentName(r.DeviceID, r.AnchorEpochID, r.ArtifactType, r.RefusalStatus, r.Reason)
}

// validateIncident checks a record read back from disk.
func validateIncident(r IncidentRecord) error {
	switch {
	case r.V != incidentRecordVersion:
		return fmt.Errorf("unsupported version")
	case r.DeviceID == "":
		return fmt.Errorf("no device")
	case r.AnchorEpochID != "" && !lowerHexDigest(r.AnchorEpochID, "sha256:"):
		return fmt.Errorf("anchor_epoch_id is not a digest")
	case !validOutboundArtifactType(r.ArtifactType):
		return fmt.Errorf("artifact type outside the outbound vocabulary")
	case !refusal.Archives(r.RefusalStatus, r.Reason):
		return fmt.Errorf("refusal %d %q does not archive", r.RefusalStatus, r.Reason)
	case len(r.Members) == 0:
		return fmt.Errorf("no members")
	case r.FirstRefusedAtMS <= 0 || r.LastRefusedAtMS < r.FirstRefusedAtMS:
		return fmt.Errorf("refusal times out of order")
	case r.Acknowledgement != nil && (r.Acknowledgement.AtMS <= 0 || r.Acknowledgement.Count < 1 || r.Acknowledgement.Count > len(r.Members)):
		return fmt.Errorf("acknowledgement covers members the incident does not hold")
	}
	seen := make(map[string]bool, len(r.Members))
	for _, digest := range r.Members {
		if !lowerHexDigest(digest, "sha256:") || seen[digest] {
			return fmt.Errorf("member digests are not distinct sha256 digests")
		}
		seen[digest] = true
	}
	return nil
}

// Archive moves the queued artifact id out of its lane into the incident its
// verified retention names: the incident, with the artifact's digest added,
// is committed first, and only then is the queue record, with any hold or
// back-off of it, removed. If either step fails the record stays queued, and
// an identical retry archives it again: a digest already a member changes
// nothing. An archive is not a handoff, even of a registration.
func (q *DurableQueue) Archive(id string, retained Retention) error {
	if q == nil {
		return fmt.Errorf("evidence: nil durable queue")
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	record, ok := q.entries[id]
	if !ok {
		return ErrArtifactNotFound
	}
	if q.stopped[id] {
		// Stopping performs no archive (evidence-transport/v2).
		return errEntryStopped
	}
	digest := payloadDigest(record.Payload)
	if retained.ArtifactDigest != digest || retained.ArtifactType != record.Type || retained.DeviceID != recordDevice(record.Payload) {
		return fmt.Errorf("evidence: retention does not name the queued artifact")
	}
	key := IncidentRecord{
		V: incidentRecordVersion, DeviceID: retained.DeviceID, AnchorEpochID: retained.AnchorEpochID,
		ArtifactType: record.Type, RefusalStatus: retained.RefusalStatus, Reason: retained.Reason,
	}
	if err := q.archiveMemberLocked(key, digest); err != nil {
		return err
	}
	err := q.removeLocked(id, false)
	q.noteStore(err)
	return err
}

// archiveMemberLocked adds digest to the incident key names, creating it,
// and commits it. A digest already a member changes nothing. A distinct
// member reopens an acknowledged incident, since its acknowledgement no
// longer covers every member; an acknowledgement and an archive are ordered
// one against the other under the queue lock. The caller holds q.mu.
func (q *DurableQueue) archiveMemberLocked(key IncidentRecord, digest string) error {
	name := key.name()
	incident, exists := q.incidents[name]
	if exists && slices.Contains(incident.Members, digest) {
		return nil
	}
	now := q.now().UnixMilli()
	next := incident
	if !exists {
		next = key
		next.Members = nil
		next.Acknowledgement = nil
		next.FirstRefusedAtMS = now
	}
	next.Members = append(slices.Clone(next.Members), digest)
	next.LastRefusedAtMS = max(now, next.FirstRefusedAtMS)
	encoded, err := json.Marshal(next)
	if err != nil {
		return fmt.Errorf("evidence: encode incident: %w", err)
	}
	err = q.writeFileAtomic(name, encoded)
	if !landed(err) {
		return err
	}
	q.incidents[name] = next
	return err
}

// statusSnapshot is the queue's counts and every incident's summary as the
// last section of the queue lock left them, read without the lock. Each view
// is built whole under that lock, so an archive, which adds a member and
// removes its record under it, is seen either wholly before or wholly after:
// an archived instance is never both pending and a member. A re-offer of a
// member's bytes is queued like any admission and counted as pending while
// the incident stays unchanged (gateway-evidence-carriage/v1: archiving a
// digest that is already a member changes no field). Pending and the lane
// counts are active entries only; stopped custody is reported apart, with
// whether it is at or beyond a stopped-custody bound, from the same view.
// The caller gets its own copies of the view's map and lists.
func (q *DurableQueue) statusSnapshot() queueSnapshot {
	v := q.mu.View()
	v.lanes = maps.Clone(v.lanes)
	v.incidents = slices.Clone(v.incidents)
	v.stopped = slices.Clone(v.stopped)
	return v
}

// snapshotLocked is the queue's status as site health reads it; q.mu is
// held.
func (q *DurableQueue) snapshotLocked() queueSnapshot {
	counts := make(map[LaneKey]int, len(q.laneItems))
	maps.Copy(counts, q.laneItems)
	names := make([]string, 0, len(q.incidents))
	for name := range q.incidents {
		names = append(names, name)
	}
	sortIncidentNames(names, q.incidents)
	incidents := make([]IncidentStatus, 0, len(names))
	for _, name := range names {
		incident := q.incidents[name]
		if incident.acknowledged() {
			// An acknowledged incident leaves the site-health incidents
			// and stops degrading the gateway (gateway-evidence-carriage/v1).
			continue
		}
		incidents = append(incidents, IncidentStatus{
			DeviceID: incident.DeviceID, AnchorEpochID: incident.AnchorEpochID, ArtifactType: incident.ArtifactType,
			RefusalStatus: incident.RefusalStatus, Reason: incident.Reason, Count: len(incident.Members),
			FirstRefusedAtMS: incident.FirstRefusedAtMS, LastRefusedAtMS: incident.LastRefusedAtMS,
			FirstDigest: incident.Members[0], LatestDigest: incident.Members[len(incident.Members)-1],
		})
	}
	stopped, full := q.stoppedStatusLocked()
	return queueSnapshot{
		pending: q.activeItems, lanes: counts, incidents: incidents, stopped: stopped, stoppedFull: full,
		keepsIncompatible: len(q.kept) > 0,
	}
}

// queueSnapshot is the queue's status, built under one lock.
type queueSnapshot struct {
	pending     int
	lanes       map[LaneKey]int
	incidents   []IncidentStatus
	stopped     []StoppedCustodyStatus
	stoppedFull bool
	// keepsIncompatible is whether the return store keeps an incompatible
	// artifact.
	keepsIncompatible bool
}

// sortIncidentNames orders incidents by first refusal time, then by name.
func sortIncidentNames(names []string, incidents map[string]IncidentRecord) {
	sort.Slice(names, func(i, j int) bool {
		a, b := incidents[names[i]], incidents[names[j]]
		if a.FirstRefusedAtMS == b.FirstRefusedAtMS {
			return names[i] < names[j]
		}
		return a.FirstRefusedAtMS < b.FirstRefusedAtMS
	})
}

// Incidents is every incident, ordered by first refusal time.
func (q *DurableQueue) Incidents() []IncidentRecord {
	if q == nil {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	names := make([]string, 0, len(q.incidents))
	for name := range q.incidents {
		names = append(names, name)
	}
	sortIncidentNames(names, q.incidents)
	out := make([]IncidentRecord, 0, len(names))
	for _, name := range names {
		incident := q.incidents[name]
		incident.Members = slices.Clone(incident.Members)
		out = append(out, incident)
	}
	return out
}

// loadIncidents reads every incident file. One that is not a private regular
// file holding a valid incident under its own name fails the open, as a
// corrupt queue record does.
func (q *DurableQueue) loadIncidents(names []string) error {
	for _, name := range names {
		path := filepath.Join(q.dir, name)
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("evidence: inspect incident record: %w", err)
		}
		if info.Mode()&fs.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("evidence: incident record must be a regular file")
		}
		if info.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("evidence: incident record permissions are not private")
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("evidence: read incident record: %w", err)
		}
		var record IncidentRecord
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&record); err != nil || decoder.Decode(&struct{}{}) != io.EOF {
			return fmt.Errorf("evidence: corrupt incident record")
		}
		if err := validateIncident(record); err != nil {
			return fmt.Errorf("evidence: invalid incident record: %w", err)
		}
		if record.name() != name {
			return fmt.Errorf("evidence: incident record name does not match its key")
		}
		q.incidents[name] = record
	}
	return nil
}

func isIncidentFile(name string) bool {
	return strings.HasPrefix(name, incidentFilePrefix)
}
