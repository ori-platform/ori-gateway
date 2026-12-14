// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package site

import (
	"encoding/json"
	"sync"
	"time"
)

type NodeHeartbeat struct {
	DeviceID string `json:"device_id"`
	Status   string `json:"status"`
	// LastSeenMS is the runtime's own clock, shown as reported. It never
	// decides whether the node is still reporting.
	LastSeenMS int64 `json:"last_seen_ms"`
	// GatewaySeen is when the gateway last accepted a heartbeat from the
	// node, on its wall clock, for display only. The registry stamps it.
	GatewaySeen    int64    `json:"gateway_seen_ms"`
	ActiveTriggers []string `json:"active_triggers"`
	// DegradationReasons is nil when the heartbeat omitted the field. It is
	// never normalised to an empty slice: absent and present-empty are
	// different states, and the latter is malformed.
	DegradationReasons []string         `json:"degradation_reasons,omitempty"`
	Posture            *SiteNodePosture `json:"posture,omitempty"`
	Evidence           *NodeEvidence    `json:"evidence,omitempty"`
	// ExportSeverity is the severity last read from the node's runtime health
	// export, kept by the registry across heartbeats and eviction: only a
	// later export reading changes it. It is not a projected member.
	ExportSeverity string `json:"-"`
	// receivedMono is the same receipt on the registry's monotonic clock.
	// Liveness, silence and eviction are measured on it alone.
	receivedMono time.Duration
	// advancedMono is the receipt, on the same clock, of the latest heartbeat
	// whose last_seen_ms was greater than the previous heartbeat's: when the
	// node's report last moved. A live runtime's last_seen_ms advances on
	// every heartbeat, so a report that stops moving is stale.
	advancedMono time.Duration
}

// receiptClock reads the wall clock and a monotonic clock separately. A
// node's receipt age decides whether it is still reporting, and is measured
// on the monotonic clock alone: a wall clock that steps forward never makes a
// reporting node look silent, and one that steps back never hides a silence.
// The wall reading only shows when a heartbeat was received.
type receiptClock struct {
	wall func() time.Time
	mono func() time.Duration
}

func systemReceiptClock() receiptClock {
	origin := time.Now()
	return receiptClock{wall: time.Now, mono: func() time.Duration { return time.Since(origin) }}
}

type Registry struct {
	mu    sync.Mutex
	nodes map[string]NodeHeartbeat
	// evidence outlives individual heartbeats: it remembers recent chain
	// heads per device so truncation/rollback stays detectable and sticky.
	evidence map[string]*evidenceTrack
	// exportSeverity is the severity last read from each device's health
	// export. A heartbeat never carries one, so it outlives every heartbeat
	// and eviction, bounded like the registry by the configured devices.
	exportSeverity map[string]string
	// projections holds the last remote health projection each device's
	// health export carried, with its wall-clock receipt. Like
	// exportSeverity it outlives heartbeats and eviction and is bounded by
	// the configured devices.
	projections map[string]heldProjection
	// silentCritical holds the devices EvictStale has retained as critical
	// since their last heartbeat, so the retention is reported once.
	silentCritical map[string]struct{}
	// restoredHeartbeat holds the devices whose heartbeat status the
	// retained-critical store restored critical at this start, until the
	// device's next accepted heartbeat replaces it. A restored device is not
	// observed: only an accepted heartbeat registers a node.
	restoredHeartbeat map[string]struct{}
	// heard and exportRead hold the devices the gateway has accepted a
	// heartbeat, or an export reading, from since it started: a restored
	// source never replaces such an observation.
	heard      map[string]struct{}
	exportRead map[string]struct{}
	// retainedGeneration counts the changes of any device's retained-critical
	// sources, so a store write knows which state it carries.
	retainedGeneration uint64
	// retainedChanged, when set, is told after each such change. It never
	// blocks.
	retainedChanged func()
	// clock stamps each heartbeat's receipt.
	clock receiptClock
}

// RetainedSources are a device's sources of a critical projection held while
// it is silent (gateway-api/v2 Site Health, Eviction): its heartbeat status
// retained critical, and a critical export floor.
type RetainedSources struct {
	Heartbeat bool
	Export    bool
}

// Any reports whether either source is in force.
func (s RetainedSources) Any() bool { return s.Heartbeat || s.Export }

// retainedSourcesLocked is deviceID's sources now, with r.mu held.
func (r *Registry) retainedSourcesLocked(deviceID string) RetainedSources {
	node, registered := r.nodes[deviceID]
	_, restored := r.restoredHeartbeat[deviceID]
	return RetainedSources{
		Heartbeat: (registered && node.Status == NodeStatusCritical) || restored,
		Export:    r.exportSeverity[deviceID] == ExportSeverityCritical,
	}
}

// noteRetainedChangeLocked counts a change of deviceID's sources from before,
// with r.mu held, and returns the function to call once r.mu is released, or
// nil when nothing changed.
func (r *Registry) noteRetainedChangeLocked(deviceID string, before RetainedSources) func() {
	if r.retainedSourcesLocked(deviceID) == before {
		return nil
	}
	r.retainedGeneration++
	return r.retainedChanged
}

// SetRetainedChanged sets the function told after each change of a device's
// retained-critical sources. It must not block.
func (r *Registry) SetRetainedChanged(changed func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.retainedChanged = changed
}

// RetainedCritical returns the sources in force for each of devices, only
// those with one, and the generation of that state.
func (r *Registry) RetainedCritical(devices []string) (map[string]RetainedSources, uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]RetainedSources)
	for _, deviceID := range devices {
		if sources := r.retainedSourcesLocked(deviceID); sources.Any() {
			out[deviceID] = sources
		}
	}
	return out, r.retainedGeneration
}

// RetainedGeneration is the generation of the retained-critical state now.
func (r *Registry) RetainedGeneration() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.retainedGeneration
}

// RestoreRetainedCritical restores each source the retained-critical store
// recorded, for the devices the caller has admitted, except over an
// observation accepted since the start: a device heard from keeps its
// heartbeat source as its heartbeat set it, and a device whose export was
// read keeps its export source as that reading set it. Each source is
// decided on its own, and only its severity is restored.
func (r *Registry) RestoreRetainedCritical(entries map[string]RetainedSources) {
	r.mu.Lock()
	var notify []func()
	for deviceID, sources := range entries {
		before := r.retainedSourcesLocked(deviceID)
		if _, heard := r.heard[deviceID]; sources.Heartbeat && !heard {
			r.restoredHeartbeat[deviceID] = struct{}{}
		}
		if _, read := r.exportRead[deviceID]; sources.Export && !read {
			r.exportSeverity[deviceID] = ExportSeverityCritical
			if hb, ok := r.nodes[deviceID]; ok {
				hb.ExportSeverity = ExportSeverityCritical
				r.nodes[deviceID] = hb
			}
		}
		if changed := r.noteRetainedChangeLocked(deviceID, before); changed != nil {
			notify = append(notify, changed)
		}
	}
	r.mu.Unlock()
	for _, changed := range notify {
		changed()
	}
}

func NewRegistry() *Registry {
	return newRegistry(systemReceiptClock())
}

// NewRegistryWithClock is NewRegistry with the receipt clock's two readings
// supplied: wall for the displayed receipt time, mono for receipt age. A test
// moves them apart to step the wall clock.
func NewRegistryWithClock(wall func() time.Time, mono func() time.Duration) *Registry {
	return newRegistry(receiptClock{wall: wall, mono: mono})
}

func newRegistry(clock receiptClock) *Registry {
	return &Registry{
		nodes:          map[string]NodeHeartbeat{},
		evidence:       map[string]*evidenceTrack{},
		exportSeverity: map[string]string{},
		projections:    map[string]heldProjection{},
		silentCritical: map[string]struct{}{},
		clock:          clock,

		restoredHeartbeat: map[string]struct{}{},
		heard:             map[string]struct{}{},
		exportRead:        map[string]struct{}{},
	}
}

// Upsert records an accepted heartbeat, stamping its receipt on both of the
// registry's clocks: the registry is where the gateway observes the node.
func (r *Registry) Upsert(heartbeat NodeHeartbeat) {
	if heartbeat.ActiveTriggers == nil {
		heartbeat.ActiveTriggers = []string{}
	}
	r.mu.Lock()
	changed := r.upsertLocked(heartbeat)
	r.mu.Unlock()
	if changed != nil {
		changed()
	}
}

// upsertLocked is Upsert with r.mu held. It returns the function to tell of
// a change of the device's retained-critical sources, or nil.
func (r *Registry) upsertLocked(heartbeat NodeHeartbeat) func() {
	before := r.retainedSourcesLocked(heartbeat.DeviceID)
	// The heartbeat replaces the device's heartbeat source, a restored one
	// included.
	r.heard[heartbeat.DeviceID] = struct{}{}
	delete(r.restoredHeartbeat, heartbeat.DeviceID)
	heartbeat.GatewaySeen = r.clock.wall().UnixMilli()
	heartbeat.receivedMono = r.clock.mono()
	heartbeat.advancedMono = heartbeat.receivedMono
	// A report moves when last_seen_ms passes the previous heartbeat's, not
	// the highest ever seen: a runtime clock stepped back once moves again
	// with its next heartbeat.
	if previous, ok := r.nodes[heartbeat.DeviceID]; ok && heartbeat.LastSeenMS <= previous.LastSeenMS {
		heartbeat.advancedMono = previous.advancedMono
	}
	if heartbeat.Evidence != nil {
		track, ok := r.evidence[heartbeat.DeviceID]
		if !ok {
			track = &evidenceTrack{}
			r.evidence[heartbeat.DeviceID] = track
		}
		enriched := track.observe(*heartbeat.Evidence)
		heartbeat.Evidence = &enriched
	} else if track, ok := r.evidence[heartbeat.DeviceID]; ok {
		// Evidence omitted by a device with evidence history: keep the
		// evidence surface with Available=false so the projection degrades
		// instead of silently forgetting the chain.
		missing := track.observeMissing()
		heartbeat.Evidence = &missing
	}
	// A heartbeat replaces the node's record, posture included, but not the
	// severity its health export last read: a heartbeat says nothing about
	// it, so a critical export is never folded by the next heartbeat.
	heartbeat.ExportSeverity = r.exportSeverity[heartbeat.DeviceID]
	r.nodes[heartbeat.DeviceID] = heartbeat
	delete(r.silentCritical, heartbeat.DeviceID)
	return r.noteRetainedChangeLocked(heartbeat.DeviceID, before)
}

func (r *Registry) Snapshot() []NodeHeartbeat {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.snapshotLocked()
}

// snapshotLocked is Snapshot, with r.mu held.
func (r *Registry) snapshotLocked() []NodeHeartbeat {
	out := make([]NodeHeartbeat, 0, len(r.nodes))
	for _, hb := range r.nodes {
		// Every reference-type field must be copied here, not just the
		// pointers. A NodeHeartbeat value copy duplicates a slice header
		// and shares its backing array, so a caller mutating what it
		// received would reach back into registry state.
		hb.ActiveTriggers = cloneStrings(hb.ActiveTriggers)
		hb.DegradationReasons = cloneStrings(hb.DegradationReasons)
		hb.Posture = cloneSiteNodePosture(hb.Posture)
		if hb.Evidence != nil {
			e := *hb.Evidence
			hb.Evidence = &e
		}
		out = append(out, hb)
	}
	return out
}

// snapshotWithExportSeverity returns Snapshot and a copy of every recorded
// export severity, taken under one lock, so a projection reads both at the
// same moment, the severity of a device with no node included.
// The duration returned is the registry's monotonic clock at the snapshot, to
// measure each node's receipt age against.
func (r *Registry) snapshotWithExportSeverity() ([]NodeHeartbeat, map[string]string, map[string]bool, time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.snapshotWithExportSeverityLocked()
}

// snapshotWithExportSeverityLocked is snapshotWithExportSeverity with r.mu
// held.
func (r *Registry) snapshotWithExportSeverityLocked() ([]NodeHeartbeat, map[string]string, map[string]bool, time.Duration) {
	// A restored heartbeat source is held only for a device not heard from
	// since the start, which therefore has no node.
	restored := make(map[string]bool, len(r.restoredHeartbeat))
	for deviceID := range r.restoredHeartbeat {
		restored[deviceID] = true
	}
	// Copied under the lock with nodes, so a projection never pairs a node
	// set with a later severity. An explicit loop, not maps.Clone, so the
	// race detector sees the read (TestProjectionReadsSeverityUnderTheLock).
	// Only a reading is recorded, never an empty severity.
	severity := make(map[string]string, len(r.exportSeverity))
	for deviceID, value := range r.exportSeverity {
		if value != "" {
			severity[deviceID] = value
		}
	}
	return r.snapshotLocked(), severity, restored, r.clock.mono()
}

// cloneStrings copies a string slice, preserving nil. The nil/empty
// distinction is load-bearing for DegradationReasons — absent and
// present-empty are different states on the wire — and harmless for
// ActiveTriggers, which Upsert normalises to empty anyway.
func cloneStrings(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

// cloneSiteNodePosture returns a deep copy so callers cannot mutate registry state.
func cloneSiteNodePosture(p *SiteNodePosture) *SiteNodePosture {
	if p == nil {
		return nil
	}
	clone := &SiteNodePosture{ExportSeverity: p.ExportSeverity}
	if p.BrokerHardening != nil {
		b := *p.BrokerHardening
		clone.BrokerHardening = &b
	}
	if p.Encryption != nil {
		e := *p.Encryption
		clone.Encryption = &e
	}
	if p.AlertOutbox != nil {
		a := *p.AlertOutbox
		clone.AlertOutbox = &a
	}
	return clone
}

// UpsertPosture records the severity a health export read, when the posture
// carries one, which the device keeps until a later export reading, and
// updates the posture for an already-registered node. The severity is
// recorded even while the device is not registered, such as a fetch that
// returns after its node was evicted, so its next heartbeat carries it; the
// posture itself is not. The caller passes only configured devices, whose
// heartbeats alone reach the registry, so the record stays bounded by them.
func (r *Registry) UpsertPosture(deviceID string, posture SiteNodePosture) {
	r.UpsertHealthExport(deviceID, posture, nil)
}

// UpsertHealthExport is UpsertPosture, and holds projection as the device's
// remote health projection, stamped with the registry's wall clock, under the
// same lock: a reader never pairs the projection with another export's
// severity. Only the last reading's projection is held: a reading with none
// forgets the one held. projection is runtimeclient.HealthSnapshot.Projection.
func (r *Registry) UpsertHealthExport(deviceID string, posture SiteNodePosture, projection json.RawMessage) {
	r.mu.Lock()
	before := r.retainedSourcesLocked(deviceID)
	if posture.ExportSeverity != "" {
		// A reading replaces the device's export source, a restored one
		// included.
		r.exportSeverity[deviceID] = posture.ExportSeverity
		r.exportRead[deviceID] = struct{}{}
	}
	if projection != nil {
		r.projections[deviceID] = holdProjection(projection, r.clock.wall().UnixMilli())
	} else {
		delete(r.projections, deviceID)
	}
	if hb, ok := r.nodes[deviceID]; ok {
		hb.ExportSeverity = r.exportSeverity[deviceID]
		hb.Posture = &posture
		r.nodes[deviceID] = hb
	}
	changed := r.noteRetainedChangeLocked(deviceID, before)
	r.mu.Unlock()
	if changed != nil {
		changed()
	}
}

// ForgetProjection forgets deviceID's held projection: a health export that
// failed leaves no reading the projection could still stand for.
func (r *Registry) ForgetProjection(deviceID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.projections, deviceID)
}

// EvictStale removes the nodes the gateway has accepted no heartbeat from for
// longer than ttl, measured on the registry's monotonic receipt clock, and
// returns them. A node exactly at the TTL boundary is retained. A node's own
// last_seen_ms never decides it: a reporting node whose clock is wrong is
// still reporting. A node whose last heartbeat or health export read critical
// is never evicted: see EvictStaleRetainingCritical.
func (r *Registry) EvictStale(ttl time.Duration) []NodeHeartbeat {
	evicted, _ := r.EvictStaleRetainingCritical(ttl)
	return evicted
}

// EvictStaleRetainingCritical evicts as EvictStale does, except that a node
// whose last accepted heartbeat was critical, or whose health export last
// read critical, stays in the registry, stale and critical, until it reports
// again (and, for the export, until a later export reads otherwise): silence
// after critical may be the failure itself, and a projection must not fold
// critical. retained lists the nodes first found silent by this call, so the
// caller can report each silence once.
// The retention is bounded by the configured devices, the only ones whose
// heartbeats reach the registry; a decommissioned node is cleared by removing
// it from gateway.device_ids and restarting the gateway.
func (r *Registry) EvictStaleRetainingCritical(ttl time.Duration) (evicted, retained []NodeHeartbeat) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.clock.mono()
	evicted = make([]NodeHeartbeat, 0)
	for deviceID, heartbeat := range r.nodes {
		// Silence is the gateway's observation: the time since it last
		// accepted a heartbeat, never the producer's last_seen_ms.
		silent := receiptStale(heartbeat, now, ttl)
		if heartbeat.Status == NodeStatusCritical || heartbeat.ExportSeverity == ExportSeverityCritical {
			if silent {
				if _, already := r.silentCritical[deviceID]; !already {
					r.silentCritical[deviceID] = struct{}{}
					retained = append(retained, heartbeat)
				}
			}
			continue
		}
		if silent {
			evicted = append(evicted, heartbeat)
			delete(r.nodes, deviceID)
			delete(r.evidence, deviceID)
		}
	}
	return evicted, retained
}

// receiptStale reports whether the gateway has accepted no heartbeat from the
// node for longer than ttl, at monotonic time now. A node exactly at the TTL
// boundary is not stale.
func receiptStale(heartbeat NodeHeartbeat, now, ttl time.Duration) bool {
	return now-heartbeat.receivedMono > ttl
}

// reportStale reports whether the node's report has not moved for longer than
// ttl at monotonic time now: no heartbeat arrived, or none whose last_seen_ms
// advanced. It reads only the monotonic clock, so no wall-clock step on the
// gateway or the node's clock offset makes a report stale or fresh. A node
// exactly at the TTL boundary is not stale.
func reportStale(heartbeat NodeHeartbeat, now, ttl time.Duration) bool {
	return now-heartbeat.advancedMono > ttl
}
