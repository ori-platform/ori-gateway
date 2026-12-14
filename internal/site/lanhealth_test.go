// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package site

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

// lanClock is a registry clock a test moves: wall and mono apart.
type lanClock struct {
	wall time.Time
	mono time.Duration
}

func lanRegistry(c *lanClock) *Registry {
	return NewRegistryWithClock(func() time.Time { return c.wall }, func() time.Duration { return c.mono })
}

func stateOf(entries []DeviceHealth) map[string]DeviceState {
	out := map[string]DeviceState{}
	for _, e := range entries {
		out[e.DeviceID] = e.State
	}
	return out
}

const (
	okProjection       = `{"critical":false,"degradation_reasons":[],"device_id":"edge-01","projection":"runtime-health/v4/remote","status":"ok","uptime_s":3600.0}`
	criticalProjection = `{"critical":true,"degradation_reasons":[],"device_id":"edge-01","projection":"runtime-health/v4/remote","status":"critical"}`
)

// TestDeviceHealthStates holds each lan-app-api/v1 state to its rule.
func TestDeviceHealthStates(t *testing.T) {
	clock := &lanClock{wall: time.UnixMilli(1_787_000_000_000), mono: time.Hour}
	r := lanRegistry(clock)
	devices := []string{"edge-02", "edge-01", "edge-03"}

	// Nothing observed, nothing held: unknown, sorted by device ID.
	got := r.DeviceHealth(devices)
	if ids := []string{got[0].DeviceID, got[1].DeviceID, got[2].DeviceID}; !reflect.DeepEqual(ids, []string{"edge-01", "edge-02", "edge-03"}) {
		t.Fatalf("order %v", ids)
	}
	if want := map[string]DeviceState{"edge-01": DeviceStateUnknown, "edge-02": DeviceStateUnknown, "edge-03": DeviceStateUnknown}; !reflect.DeepEqual(stateOf(got), want) {
		t.Fatalf("%v", stateOf(got))
	}

	// Observed and live with a projection held: current, the projection's
	// bytes and its wall-clock receipt.
	r.Upsert(NodeHeartbeat{DeviceID: "edge-01", Status: NodeStatusHealthy, LastSeenMS: 1})
	r.UpsertHealthExport("edge-01", SiteNodePosture{ExportSeverity: ExportSeverityOK}, json.RawMessage(okProjection))
	got = r.DeviceHealth(devices)
	if got[0].State != DeviceStateCurrent || string(got[0].Projection) != okProjection || got[0].ReceivedAtMS != 1_787_000_000_000 {
		t.Fatalf("%+v", got[0])
	}

	// A reading with no projection forgets the one held, and so does a
	// failed export; the next projection is held again.
	r.UpsertHealthExport("edge-01", SiteNodePosture{ExportSeverity: ExportSeverityUnknown}, nil)
	if got = r.DeviceHealth(devices); got[0].State != DeviceStateUnknown || got[0].Projection != nil {
		t.Fatalf("a projection outlived the reading that replaced it: %+v", got[0])
	}
	clock.wall = clock.wall.Add(time.Second)
	r.UpsertHealthExport("edge-01", SiteNodePosture{ExportSeverity: ExportSeverityOK}, json.RawMessage(okProjection))
	if got = r.DeviceHealth(devices); got[0].State != DeviceStateCurrent || got[0].ReceivedAtMS != 1_787_000_001_000 {
		t.Fatalf("%+v", got[0])
	}
	r.ForgetProjection("edge-01")
	if got = r.DeviceHealth(devices); got[0].State != DeviceStateUnknown {
		t.Fatalf("a failed export left %+v", got[0])
	}
	r.UpsertHealthExport("edge-01", SiteNodePosture{ExportSeverity: ExportSeverityOK}, json.RawMessage(okProjection))

	// A stepped wall clock never decides currency; the monotonic one does.
	clock.wall = clock.wall.Add(-24 * time.Hour)
	if got = r.DeviceHealth(devices); got[0].State != DeviceStateCurrent {
		t.Fatalf("a wall step changed currency: %+v", got[0])
	}

	// A critical heartbeat with a non-critical projection: never current.
	r.Upsert(NodeHeartbeat{DeviceID: "edge-01", Status: NodeStatusCritical, LastSeenMS: 2})
	if got = r.DeviceHealth(devices); got[0].State != DeviceStateRetainedCritical || got[0].Projection != nil {
		t.Fatalf("%+v", got[0])
	}
	// With a critical projection it is current again.
	r.UpsertHealthExport("edge-01", SiteNodePosture{ExportSeverity: ExportSeverityCritical}, json.RawMessage(criticalProjection))
	if got = r.DeviceHealth(devices); got[0].State != DeviceStateCurrent || string(got[0].Projection) != criticalProjection {
		t.Fatalf("%+v", got[0])
	}

	// Silent past the TTL: retained_critical, never current.
	clock.mono += NodeTTL + time.Millisecond
	if got = r.DeviceHealth(devices); got[0].State != DeviceStateRetainedCritical {
		t.Fatalf("%+v", got[0])
	}

	// A healthy node whose report goes stale, with a projection held: unknown.
	r.Upsert(NodeHeartbeat{DeviceID: "edge-02", Status: NodeStatusHealthy, LastSeenMS: 5})
	r.UpsertHealthExport("edge-02", SiteNodePosture{ExportSeverity: ExportSeverityOK}, json.RawMessage(`{"projection":"runtime-health/v4/remote","device_id":"edge-02","critical":false}`))
	if got = r.DeviceHealth(devices); got[1].State != DeviceStateCurrent {
		t.Fatalf("%+v", got[1])
	}
	clock.mono += NodeTTL + time.Millisecond
	r.Upsert(NodeHeartbeat{DeviceID: "edge-02", Status: NodeStatusHealthy, LastSeenMS: 5})
	if got = r.DeviceHealth(devices); got[1].State != DeviceStateUnknown {
		t.Fatalf("a report that stopped moving was current: %+v", got[1])
	}

	// A critical export read with no heartbeat: retained_critical.
	r.UpsertPosture("edge-03", SiteNodePosture{ExportSeverity: ExportSeverityCritical})
	if got = r.DeviceHealth(devices); got[2].State != DeviceStateRetainedCritical {
		t.Fatalf("%+v", got[2])
	}
}

// TestDeviceHealthRestoredCritical holds a device restored critical at
// start, never heard since, as retained_critical.
func TestDeviceHealthRestoredCritical(t *testing.T) {
	clock := &lanClock{wall: time.UnixMilli(1_787_000_000_000), mono: time.Hour}
	r := lanRegistry(clock)
	r.RestoreRetainedCritical(map[string]RetainedSources{"edge-01": {Heartbeat: true}})
	if got := r.DeviceHealth([]string{"edge-01"}); got[0].State != DeviceStateRetainedCritical {
		t.Fatalf("%+v", got[0])
	}
}

// TestHeldProjectionCritical reads critical only from the JSON boolean true.
func TestHeldProjectionCritical(t *testing.T) {
	for raw, want := range map[string]bool{
		`{"critical":true}`:     true,
		`{"critical": true }`:   true,
		`{"critical":false}`:    false,
		`{"critical":"true"}`:   false,
		`{"critical":1}`:        false,
		`{}`:                    false,
		`{"status":"critical"}`: false,
	} {
		if got := holdProjection(json.RawMessage(raw), 0).critical; got != want {
			t.Errorf("%s: critical %v, want %v", raw, got, want)
		}
	}
}
