// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package runtimeclient

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// TestRemoteProjectionIsHeldOnlyWhenMarkedForTheDevice: the projection is
// kept only for a marked item naming the requested device, with its
// numbers' own spelling.
func TestRemoteProjectionIsHeldOnlyWhenMarkedForTheDevice(t *testing.T) {
	marked := `{"critical":false,"device_id":"edge-1","projection":"runtime-health/v4/remote","status":"ok","uptime_s":3600.0}`
	if raw := remoteProjection(decodeExport(t, marked), "edge-1"); string(raw) != marked {
		t.Fatalf("held %s, want %s", raw, marked)
	}
	for _, item := range []string{
		`{"critical":false,"device_id":"edge-2","projection":"runtime-health/v4/remote","status":"ok"}`,
		`{"critical":false,"device_id":"edge-1","status":"ok"}`,
		`{"critical":false,"device_id":"edge-1","projection":"runtime-health/v3","status":"ok"}`,
		`{"critical":false,"projection":"runtime-health/v4/remote","status":"ok"}`,
		// A member outside the projection's table, or one it never carries.
		`{"device_id":"edge-1","projection":"runtime-health/v4/remote","health_socket_path":"/run/ori.sock"}`,
		`{"device_id":"edge-1","projection":"runtime-health/v4/remote","diagnostics":{}}`,
		`{"device_id":"edge-1","projection":"runtime-health/v4/remote","contract_version":"4"}`,
		`{"device_id":"edge-1","projection":"runtime-health/v4/remote","remote_command_lockout":{"state":"available","senders":[]}}`,
		`{"device_id":"edge-1","projection":"runtime-health/v4/remote","last_alert_timestamps":{"by_channel":{},"by_trigger":{}}}`,
		`{"device_id":"edge-1","projection":"runtime-health/v4/remote","firmware_liveness":{"expiring_device_ids":null}}`,
		`{"device_id":"edge-1","projection":"runtime-health/v4/remote","firmware_liveness":{"undeclared_device_ids":[]}}`,
		`{"device_id":"edge-1","projection":"runtime-health/v4/remote","firmware_reading_age":{"devices":[]}}`,
		`{"device_id":"edge-1","projection":"runtime-health/v4/remote","firmware_controller_profiles":{"documents_refused":[]}}`,
		`{"device_id":"edge-1","projection":"runtime-health/v4/remote","firmware_controller_profiles":{"alarm_channels":{}}}`,
		`{"device_id":"edge-1","projection":"runtime-health/v4/remote","commissioning":{"last_verdict":{"stage":"x"}}}`,
		`{"device_id":"edge-1","projection":"runtime-health/v4/remote","commissioning":{"last_verdict":{"reason":"x"}}}`,
	} {
		if held := remoteProjection(decodeExport(t, item), "edge-1"); held != nil {
			t.Errorf("%s held as %s", item, held)
		}
	}
}

// TestSensorHistoryPagesSendsTheExactWindow: since_ms and until_ms are sent
// as given, zero included, with sensor_id and bucket_ms, and the items come
// back as admitted.
func TestSensorHistoryPagesSendsTheExactWindow(t *testing.T) {
	b := newFakeBroker()
	client := newTestMQTTClient(t, b, "readings-1")
	var asked map[string]any
	b.publishHook = func(_ string, payload []byte) {
		if err := json.Unmarshal(payload, &asked); err != nil {
			t.Fatal(err)
		}
		b.respond(asked["device_id"].(string), asked["request_id"].(string), map[string]any{
			"export_type": "sensor_history",
			"complete":    true,
			"items":       []any{map[string]any{"sensor_id": "s", "avg_value": json.Number("4.0"), "start_ms": json.Number("0")}},
		})
	}
	var items []map[string]any
	err := client.SensorHistoryPages(context.Background(), SensorHistoryWindow{DeviceID: "edge-1", SensorID: "s", BucketMS: 300000},
		func(page []map[string]any, _ bool) bool { items = append(items, page...); return true })
	if err != nil {
		t.Fatal(err)
	}
	params, _ := asked["params"].(map[string]any)
	if asked["export_type"] != "sensor_history" || asked["since_ms"] != float64(0) || asked["until_ms"] != float64(0) ||
		params["sensor_id"] != "s" || params["bucket_ms"] != float64(300000) {
		t.Fatalf("request %v", asked)
	}
	if len(items) != 1 || items[0]["avg_value"] != json.Number("4.0") {
		t.Fatalf("items %#v", items)
	}
	for _, bad := range []SensorHistoryWindow{
		{SensorID: "s"}, {DeviceID: "edge-1"}, {DeviceID: "edge-1", SensorID: "s", SinceMS: 2, UntilMS: 1},
		{DeviceID: "edge-1", SensorID: "s", SinceMS: -1}, {DeviceID: "edge-1", SensorID: "s", BucketMS: -1},
	} {
		if err := client.SensorHistoryPages(context.Background(), bad, func([]map[string]any, bool) bool { return true }); err == nil {
			t.Errorf("%+v sent", bad)
		}
	}
}

// TestEveryProjectionCaseIsHeld holds the member check to the contract's own
// projections: every projection runtime-health/v4's projection_cases give is
// held, so the check refuses only what the contract keeps on the runtime.
func TestEveryProjectionCaseIsHeld(t *testing.T) {
	raw, err := specvectors.Read("runtime-health/health-vectors-v4.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Cases []map[string]json.RawMessage `json:"projection_cases"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil || len(corpus.Cases) == 0 {
		t.Fatalf("projection_cases: %v", err)
	}
	held := 0
	for i, c := range corpus.Cases {
		for _, key := range []string{"projection", "expected", "expected_projection"} {
			if c[key] == nil || c[key][0] != '{' {
				continue
			}
			item := decodeExport(t, string(c[key]))
			if item["projection"] != healthProjectionV4 {
				continue
			}
			deviceID, _ := item["device_id"].(string)
			if remoteProjection(item, deviceID) == nil {
				t.Errorf("case %d: the contract's projection %s is not held", i, c[key])
			}
			held++
		}
	}
	if held == 0 {
		t.Fatal("no projection case was read")
	}
}

// TestProjectionCorpusV5 sends every case of runtime-health/v5's projection
// corpus through the verified export path. The mark decides the severity: a
// marked item reads its own status and latches the device, and an unmarked
// one reads unknown. The gateway holds an item, byte for byte its members,
// exactly when it is a projection under its mark; an item it does not hold
// leaves the LAN surface to read the device unknown.
func TestProjectionCorpusV5(t *testing.T) {
	raw, err := specvectors.Read("runtime-health/projection-vectors-v5.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Cases []struct {
			Name   string          `json:"name"`
			Marked bool            `json:"marked"`
			Expect string          `json:"expect"`
			Item   json.RawMessage `json:"item"`
		} `json:"projection_cases"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil || len(corpus.Cases) == 0 {
		t.Fatalf("projection_cases: %v", err)
	}
	now := time.UnixMilli(1_787_000_003_000)
	for _, tc := range corpus.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			item := decodeExport(t, string(tc.Item))
			deviceID, _ := item["device_id"].(string)
			runtime := newHealthRuntime(t, now)
			logs := &lockedBuffer{}
			c, err := NewMQTTClient(runtime.broker, WithExportWait(5*time.Second),
				WithLogger(slog.New(slog.NewJSONHandler(logs, nil))),
				WithMessageAuth(testCreds(t, healthTransitionSecret, ""), func() time.Time { return now }))
			if err != nil {
				t.Fatal(err)
			}
			snapshot := runtime.health(c, deviceID, item)
			want := HealthStatusUnknown
			if tc.Marked {
				want, _ = item["status"].(string)
			}
			if snapshot.Status != want {
				t.Errorf("reads %q, want %q", snapshot.Status, want)
			}
			c.health.mu.Lock()
			latched := c.health.latched[deviceID]
			c.health.mu.Unlock()
			if latched != tc.Marked {
				t.Errorf("latched = %t, want %t", latched, tc.Marked)
			}
			var held string
			if tc.Expect == "accept" {
				encoded, err := json.Marshal(item)
				if err != nil {
					t.Fatal(err)
				}
				held = string(encoded)
			}
			if string(snapshot.Projection) != held {
				t.Errorf("holds %s, want %s", snapshot.Projection, held)
			}
			// A marked item that is not held is logged under either mark.
			c.warn("sentinel")
			logged := logs.once(func(s string) bool { return strings.Contains(s, "sentinel") })
			refused := tc.Marked && tc.Expect != "accept"
			if got := strings.Contains(logged, `"fault":"projection_members"`); got != refused {
				t.Errorf("logged as not held = %t, want %t:\n%s", got, refused, logged)
			}
		})
	}
}

// TestADisabledCapabilityPostureIsNeverRefused: under either mark, an export
// whose capability_posture is disabled reads its own status and is held, and
// gateway_seen is unknown, whatever else the block holds.
func TestADisabledCapabilityPostureIsNeverRefused(t *testing.T) {
	now := time.UnixMilli(1_787_000_003_000)
	for _, mark := range healthProjectionMarks {
		runtime := newHealthRuntime(t, now)
		c, err := NewMQTTClient(runtime.broker, WithExportWait(5*time.Second),
			WithMessageAuth(testCreds(t, healthTransitionSecret, ""), func() time.Time { return now }))
		if err != nil {
			t.Fatal(err)
		}
		snapshot := runtime.health(c, "edge-1", map[string]any{
			"projection": mark, "device_id": "edge-1", "status": HealthStatusOK, "critical": false,
			"capability_posture": map[string]any{"state": "disabled", "available": false, "gateway_reachable": false},
		})
		if snapshot.Status != HealthStatusOK || snapshot.Projection == nil || snapshot.GatewaySeen != nil {
			t.Errorf("%s: status %q, projection %s, gateway_seen %v", mark, snapshot.Status, snapshot.Projection, snapshot.GatewaySeen)
		}
	}
}

// TestAProjectionMarkIsComparedWhole: a mark that only resembles one of the
// two is unmarked, so its item reads unknown and is not held.
func TestAProjectionMarkIsComparedWhole(t *testing.T) {
	for _, mark := range []any{
		"runtime-health/v5", "runtime-health/v5/remote ", "Runtime-health/v5/remote", "runtime-health/v5/remote/x",
		"runtime-health/v6/remote", "", nil, true, []any{"runtime-health/v5/remote"}, map[string]any{},
	} {
		item := map[string]any{"projection": mark, "device_id": "edge-1", "status": HealthStatusOK, "critical": false}
		if got := readHealthItem(item, "edge-1", false); got.severity != HealthStatusUnknown || got.marked {
			t.Errorf("%#v reads %+v", mark, got)
		}
		if held := remoteProjection(item, "edge-1"); held != nil {
			t.Errorf("%#v held as %s", mark, held)
		}
	}
}
