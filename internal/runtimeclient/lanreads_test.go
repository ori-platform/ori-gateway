// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package runtimeclient

import (
	"context"
	"encoding/json"
	"testing"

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
			if item["projection"] != healthProjectionMarker {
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
