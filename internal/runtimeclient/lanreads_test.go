// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package runtimeclient

import (
	"context"
	"encoding/json"
	"testing"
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
