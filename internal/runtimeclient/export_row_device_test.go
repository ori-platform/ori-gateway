// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package runtimeclient

import (
	"context"
	"encoding/json"
	"maps"
	"testing"
)

// TestExportRowsAreDeliveredWhateverDeviceTheyName holds that an export is
// answered for the device it was requested from, whatever the item's own
// device_id says (another device, "unknown", or nothing): the runtime writes
// there the triggering event's device, a firmware node or "unknown", so the
// client neither reads it nor refuses or rewrites the item for it.
func TestExportRowsAreDeliveredWhateverDeviceTheyName(t *testing.T) {
	const requested = "edge-1"
	items := map[string]map[string]any{
		"sensor_history": {
			"sensor_id": "current-main", "sensor_type": "current_clamp", "unit": "A",
			"start_ms": float64(1000), "end_ms": float64(2000), "value": 4.2,
			"sample_count": float64(12),
		},
		"tier_c_decision_log": {
			"proposal_id": "abc123", "created_at": float64(4000), "skill_name": "s",
		},
	}
	labels := map[string]any{
		"another device": "firmware-node-7",
		"unknown":        "unknown",
		"absent":         nil,
	}
	for exportType, base := range items {
		for name, label := range labels {
			t.Run(exportType+"/"+name, func(t *testing.T) {
				item := maps.Clone(base)
				if label != nil {
					item["device_id"] = label
				}
				b := newFakeBroker()
				client := newTestMQTTClient(t, b, "row-device-"+exportType)
				var asked exportRequest
				b.publishHook = func(_ string, payload []byte) {
					if err := json.Unmarshal(payload, &asked); err != nil {
						t.Fatal(err)
					}
					b.respond(asked.DeviceID, asked.RequestID, map[string]any{
						"export_type": exportType,
						"complete":    true,
						"items":       []any{item},
					})
				}
				var got []map[string]any
				var err error
				ctx := context.Background()
				if exportType == "sensor_history" {
					got, err = readSensorHistory(ctx, client, SensorHistoryWindow{DeviceID: requested, SensorID: "current-main", SinceMS: 1, UntilMS: 2})
				} else {
					got, err = readTierC(ctx, client, TierCDecisionLogRequest{DeviceID: requested, SinceMS: 1, UntilMS: 2, Limit: 10})
				}
				if err != nil {
					t.Fatal(err)
				}
				if asked.DeviceID != requested || len(got) != 1 {
					t.Fatalf("asked for %q, %d items delivered; want %q and one", asked.DeviceID, len(got), requested)
				}
				gotLabel, present := got[0]["device_id"]
				if (label == nil) == present || (label != nil && gotLabel != label) {
					t.Fatalf("item device_id = %v (present %v), want it exactly as sent (%v)", gotLabel, present, label)
				}
			})
		}
	}
}
