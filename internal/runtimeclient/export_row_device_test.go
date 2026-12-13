// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package runtimeclient

import (
	"context"
	"encoding/json"
	"maps"
	"testing"
)

// TestExportRowsNameTheRequestedDevice holds that every export row names the
// device the export was requested from, whatever the item's own device_id
// says: another device, "unknown", or nothing.
func TestExportRowsNameTheRequestedDevice(t *testing.T) {
	const requested = "edge-1"
	items := map[string]map[string]any{
		"sensor_history": {
			"sensor_id": "current-main", "sensor_type": "current_clamp", "unit": "A",
			"start_ms": float64(1000), "end_ms": float64(2000), "value": 4.2,
			"sample_count": float64(12),
		},
		"action_log": {
			"timestamp": float64(3000), "action_name": "alert_whatsapp", "tier": "A",
		},
		"tier_c_decision_log": {
			"proposal_id": "abc123", "created_at": float64(4000), "skill_name": "s",
		},
		"reasoning_log": {
			"timestamp": float64(5000), "trigger_name": "overcurrent", "tier_used": "gateway",
		},
	}
	labels := map[string]any{
		"another device": "firmware-node-7",
		"unknown":        "unknown",
		"absent":         nil,
	}
	window := BoundedWindow{DeviceID: requested, SinceMS: 1, UntilMS: 2, Limit: 10}
	for exportType, base := range items {
		for name, label := range labels {
			t.Run(exportType+"/"+name, func(t *testing.T) {
				item := maps.Clone(base)
				if label != nil {
					item["device_id"] = label
				}
				b := newFakeBroker()
				client := newTestMQTTClient(t, b, "row-device-"+exportType)
				b.publishHook = func(_ string, payload []byte) {
					var req exportRequest
					if err := json.Unmarshal(payload, &req); err != nil {
						t.Fatal(err)
					}
					b.respond(req.DeviceID, req.RequestID, map[string]any{
						"export_type": exportType,
						"complete":    true,
						"items":       []any{item},
					})
				}
				var got []string
				ctx := context.Background()
				switch exportType {
				case "sensor_history":
					rows, err := client.SensorHistory(ctx, SensorHistoryRequest{BoundedWindow: window, SensorID: "current-main", BucketMS: DefaultWeeklyReportBucketMS})
					if err != nil {
						t.Fatal(err)
					}
					for _, r := range rows {
						got = append(got, r.DeviceID)
					}
				case "action_log":
					rows, err := client.ActionLog(ctx, ActionLogRequest{BoundedWindow: window})
					if err != nil {
						t.Fatal(err)
					}
					for _, r := range rows {
						got = append(got, r.DeviceID)
					}
				case "tier_c_decision_log":
					rows, err := client.TierCDecisionLog(ctx, TierCDecisionLogRequest{BoundedWindow: window})
					if err != nil {
						t.Fatal(err)
					}
					for _, r := range rows {
						got = append(got, r.DeviceID)
					}
				case "reasoning_log":
					rows, err := client.ReasoningLog(ctx, ReasoningLogRequest{BoundedWindow: window})
					if err != nil {
						t.Fatal(err)
					}
					for _, r := range rows {
						got = append(got, r.DeviceID)
					}
				}
				if len(got) != 1 || got[0] != requested {
					t.Fatalf("row devices %q, want [%q]", got, requested)
				}
			})
		}
	}
}
