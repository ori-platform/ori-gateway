// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package runtimeclient

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func validWindow() BoundedWindow {
	return BoundedWindow{DeviceID: "edge-1", SinceMS: 1, UntilMS: 2, Limit: 10}
}

func TestHealthRequestValidation(t *testing.T) {
	if _, err := NormalizeHealthRequest(HealthRequest{DeviceID: "edge-1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := NormalizeHealthRequest(HealthRequest{}); err == nil {
		t.Fatal("expected missing device_id to fail")
	}
}

func TestHealthSnapshotOmitsAbsentPostureFields(t *testing.T) {
	payload, err := json.Marshal(HealthSnapshot{DeviceID: "edge-1", Status: "healthy"})
	if err != nil {
		t.Fatal(err)
	}
	encoded := string(payload)
	for _, key := range []string{"gateway_broker_posture", "state_store_encryption", "alert_outbox"} {
		if strings.Contains(encoded, key) {
			t.Fatalf("expected %s to be omitted from %s", key, encoded)
		}
	}
}

func TestTierCDecisionLogRequestValidation(t *testing.T) {
	req, err := NormalizeTierCDecisionLogRequest(TierCDecisionLogRequest{DeviceID: "edge-1", SinceMS: 1, Limit: MaxLimit + 50})
	if err != nil {
		t.Fatal(err)
	}
	if req.Limit != MaxLimit {
		t.Fatalf("limit = %d, want cap %d", req.Limit, MaxLimit)
	}

	if _, err := NormalizeTierCDecisionLogRequest(TierCDecisionLogRequest{DeviceID: "edge-1", SinceMS: -1, Limit: 10}); err == nil {
		t.Fatal("expected negative since_ms to fail")
	}
	if _, err := NormalizeTierCDecisionLogRequest(TierCDecisionLogRequest{SinceMS: 1, Limit: 10}); err == nil {
		t.Fatal("expected missing device_id to fail")
	}
}

func TestFakeRuntimeDataClient(t *testing.T) {
	client := &FakeClient{
		HealthSnapshot:        HealthSnapshot{DeviceID: "edge-1", Status: "healthy"},
		SensorHistoryItemRows: []map[string]any{{"sensor_id": "current-main", "avg_value": 4.2}},
		TierCDecisionItemRows: []map[string]any{{"proposal_id": "abc123"}},
	}

	ctx := context.Background()
	health, err := client.Health(ctx, HealthRequest{DeviceID: "edge-1"})
	if err != nil {
		t.Fatal(err)
	}
	if health.DeviceID != "edge-1" {
		t.Fatalf("unexpected health device: %q", health.DeviceID)
	}

	window := SensorHistoryWindow{DeviceID: "edge-1", SensorID: "current-main", SinceMS: 1, UntilMS: 2, BucketMS: 3_600_000}
	var history []map[string]any
	err = client.SensorHistoryPages(ctx, window, func(page []map[string]any, _ bool) bool { history = append(history, page...); return true })
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 1 || history[0]["avg_value"] != 4.2 {
		t.Fatalf("unexpected history: %#v", history)
	}
	if client.LastSensorHistoryWindow() != window {
		t.Fatalf("fake did not preserve the window: %#v", client.LastSensorHistoryWindow())
	}

	var decisions []map[string]any
	err = client.TierCDecisionPages(ctx, TierCDecisionLogRequest{BoundedWindow: validWindow()}, func(page []map[string]any, _ bool) bool { decisions = append(decisions, page...); return true })
	if err != nil {
		t.Fatal(err)
	}
	if len(decisions) != 1 || decisions[0]["proposal_id"] != "abc123" {
		t.Fatalf("unexpected decisions: %#v", decisions)
	}
	if client.LastTierCDecisionLogRequest().Limit != 10 {
		t.Fatalf("fake did not preserve the normalized request limit: %d", client.LastTierCDecisionLogRequest().Limit)
	}
}

func TestFakeRuntimeDataClientReturnsCopies(t *testing.T) {
	client := &FakeClient{
		TierCDecisionItemRows: []map[string]any{{"proposal_id": "abc123"}},
		SensorHistoryItemRows: []map[string]any{{"sensor_id": "current-main"}},
	}
	keep := func(page []map[string]any, _ bool) bool { page[0]["tampered"] = true; return true }
	if err := client.TierCDecisionPages(context.Background(), TierCDecisionLogRequest{BoundedWindow: validWindow()}, keep); err != nil {
		t.Fatal(err)
	}
	if _, ok := client.TierCDecisionItemRows[0]["tampered"]; ok {
		t.Fatal("a Tier C item aliased into fake storage")
	}
	window := SensorHistoryWindow{DeviceID: "edge-1", SensorID: "current-main", SinceMS: 1, UntilMS: 2}
	if err := client.SensorHistoryPages(context.Background(), window, keep); err != nil {
		t.Fatal(err)
	}
	if _, ok := client.SensorHistoryItemRows[0]["tampered"]; ok {
		t.Fatal("a sensor history item aliased into fake storage")
	}
}

func TestFakeRuntimeDataClientValidatesBeforeContext(t *testing.T) {
	client := &FakeClient{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := client.SensorHistoryPages(ctx, SensorHistoryWindow{}, func([]map[string]any, bool) bool { return true })
	if err == nil || errors.Is(err, context.Canceled) {
		t.Fatalf("expected validation error before context cancellation, got %v", err)
	}
}

func TestFakeRuntimeDataClientPropagatesErrorsAndContext(t *testing.T) {
	wantErr := errors.New("runtime unavailable")
	client := &FakeClient{TierCDecisionLogErr: wantErr}

	err := client.TierCDecisionPages(context.Background(), TierCDecisionLogRequest{BoundedWindow: validWindow()}, func([]map[string]any, bool) bool { return true })
	if !errors.Is(err, wantErr) {
		t.Fatalf("got %v, want %v", err, wantErr)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = client.Health(ctx, HealthRequest{DeviceID: "edge-1"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
}

func TestRuntimeDataClientLimitCap(t *testing.T) {
	client := &FakeClient{}
	err := client.TierCDecisionPages(context.Background(), TierCDecisionLogRequest{DeviceID: "edge-1", SinceMS: 1, Limit: MaxLimit + 1}, func([]map[string]any, bool) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if client.LastTierCDecisionLogRequest().Limit != MaxLimit {
		t.Fatalf("limit = %d, want %d", client.LastTierCDecisionLogRequest().Limit, MaxLimit)
	}
}
