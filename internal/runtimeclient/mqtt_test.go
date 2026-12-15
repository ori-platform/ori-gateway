// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package runtimeclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/broker"
	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/exportseal"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
)

type fakeBroker struct {
	mu              sync.Mutex
	handlers        map[string]broker.MessageHandler
	subscribeCounts map[string]int
	publishes       []publishedMessage
	publishHook     func(topic string, payload []byte)
	signSeq         atomic.Int64
}

type publishedMessage struct {
	topic   string
	qos     byte
	retain  bool
	payload []byte
}

// exportCurrentSecret is a shared secret long enough to key export
// encryption (gateway-api/v2 Export Encryption, Secret length).
const exportCurrentSecret = "export-test-current-secret-0123456789abcdef"

// exportTestNow is the clock of every client newClient builds. Each response
// fakeBroker.respond signs takes a later millisecond, so no two are a replay.
var exportTestNow = time.UnixMilli(1787000003000)

func exportTestClock() time.Time { return exportTestNow }

// newClient builds an MQTTClient that verifies export responses under
// exportCurrentSecret at exportTestNow, the way fakeBroker.respond signs them,
// unless an option of its own names another secret or clock.
func newClient(b mqttBroker, opts ...MQTTClientOption) (*MQTTClient, error) {
	return NewMQTTClient(b, append([]MQTTClientOption{WithMessageAuth(exportCurrentSecret, "", exportTestClock)}, opts...)...)
}

func newFakeBroker() *fakeBroker {
	return &fakeBroker{
		handlers:        make(map[string]broker.MessageHandler),
		subscribeCounts: make(map[string]int),
	}
}

func (f *fakeBroker) Subscribe(_ context.Context, topic string, _ byte, handler broker.MessageHandler) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.handlers[topic] = handler
	f.subscribeCounts[topic]++
	return nil
}

func (f *fakeBroker) Publish(_ context.Context, topic string, qos byte, retain bool, payload []byte) error {
	f.mu.Lock()
	f.publishes = append(f.publishes, publishedMessage{
		topic:   topic,
		qos:     qos,
		retain:  retain,
		payload: append([]byte(nil), payload...),
	})
	hook := f.publishHook
	f.mu.Unlock()
	if hook != nil {
		hook(topic, payload)
	}
	return nil
}

// withEnvelope fills in every export envelope member payload omits with the
// value the runtime sends by default (ori-runtime ExportResponse.as_dict), so a
// fixture names only what it tests.
func withEnvelope(payload map[string]any) map[string]any {
	defaults := map[string]any{"items": []any{}, "next_page_token": "", "complete": true, "error": nil}
	for name, value := range defaults {
		if _, ok := payload[name]; !ok {
			payload[name] = value
		}
	}
	return payload
}

func (f *fakeBroker) respond(deviceID string, requestID string, payload map[string]any) {
	payload = withEnvelope(payload)
	payload["request_id"] = requestID
	if _, ok := payload["device_id"]; !ok {
		payload["device_id"] = deviceID
	}
	auth, err := mqttauth.Sign(payload, contracts.ExportResponseMessageType, fmt.Sprint(payload["device_id"]), requestID, exportTestNow.UnixMilli()+f.signSeq.Add(1), exportCurrentSecret)
	if err != nil {
		panic(err)
	}
	payload["auth"] = auth
	encoded, err := json.Marshal(payload)
	if err != nil {
		panic(err)
	}
	f.respondRaw(deviceID, requestID, encoded)
}

func (f *fakeBroker) respondRaw(deviceID string, requestID string, encoded []byte) {
	topic, err := contracts.ExportResponseTopicFilter(deviceID)
	if err != nil {
		panic(err)
	}
	f.mu.Lock()
	handler := f.handlers[topic]
	f.mu.Unlock()
	if handler == nil {
		panic("missing response handler")
	}
	handler("ori/"+deviceID+"/export/response/"+requestID, encoded)
}

func (f *fakeBroker) subscribeCount(topic string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.subscribeCounts[topic]
}

func (f *fakeBroker) publishedRequests() []exportRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]exportRequest, 0, len(f.publishes))
	for _, msg := range f.publishes {
		var req exportRequest
		if err := json.Unmarshal(msg.payload, &req); err != nil {
			panic(err)
		}
		out = append(out, req)
	}
	return out
}

func signedExportPayload(t *testing.T, payload map[string]any, secret string, now time.Time) []byte {
	t.Helper()
	auth, err := mqttauth.Sign(payload, contracts.ExportResponseMessageType, fmt.Sprint(payload["device_id"]), fmt.Sprint(payload["request_id"]), now.UnixMilli(), secret)
	if err != nil {
		t.Fatal(err)
	}
	payload["auth"] = auth
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func newTestMQTTClient(t *testing.T, b *fakeBroker, ids ...string) *MQTTClient {
	t.Helper()
	var mu sync.Mutex
	idx := 0
	client, err := newClient(b, WithRequestIDFunc(func() (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if idx >= len(ids) {
			return "extra-id", nil
		}
		id := ids[idx]
		idx++
		return id, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// TestHealthReadsOnlyRemoteProjectionMembers: a health item is read only
// through members runtime-health/v4's Remote Health Projection carries.
// last_reading_ms, gateway_seen and policy_status are members it does not
// define, so a value under them never reaches the snapshot.
func TestHealthReadsOnlyRemoteProjectionMembers(t *testing.T) {
	item := decodeExport(t, `{"last_reading_ms":9999,"gateway_seen":true,"policy_status":"enterprise",`+
		`"sensors":[{"last_seen_ms":5}],"capability_posture":{"gateway_reachable":false},"device_policy":{"tier":"trial"}}`)
	got := mapHealthSnapshot(item, "edge-1", HealthStatusOK)
	if got.LastReadingMS == nil || *got.LastReadingMS != 5 || got.GatewaySeen != nil || got.PolicyStatus != "trial" {
		t.Fatalf("health read a member the projection does not define: %#v", got)
	}
	enabled := mapHealthSnapshot(decodeExport(t, `{"device_policy":{"enabled":true}}`), "edge-1", HealthStatusOK)
	if enabled.PolicyStatus != "enabled" {
		t.Fatalf("an enabled device_policy with no tier read as %q, want enabled", enabled.PolicyStatus)
	}
	bare := mapHealthSnapshot(decodeExport(t, `{"last_reading_ms":9999,"gateway_seen":true,"policy_status":"enterprise"}`), "edge-1", HealthStatusOK)
	if bare.LastReadingMS != nil || bare.GatewaySeen != nil || bare.PolicyStatus != "" {
		t.Fatalf("health read a member the projection does not define: %#v", bare)
	}
}

// TestAlertOutboxIsAvailableOnlyWhenItsStateSaysSo: runtime-health/v4's
// alert_outbox block carries state, never an available member, and its counts
// only while state is available. A starting or unavailable block, or one with
// no state, is never read as an available outbox with an empty backlog.
func TestAlertOutboxIsAvailableOnlyWhenItsStateSaysSo(t *testing.T) {
	for raw, want := range map[string]bool{
		`{"alert_outbox":{"state":"available","backlog_count":0}}`: true,
		`{"alert_outbox":{"state":"starting"}}`:                    false,
		`{"alert_outbox":{"state":"unavailable"}}`:                 false,
		`{"alert_outbox":{"backlog_count":0}}`:                     false,
		`{"alert_outbox":{"state":"AVAILABLE"}}`:                   false,
	} {
		got := mapAlertOutboxPosture(decodeExport(t, raw))
		if got == nil || got.Available != want {
			t.Errorf("%s read as %#v, want available=%v", raw, got, want)
		}
	}
}

// TestHealthFactsTheRuntimeDidNotReportReadAsUnknown: runtime-health/v4
// Consumers never reads an absent member, or a block that is not available,
// as false or zero. gateway_seen is known only from an available
// capability_posture, whatever its other members hold, and last_reading_ms
// only from a sensor that carries a positive last_seen_ms.
func TestHealthFactsTheRuntimeDidNotReportReadAsUnknown(t *testing.T) {
	unknownSeen := []string{
		`{}`,
		`{"capability_posture":null}`,
		`{"capability_posture":{"gateway_reachable":false}}`,
		`{"capability_posture":{"available":false,"gateway_reachable":false,"checked_at_ms":0}}`,
		`{"capability_posture":{"state":"starting","available":false}}`,
		`{"capability_posture":{"available":"true","gateway_reachable":true}}`,
		`{"capability_posture":{"available":true}}`,
		`{"capability_posture":{"available":true,"gateway_reachable":"false"}}`,
	}
	for _, raw := range unknownSeen {
		if got := mapHealthSnapshot(decodeExport(t, raw), "edge-1", HealthStatusOK).GatewaySeen; got != nil {
			t.Errorf("%s: gateway_seen read as %v, want unknown", raw, *got)
		}
	}
	for raw, want := range map[string]bool{
		`{"capability_posture":{"available":true,"gateway_reachable":false}}`: false,
		`{"capability_posture":{"available":true,"gateway_reachable":true}}`:  true,
	} {
		got := mapHealthSnapshot(decodeExport(t, raw), "edge-1", HealthStatusOK).GatewaySeen
		if got == nil || *got != want {
			t.Errorf("%s: gateway_seen read as %v, want %v", raw, got, want)
		}
	}
	for _, raw := range []string{
		`{}`,
		`{"sensors":[]}`,
		`{"sensors":[{"last_seen_ms":null}]}`,
		`{"sensors":[{"last_seen_ms":0},{"last_seen_ms":-4}]}`,
		`{"sensors":[{"last_seen_ms":2.5}]}`,
		`{"sensors":{"last_seen_ms":7}}`,
	} {
		if got := mapHealthSnapshot(decodeExport(t, raw), "edge-1", HealthStatusOK).LastReadingMS; got != nil {
			t.Errorf("%s: last_reading_ms read as %d, want unknown", raw, *got)
		}
	}
	got := mapHealthSnapshot(decodeExport(t, `{"sensors":[{"last_seen_ms":null},{"last_seen_ms":7},{"last_seen_ms":3}]}`), "edge-1", HealthStatusOK).LastReadingMS
	if got == nil || *got != 7 {
		t.Errorf("last_reading_ms read as %v, want 7", got)
	}
}

func TestMQTTRuntimeClientHealth(t *testing.T) {
	b := newFakeBroker()
	client := newTestMQTTClient(t, b, "health-1")
	b.publishHook = func(_ string, payload []byte) {
		var req exportRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			t.Fatal(err)
		}
		b.respond(req.DeviceID, req.RequestID, map[string]any{
			"export_type": "health",
			"complete":    true,
			"items": []any{map[string]any{
				"device_id":          "edge-1",
				"uptime_s":           42.5,
				"capability_posture": map[string]any{"state": "available", "available": true, "gateway_reachable": true},
				"sensors":            []any{map[string]any{"last_seen_ms": float64(1234)}},
				"device_policy":      map[string]any{"tier": "trial"},
				"gateway_broker_posture": map[string]any{
					"available":              true,
					"gateway_enabled":        true,
					"deployment_check":       "required",
					"anonymous_access":       "disabled",
					"acl_policy":             "per_device_required",
					"require_credentials":    true,
					"credentials_configured": true,
					"requires_acl_hardening": false,
				},
				"state_store_encryption": map[string]any{
					"available":              true,
					"mode":                   "filesystem_required",
					"satisfied":              true,
					"marker_configured":      true,
					"path_prefix_configured": true,
				},
				"alert_outbox": map[string]any{
					"state":                             "available",
					"backlog_count":                     float64(2),
					"oldest_queued_original_ts":         float64(123456),
					"oldest_queued_age_ms":              float64(60000),
					"retry_interval_minutes":            0.5,
					"max_non_tier_d_attempts":           float64(10),
					"tier_d_critical_warning_threshold": float64(3),
					"batch_size":                        float64(50),
				},
				"remote_command_lockout": map[string]any{
					"state":                   "available",
					"sender_count":            float64(1),
					"locked_out_sender_count": float64(0),
				},
			}},
		})
	}

	health, err := client.Health(context.Background(), HealthRequest{DeviceID: "edge-1"})
	if err != nil {
		t.Fatal(err)
	}
	if health.DeviceID != "edge-1" || health.UptimeS != 42.5 || health.GatewaySeen == nil || !*health.GatewaySeen {
		t.Fatalf("unexpected health: %#v", health)
	}
	if health.LastReadingMS == nil || *health.LastReadingMS != 1234 || health.PolicyStatus != "trial" {
		t.Fatalf("runtime health fields not mapped: %#v", health)
	}
	if health.GatewayBrokerPosture == nil || !health.GatewayBrokerPosture.Available || health.GatewayBrokerPosture.RequiresACLHardening {
		t.Fatalf("gateway broker posture not mapped: %#v", health.GatewayBrokerPosture)
	}
	if health.GatewayBrokerPosture.ACLPolicy != "per_device_required" || !health.GatewayBrokerPosture.CredentialsConfigured {
		t.Fatalf("gateway broker posture fields not mapped: %#v", health.GatewayBrokerPosture)
	}
	if health.StateStoreEncryption == nil || !health.StateStoreEncryption.Satisfied || health.StateStoreEncryption.Mode != "filesystem_required" {
		t.Fatalf("state store encryption posture not mapped: %#v", health.StateStoreEncryption)
	}
	if !health.StateStoreEncryption.PathPrefixConfigured {
		t.Fatalf("state store encryption path prefix flag not mapped: %#v", health.StateStoreEncryption)
	}
	if health.AlertOutbox == nil || !health.AlertOutbox.Available || health.AlertOutbox.BacklogCount != 2 {
		t.Fatalf("alert outbox posture not mapped: %#v", health.AlertOutbox)
	}
	if health.AlertOutbox.OldestQueuedOriginalMS != 123456 || health.AlertOutbox.OldestQueuedAgeMS != 60000 {
		t.Fatalf("alert outbox timestamp fields not mapped: %#v", health.AlertOutbox)
	}

	requests := b.publishedRequests()
	if len(requests) != 1 {
		t.Fatalf("published requests = %d, want 1", len(requests))
	}
	if requests[0].ExportType != "health" || requests[0].DeviceID != "edge-1" {
		t.Fatalf("unexpected request: %#v", requests[0])
	}
	if b.publishes[0].topic != "ori/edge-1/export/request" {
		t.Fatalf("unexpected publish topic: %s", b.publishes[0].topic)
	}
}

func TestMQTTRuntimeClientHealthLeavesAbsentPostureNil(t *testing.T) {
	b := newFakeBroker()
	client := newTestMQTTClient(t, b, "health-legacy")
	b.publishHook = func(_ string, payload []byte) {
		var req exportRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			t.Fatal(err)
		}
		b.respond(req.DeviceID, req.RequestID, map[string]any{
			"export_type": "health",
			"complete":    true,
			"items": []any{map[string]any{
				"device_id": "edge-1",
				"status":    "healthy",
			}},
		})
	}

	health, err := client.Health(context.Background(), HealthRequest{DeviceID: "edge-1"})
	if err != nil {
		t.Fatal(err)
	}
	if health.GatewayBrokerPosture != nil {
		t.Fatalf("gateway broker posture should be nil when absent: %#v", health.GatewayBrokerPosture)
	}
	if health.StateStoreEncryption != nil {
		t.Fatalf("state store encryption posture should be nil when absent: %#v", health.StateStoreEncryption)
	}
	if health.AlertOutbox != nil {
		t.Fatalf("alert outbox posture should be nil when absent: %#v", health.AlertOutbox)
	}
}

func TestMQTTRuntimeClientSensorHistoryBucketed(t *testing.T) {
	b := newFakeBroker()
	client := newTestMQTTClient(t, b, "history-1")
	b.publishHook = func(_ string, payload []byte) {
		var req exportRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			t.Fatal(err)
		}
		b.respond(req.DeviceID, req.RequestID, map[string]any{
			"export_type": "sensor_history",
			"complete":    true,
			"items": []any{map[string]any{
				"sensor_id":      "current-main",
				"sensor_type":    "current_clamp",
				"unit":           "A",
				"start_ms":       float64(1000),
				"end_ms":         float64(2000),
				"avg_value":      nil,
				"value":          4.2,
				"min_value":      3.9,
				"max_value":      4.8,
				"sample_count":   float64(12),
				"quality":        0.98,
				"received_at_ms": float64(2450),
			}},
		})
	}

	rows, err := client.SensorHistory(context.Background(), SensorHistoryRequest{
		BoundedWindow: BoundedWindow{DeviceID: "edge-1", SinceMS: 1, UntilMS: 2, Limit: 50},
		SensorID:      "current-main",
		BucketMS:      DefaultWeeklyReportBucketMS,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].AvgValue != 4.2 || rows[0].Samples != 12 {
		t.Fatalf("unexpected history rows: %#v", rows)
	}
	if rows[0].ReceivedAtMS != 2450 {
		t.Fatalf("the receipt did not travel with the row: %#v", rows[0])
	}

	requests := b.publishedRequests()
	if got := requests[0].Params["bucket_ms"]; got != float64(DefaultWeeklyReportBucketMS) {
		t.Fatalf("bucket_ms = %#v, want %d", got, DefaultWeeklyReportBucketMS)
	}
	if got := requests[0].Params["sensor_id"]; got != "current-main" {
		t.Fatalf("sensor_id = %#v", got)
	}
}

func TestMQTTRuntimeClientActionLog(t *testing.T) {
	b := newFakeBroker()
	client := newTestMQTTClient(t, b, "actions-1")
	b.publishHook = func(_ string, payload []byte) {
		var req exportRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			t.Fatal(err)
		}
		b.respond(req.DeviceID, req.RequestID, map[string]any{
			"export_type": "action_log",
			"complete":    true,
			"items": []any{map[string]any{
				"device_id":               "edge-1",
				"timestamp":               float64(3000),
				"action_name":             "alert_whatsapp",
				"tier":                    "A",
				"trigger_name":            "overcurrent",
				"sensor_type":             "current_clamp",
				"safe_default_used":       false,
				"executed":                true,
				"action_taken":            "alert_whatsapp",
				"attestation_status":      "signed",
				"attestation_seq":         float64(42),
				"input_attestation_grade": "attested",
				"input_posture":           "hardware_key",
			}},
		})
	}

	rows, err := client.ActionLog(context.Background(), ActionLogRequest{BoundedWindow: BoundedWindow{DeviceID: "edge-1", SinceMS: 1, Limit: 10}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ActionName != "alert_whatsapp" || !rows[0].Success || rows[0].ActionTaken != "alert_whatsapp" {
		t.Fatalf("unexpected action rows: %#v", rows)
	}
	if rows[0].AttestationStatus != "signed" || rows[0].AttestationSeq == nil || *rows[0].AttestationSeq != 42 {
		t.Fatalf("action attestation fields not mapped: %#v", rows[0])
	}
	if rows[0].InputAttestationGrade != "attested" || rows[0].InputPosture != "hardware_key" {
		t.Fatalf("action input evidence fields not mapped: %#v", rows[0])
	}
}

func TestMQTTRuntimeClientActionLogPreservesNullAttestationSequence(t *testing.T) {
	b := newFakeBroker()
	client := newTestMQTTClient(t, b, "actions-pending")
	b.publishHook = func(_ string, payload []byte) {
		var req exportRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			t.Fatal(err)
		}
		b.respond(req.DeviceID, req.RequestID, map[string]any{
			"export_type": "action_log",
			"complete":    true,
			"items": []any{map[string]any{
				"device_id":          "edge-1",
				"timestamp":          float64(3000),
				"action_name":        "open_relay",
				"tier":               "C",
				"attestation_status": "pending",
				"attestation_seq":    nil,
			}},
		})
	}

	rows, err := client.ActionLog(context.Background(), ActionLogRequest{BoundedWindow: BoundedWindow{DeviceID: "edge-1", SinceMS: 1, Limit: 10}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].AttestationStatus != "pending" || rows[0].AttestationSeq != nil {
		t.Fatalf("null attestation sequence not preserved: %#v", rows)
	}
}

func TestMQTTRuntimeClientTierCDecisionLog(t *testing.T) {
	b := newFakeBroker()
	client := newTestMQTTClient(t, b, "tierc-1")
	b.publishHook = func(_ string, payload []byte) {
		var req exportRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			t.Fatal(err)
		}
		b.respond(req.DeviceID, req.RequestID, map[string]any{
			"export_type": "tier_c_decision_log",
			"complete":    true,
			"items": []any{map[string]any{
				"device_id":           "edge-1",
				"proposal_id":         "abc123",
				"created_at":          float64(4000),
				"skill_name":          "energy-anomaly-detector",
				"trigger_name":        "overcurrent",
				"sensor_id":           "current-main",
				"sensor_type":         "current_clamp",
				"reading_value":       7.5,
				"history_window":      []any{map[string]any{"sensor_id": "current-main", "timestamp": float64(3900), "value": 4.2}},
				"proposed_action":     "open safety circuit",
				"operator_decision":   "approved",
				"decision_latency_ms": float64(12500),
				"safe_default_used":   false,
				"final_action_result": map[string]any{"relay": "open"},
				"site_type":           "pharmacy",
				"location":            "Lagos",
				"timezone":            "Africa/Lagos",
				"later_outcome":       map[string]any{"stable": true},
			}},
		})
	}

	rows, err := client.TierCDecisionLog(context.Background(), TierCDecisionLogRequest{BoundedWindow: BoundedWindow{DeviceID: "edge-1", SinceMS: 1, Limit: 10}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ProposalID != "abc123" || rows[0].HistoryWindow[0].Value != 4.2 {
		t.Fatalf("unexpected Tier C rows: %#v", rows)
	}
	if rows[0].FinalActionResult["relay"] != "open" || rows[0].LaterOutcome["stable"] != true {
		t.Fatalf("nested maps not preserved: %#v", rows[0])
	}
}

// TestMQTTRuntimeClientTierCDecisionPages: the items come back as admitted,
// numbers as json.Number in their own spelling and every member kept, with
// the request scoped to the device and window asked for.
func TestMQTTRuntimeClientTierCDecisionPages(t *testing.T) {
	b := newFakeBroker()
	client := newTestMQTTClient(t, b, "tierc-items-1")
	var asked exportRequest
	b.publishHook = func(_ string, payload []byte) {
		if err := json.Unmarshal(payload, &asked); err != nil {
			t.Fatal(err)
		}
		b.respond(asked.DeviceID, asked.RequestID, map[string]any{
			"export_type": "tier_c_decision_log",
			"complete":    true,
			"items": []any{map[string]any{
				"device_id":                "unknown",
				"proposal_id":              "",
				"created_at":               json.Number("4000"),
				"approval_timeout_seconds": json.Number("300.0"),
				"action_executed":          nil,
				"extra":                    "kept",
			}},
		})
	}
	var items []map[string]any
	err := client.TierCDecisionPages(context.Background(), TierCDecisionLogRequest{BoundedWindow: BoundedWindow{DeviceID: "edge-1", SinceMS: 7, Limit: 10}},
		func(page []map[string]any, _ bool) bool { items = append(items, page...); return true })
	if err != nil {
		t.Fatal(err)
	}
	if asked.ExportType != "tier_c_decision_log" || asked.DeviceID != "edge-1" || asked.SinceMS == nil || *asked.SinceMS != 7 || asked.UntilMS != nil {
		t.Fatalf("request %+v", asked)
	}
	if len(items) != 1 {
		t.Fatalf("items %#v", items)
	}
	item := items[0]
	if item["created_at"] != json.Number("4000") || item["approval_timeout_seconds"] != json.Number("300.0") ||
		item["device_id"] != "unknown" || item["extra"] != "kept" {
		t.Fatalf("item not as admitted: %#v", item)
	}
	if v, present := item["action_executed"]; !present || v != nil {
		t.Fatalf("a null member is not kept as null: %#v", item)
	}
}

// tierCPager answers tier_c_decision_log requests with pages of size items
// each, total in all, numbering items from 0; tokens name the next start.
func tierCPager(t *testing.T, b *fakeBroker, total, size int, requests *[]exportRequest, refuseFirstToken bool) {
	t.Helper()
	refused := false
	b.publishHook = func(_ string, payload []byte) {
		var asked exportRequest
		if err := json.Unmarshal(payload, &asked); err != nil {
			t.Fatal(err)
		}
		*requests = append(*requests, asked)
		if refuseFirstToken && asked.PageToken != "" && !refused {
			refused = true
			b.respond(asked.DeviceID, asked.RequestID, map[string]any{"export_type": "tier_c_decision_log", "complete": false, "items": []any{}, "error": "page_token_invalid"})
			return
		}
		start := 0
		if asked.PageToken != "" {
			start, _ = strconv.Atoi(strings.TrimPrefix(asked.PageToken, "t"))
		}
		end := min(start+size, total)
		items := []any{}
		for i := start; i < end; i++ {
			items = append(items, map[string]any{"proposal_id": "p" + strconv.Itoa(i)})
		}
		resp := map[string]any{"export_type": "tier_c_decision_log", "complete": end == total, "items": items}
		if end < total {
			resp["next_page_token"] = "t" + strconv.Itoa(end)
		}
		b.respond(asked.DeviceID, asked.RequestID, resp)
	}
}

// TestTierCDecisionPagesTakesEveryPage reads an export of more items than
// MaxLimit across pages: every page is visited, in order, and none is held by
// the client.
func TestTierCDecisionPagesTakesEveryPage(t *testing.T) {
	b := newFakeBroker()
	client := newTestMQTTClient(t, b, "tierc-pages-1")
	var requests []exportRequest
	tierCPager(t, b, 2500, 1000, &requests, false)
	var seen []string
	err := client.TierCDecisionPages(context.Background(), TierCDecisionLogRequest{BoundedWindow: BoundedWindow{DeviceID: "edge-1", SinceMS: 1, Limit: 1000}},
		func(page []map[string]any, restarted bool) bool {
			if restarted {
				t.Fatal("no restart was asked for")
			}
			for _, item := range page {
				seen = append(seen, item["proposal_id"].(string))
			}
			return true
		})
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2500 || seen[0] != "p0" || seen[2499] != "p2499" || len(requests) != 3 {
		t.Fatalf("visited %d items over %d requests", len(seen), len(requests))
	}
	// The accumulating exports keep their bound.
	requests = nil
	if _, err := client.TierCDecisionLog(context.Background(), TierCDecisionLogRequest{BoundedWindow: BoundedWindow{DeviceID: "edge-1", SinceMS: 1, Limit: 1000}}); err == nil || !strings.Contains(err.Error(), "max item limit") {
		t.Fatalf("TierCDecisionLog over MaxLimit: %v", err)
	}
}

// TestTierCDecisionPagesStopsWhenTheVisitorStops requests no page after the
// visitor declines more.
func TestTierCDecisionPagesStopsWhenTheVisitorStops(t *testing.T) {
	b := newFakeBroker()
	client := newTestMQTTClient(t, b, "tierc-pages-2")
	var requests []exportRequest
	tierCPager(t, b, 2500, 1000, &requests, false)
	err := client.TierCDecisionPages(context.Background(), TierCDecisionLogRequest{BoundedWindow: BoundedWindow{DeviceID: "edge-1", SinceMS: 1, Limit: 1000}},
		func([]map[string]any, bool) bool { return false })
	if err != nil || len(requests) != 1 {
		t.Fatalf("err %v after %d requests", err, len(requests))
	}
}

// TestTierCDecisionPagesSignalsARestart: a refused page token begins the
// traversal again, and the visitor is told, so it can drop what it held.
func TestTierCDecisionPagesSignalsARestart(t *testing.T) {
	b := newFakeBroker()
	client := newTestMQTTClient(t, b, "tierc-pages-3")
	var requests []exportRequest
	tierCPager(t, b, 1500, 1000, &requests, true)
	var restarts, items int
	err := client.TierCDecisionPages(context.Background(), TierCDecisionLogRequest{BoundedWindow: BoundedWindow{DeviceID: "edge-1", SinceMS: 1, Limit: 1000}},
		func(page []map[string]any, restarted bool) bool {
			if restarted {
				restarts++
				items = 0
			}
			items += len(page)
			return true
		})
	if err != nil || restarts != 1 || items != 1500 {
		t.Fatalf("err %v, restarts %d, items %d", err, restarts, items)
	}
}

func TestMQTTRuntimeClientReasoningLog(t *testing.T) {
	b := newFakeBroker()
	client := newTestMQTTClient(t, b, "reasoning-1")
	b.publishHook = func(_ string, payload []byte) {
		var req exportRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			t.Fatal(err)
		}
		if req.ExportType != "reasoning_log" {
			t.Fatalf("export_type = %q", req.ExportType)
		}
		b.respond(req.DeviceID, req.RequestID, map[string]any{
			"export_type": "reasoning_log",
			"complete":    true,
			"items": []any{map[string]any{
				"device_id":        "edge-1",
				"timestamp":        float64(5000),
				"trigger_name":     "overcurrent",
				"tier_used":        "gateway",
				"model":            "llama-3.2-3b",
				"prompt":           "explain",
				"response":         "voltage sag caused current spike",
				"reasoning_source": "gateway_model",
				"tokens_used":      float64(42),
				"latency_ms":       float64(1250),
				"reasoning_status": "complete",
				"correlation_id":   "corr-1",
			}},
		})
	}

	rows, err := client.ReasoningLog(context.Background(), ReasoningLogRequest{BoundedWindow: BoundedWindow{DeviceID: "edge-1", SinceMS: 1, Limit: 10}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows = %d", len(rows))
	}
	row := rows[0]
	if row.CorrelationID != "corr-1" || row.ReasoningStatus != "complete" || row.LatencyMS != 1250 {
		t.Fatalf("reasoning row not mapped: %#v", row)
	}
	if row.CreatedAtMS != 5000 || row.Model != "llama-3.2-3b" || row.TriggerName != "overcurrent" {
		t.Fatalf("reasoning timestamp/model/trigger not mapped: %#v", row)
	}
}

func TestMQTTRuntimeClientReasoningLogFiltersForwarded(t *testing.T) {
	b := newFakeBroker()
	client := newTestMQTTClient(t, b, "reasoning-filter-1")
	b.publishHook = func(_ string, payload []byte) {
		var req exportRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			t.Fatal(err)
		}
		if req.ExportType != "reasoning_log" {
			t.Fatalf("export_type = %q", req.ExportType)
		}
		wantParams := map[string]any{
			"tier_used":        "gateway",
			"reasoning_status": "incomplete",
			"correlation_id":   "corr-1",
		}
		for key, want := range wantParams {
			if got := req.Params[key]; got != want {
				t.Fatalf("param %s = %#v, want %#v in %#v", key, got, want, req.Params)
			}
		}
		if _, sent := req.Params["action_tier"]; sent {
			t.Fatalf("the action_tier filter gateway-api/v2 removed was sent: %#v", req.Params)
		}
		b.respond(req.DeviceID, req.RequestID, map[string]any{
			"export_type": "reasoning_log",
			"complete":    true,
			"items":       []any{},
		})
	}

	rows, err := client.ReasoningLog(context.Background(), ReasoningLogRequest{
		BoundedWindow:   BoundedWindow{DeviceID: "edge-1", SinceMS: 1, UntilMS: 2, Limit: 10},
		TierUsed:        "gateway",
		ReasoningStatus: "incomplete",
		CorrelationID:   "corr-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("expected empty rows, got %#v", rows)
	}
}

func TestMQTTRuntimeClientReasoningLogRuntimeError(t *testing.T) {
	b := newFakeBroker()
	client := newTestMQTTClient(t, b, "reasoning-error-1")
	b.publishHook = func(_ string, payload []byte) {
		var req exportRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			t.Fatal(err)
		}
		b.respond(req.DeviceID, req.RequestID, map[string]any{
			"export_type": "reasoning_log",
			"complete":    true,
			"error":       "reasoning log unavailable",
			"items":       []any{},
		})
	}

	_, err := client.ReasoningLog(context.Background(), ReasoningLogRequest{BoundedWindow: BoundedWindow{DeviceID: "edge-1", SinceMS: 1, Limit: 10}})
	if err == nil || !strings.Contains(err.Error(), "the runtime reported an error") || strings.Contains(err.Error(), "reasoning log unavailable") {
		t.Fatalf("expected the runtime error without its page text, got %v", err)
	}
}

func TestMQTTRuntimeClientIgnoresUnmatchedResponseID(t *testing.T) {
	b := newFakeBroker()
	client := newTestMQTTClient(t, b, "wanted-id")
	b.publishHook = func(_ string, payload []byte) {
		var req exportRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			t.Fatal(err)
		}
		b.respond(req.DeviceID, "other-id", map[string]any{
			"export_type": "health",
			"complete":    true,
			"items":       []any{map[string]any{"device_id": "wrong", "uptime_s": 1}},
		})
		b.respond(req.DeviceID, req.RequestID, map[string]any{
			"export_type": "health",
			"complete":    true,
			"items":       []any{map[string]any{"device_id": "edge-1", "uptime_s": 42}},
		})
	}

	health, err := client.Health(context.Background(), HealthRequest{DeviceID: "edge-1"})
	if err != nil {
		t.Fatal(err)
	}
	if health.DeviceID != "edge-1" || health.UptimeS != 42 {
		t.Fatalf("unmatched response was not ignored: %#v", health)
	}
}

func TestMQTTRuntimeClientSubscribesOnceForConcurrentFirstRequests(t *testing.T) {
	b := newFakeBroker()
	client := newTestMQTTClient(t, b, "concurrent-health", "concurrent-actions")
	b.publishHook = func(_ string, payload []byte) {
		var req exportRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			t.Error(err)
			return
		}
		switch req.ExportType {
		case "health":
			b.respond(req.DeviceID, req.RequestID, map[string]any{
				"export_type": "health",
				"complete":    true,
				"items":       []any{map[string]any{"device_id": "edge-1", "status": "healthy"}},
			})
		case "action_log":
			b.respond(req.DeviceID, req.RequestID, map[string]any{
				"export_type": "action_log",
				"complete":    true,
				"items":       []any{},
			})
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	errCh := make(chan error, 2)
	go func() {
		defer wg.Done()
		_, err := client.Health(context.Background(), HealthRequest{DeviceID: "edge-1"})
		errCh <- err
	}()
	go func() {
		defer wg.Done()
		_, err := client.ActionLog(context.Background(), ActionLogRequest{BoundedWindow: BoundedWindow{DeviceID: "edge-1", SinceMS: 1, Limit: 10}})
		errCh <- err
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatal(err)
		}
	}
	if got := b.subscribeCount("ori/edge-1/export/response/+"); got != 1 {
		t.Fatalf("subscribe count = %d, want 1", got)
	}
}

func TestMQTTRuntimeClientPaginatesUntilComplete(t *testing.T) {
	b := newFakeBroker()
	client := newTestMQTTClient(t, b, "page-1", "page-2")
	b.publishHook = func(_ string, payload []byte) {
		var req exportRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			t.Fatal(err)
		}
		if req.PageToken == "" {
			b.respond(req.DeviceID, req.RequestID, map[string]any{
				"export_type":     "action_log",
				"complete":        false,
				"next_page_token": "1",
				"items":           []any{map[string]any{"action_name": "first", "timestamp": float64(1)}},
			})
			return
		}
		b.respond(req.DeviceID, req.RequestID, map[string]any{
			"export_type": "action_log",
			"complete":    true,
			"items":       []any{map[string]any{"action_name": "second", "timestamp": float64(2)}},
		})
	}

	rows, err := client.ActionLog(context.Background(), ActionLogRequest{BoundedWindow: BoundedWindow{DeviceID: "edge-1", SinceMS: 1, Limit: 1}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].ActionName != "first" || rows[1].ActionName != "second" {
		t.Fatalf("pagination not assembled: %#v", rows)
	}
	requests := b.publishedRequests()
	if len(requests) != 2 || requests[1].PageToken != "1" {
		t.Fatalf("unexpected paged requests: %#v", requests)
	}
}

func TestMQTTRuntimeClientTimeout(t *testing.T) {
	b := newFakeBroker()
	client := newTestMQTTClient(t, b, "timeout-1")
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()

	_, err := client.Health(ctx, HealthRequest{DeviceID: "edge-1"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want deadline exceeded", err)
	}
}

func TestMQTTRuntimeClientRejectsRepeatedPageToken(t *testing.T) {
	b := newFakeBroker()
	client := newTestMQTTClient(t, b, "repeat-1", "repeat-2")
	b.publishHook = func(_ string, payload []byte) {
		var req exportRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			t.Fatal(err)
		}
		b.respond(req.DeviceID, req.RequestID, map[string]any{
			"export_type":     "action_log",
			"complete":        false,
			"next_page_token": "same-token",
			"items":           []any{},
		})
	}

	_, err := client.ActionLog(context.Background(), ActionLogRequest{BoundedWindow: BoundedWindow{DeviceID: "edge-1", SinceMS: 1, Limit: 10}})
	if err == nil || !strings.Contains(err.Error(), "repeated a next_page_token") || strings.Contains(err.Error(), "same-token") {
		t.Fatalf("expected repeated page token error without the token, got %v", err)
	}
}

func TestMQTTRuntimeClientRuntimeError(t *testing.T) {
	b := newFakeBroker()
	client := newTestMQTTClient(t, b, "error-1")
	b.publishHook = func(_ string, payload []byte) {
		var req exportRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			t.Fatal(err)
		}
		b.respond(req.DeviceID, req.RequestID, map[string]any{
			"export_type": "health",
			"complete":    true,
			"error":       "state store unavailable",
			"items":       []any{},
		})
	}

	_, err := client.Health(context.Background(), HealthRequest{DeviceID: "edge-1"})
	if err == nil || !strings.Contains(err.Error(), "the runtime reported an error") || strings.Contains(err.Error(), "state store unavailable") {
		t.Fatalf("expected the runtime error without its page text, got %v", err)
	}
}

func TestMQTTRuntimeClientSignsExportRequestAndVerifiesResponse(t *testing.T) {
	b := newFakeBroker()
	now := time.UnixMilli(1234567890000)
	client, err := NewMQTTClient(
		b,
		WithRequestIDFunc(func() (string, error) { return "health-signed", nil }),
		WithMessageAuth("current-secret", "", func() time.Time { return now }),
	)
	if err != nil {
		t.Fatal(err)
	}
	b.publishHook = func(_ string, payload []byte) {
		verifier, err := mqttauth.NewVerifier(mqttauth.Config{SharedSecret: "current-secret", Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		unsigned, err := verifier.VerifyJSON(payload, contracts.ExportRequestMessageType, "edge-1", "health-signed")
		if err != nil {
			t.Fatal(err)
		}
		if unsigned["export_type"] != "health" {
			t.Fatalf("unexpected export request: %#v", unsigned)
		}
		resp := map[string]any{"request_id": "health-signed", "device_id": "edge-1", "export_type": "health", "complete": true, "items": []any{map[string]any{"device_id": "edge-1", "status": "healthy"}}}
		resp = withEnvelope(resp)
		b.respondRaw("edge-1", "health-signed", signedExportPayload(t, resp, "current-secret", now))
	}
	if _, err := client.Health(context.Background(), HealthRequest{DeviceID: "edge-1"}); err != nil {
		t.Fatal(err)
	}
}

func TestMQTTRuntimeClientAcceptsPreviousSecretForResponse(t *testing.T) {
	b := newFakeBroker()
	now := time.UnixMilli(1234567890000)
	client, err := NewMQTTClient(
		b,
		WithRequestIDFunc(func() (string, error) { return "health-prev", nil }),
		WithMessageAuth("current-secret", "previous-secret", func() time.Time { return now }),
	)
	if err != nil {
		t.Fatal(err)
	}
	b.publishHook = func(_ string, _ []byte) {
		resp := map[string]any{"request_id": "health-prev", "device_id": "edge-1", "export_type": "health", "complete": true, "items": []any{map[string]any{"device_id": "edge-1", "status": "healthy"}}}
		resp = withEnvelope(resp)
		b.respondRaw("edge-1", "health-prev", signedExportPayload(t, resp, "previous-secret", now))
	}
	if _, err := client.Health(context.Background(), HealthRequest{DeviceID: "edge-1"}); err != nil {
		t.Fatal(err)
	}
}

func TestMQTTRuntimeClientDecryptsSensitiveExportResponse(t *testing.T) {
	b := newFakeBroker()
	now := time.UnixMilli(1234567890000)
	client, err := NewMQTTClient(
		b,
		WithRequestIDFunc(func() (string, error) { return "history-secure", nil }),
		WithMessageAuth(exportCurrentSecret, "", func() time.Time { return now }),
		WithMessageEncryption(exportCurrentSecret, ""),
	)
	if err != nil {
		t.Fatal(err)
	}
	b.publishHook = func(_ string, _ []byte) {
		plain := map[string]any{"request_id": "history-secure", "device_id": "edge-1", "export_type": "sensor_history", "complete": true, "items": []any{map[string]any{"sensor_id": "current-main", "value": 4.2}}}
		plain = withEnvelope(plain)
		encrypted, err := exportseal.Payload(exportCurrentSecret, plain)
		if err != nil {
			t.Fatal(err)
		}
		b.respondRaw("edge-1", "history-secure", signedExportPayload(t, encrypted, exportCurrentSecret, now))
	}
	rows, err := client.SensorHistory(context.Background(), SensorHistoryRequest{BoundedWindow: BoundedWindow{DeviceID: "edge-1", SinceMS: 1, UntilMS: 2, Limit: 10}, SensorID: "current-main"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].AvgValue != 4.2 {
		t.Fatalf("unexpected rows: %#v", rows)
	}
}

func TestMQTTRuntimeClientRejectsTamperedEncryptedExportResponse(t *testing.T) {
	b := newFakeBroker()
	now := time.UnixMilli(1234567890000)
	client, err := NewMQTTClient(
		b,
		WithRequestIDFunc(func() (string, error) { return "history-tampered", nil }),
		WithMessageAuth(exportCurrentSecret, "", func() time.Time { return now }),
		WithMessageEncryption(exportCurrentSecret, ""),
	)
	if err != nil {
		t.Fatal(err)
	}
	b.publishHook = func(_ string, _ []byte) {
		plain := map[string]any{"request_id": "history-tampered", "device_id": "edge-1", "export_type": "sensor_history", "complete": true, "items": []any{}}
		plain = withEnvelope(plain)
		encrypted, err := exportseal.Payload(exportCurrentSecret, plain)
		if err != nil {
			t.Fatal(err)
		}
		envelope := encrypted["encryption"].(map[string]any)
		envelope["ciphertext"] = "AAAA" + envelope["ciphertext"].(string)
		b.respondRaw("edge-1", "history-tampered", signedExportPayload(t, encrypted, exportCurrentSecret, now))
	}
	_, err = client.SensorHistory(context.Background(), SensorHistoryRequest{BoundedWindow: BoundedWindow{DeviceID: "edge-1", SinceMS: 1, UntilMS: 2, Limit: 10}, SensorID: "current-main"})
	if err == nil || !strings.Contains(err.Error(), mqttauth.ReasonExportDecryptionFailed) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestMQTTRuntimeClientRejectsPlainSensitiveExportWhenEncryptionEnabled(t *testing.T) {
	b := newFakeBroker()
	now := time.UnixMilli(1234567890000)
	client, err := NewMQTTClient(
		b,
		WithRequestIDFunc(func() (string, error) { return "history-plain", nil }),
		WithMessageAuth(exportCurrentSecret, "", func() time.Time { return now }),
		WithMessageEncryption(exportCurrentSecret, ""),
	)
	if err != nil {
		t.Fatal(err)
	}
	b.publishHook = func(_ string, _ []byte) {
		plain := map[string]any{"request_id": "history-plain", "device_id": "edge-1", "export_type": "sensor_history", "complete": true, "items": []any{}}
		plain = withEnvelope(plain)
		b.respondRaw("edge-1", "history-plain", signedExportPayload(t, plain, exportCurrentSecret, now))
	}
	_, err = client.SensorHistory(context.Background(), SensorHistoryRequest{BoundedWindow: BoundedWindow{DeviceID: "edge-1", SinceMS: 1, UntilMS: 2, Limit: 10}, SensorID: "current-main"})
	if err == nil || !strings.Contains(err.Error(), mqttauth.ReasonExportFormatUnknown) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestMQTTRuntimeClientRequiresMessageAuth(t *testing.T) {
	for name, opts := range map[string][]MQTTClientOption{
		"no options":      nil,
		"encryption only": {WithMessageEncryption(exportCurrentSecret, "")},
	} {
		if _, err := NewMQTTClient(newFakeBroker(), opts...); err == nil || !strings.Contains(err.Error(), "message auth is required") {
			t.Fatalf("%s: unexpected error: %v", name, err)
		}
	}
}

func TestMQTTRuntimeClientPreservesAuthOptionError(t *testing.T) {
	b := newFakeBroker()
	_, err := NewMQTTClient(b, WithMessageAuth("same-secret", "same-secret", time.Now))
	if err == nil || !strings.Contains(err.Error(), "previous shared secret") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestMQTTRuntimeClientPreservesEncryptionOptionError(t *testing.T) {
	b := newFakeBroker()
	_, err := NewMQTTClient(b, WithMessageEncryption("", ""))
	if err == nil || !strings.Contains(err.Error(), "fewer than 32 bytes") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestReceiptValueReadsOnlyAPositiveInstant(t *testing.T) {
	cases := map[string]struct {
		value any
		want  int64
	}{
		"absent":       {nil, 0},
		"null":         {nil, 0},
		"string":       {"2450", 0},
		"bool":         {true, 0},
		"object":       {map[string]any{}, 0},
		"negative":     {float64(-5), 0},
		"zero":         {float64(0), 0},
		"fraction":     {float64(2450.7), 0},
		"huge":         {9.9e18, 0},
		"beyond-range": {1e300, 0},
		"exact-limit":  {float64(1 << 53), 0},
		"rounded-up":   {float64(9007199254740993), 0},
		"last-exact":   {float64(1<<53 - 1), 1<<53 - 1},
		"exact-digits": {json.Number("9007199254740993"), 0},
		"exact-below":  {json.Number("9007199254740991"), 9007199254740991},
		"exact-frac":   {json.Number("2450.7"), 0},
		"exact-neg":    {json.Number("-5"), 0},
		"exact-value":  {json.Number("1717000000480"), 1717000000480},
		"infinite":     {math.Inf(1), 0},
		"nan":          {math.NaN(), 0},
		"instant":      {float64(1717000000480), 1717000000480},
	}
	for name, tc := range cases {
		item := map[string]any{}
		if name != "absent" {
			item["received_at_ms"] = tc.value
		}
		if got := receiptValue(item, "received_at_ms"); got != tc.want {
			t.Fatalf("%s: receiptValue = %d, want %d", name, got, tc.want)
		}
	}
}
