// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package contracts

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestTopicsMatchGatewaySpec(t *testing.T) {
	reqTopic, err := RequestTopic("site-a")
	if err != nil {
		t.Fatal(err)
	}
	if reqTopic != "ori/site-a/reasoning/request" {
		t.Fatalf("unexpected request topic: %s", reqTopic)
	}

	respTopic, err := ResponseTopic("site-a")
	if err != nil {
		t.Fatal(err)
	}
	if respTopic != "ori/site-a/reasoning/response" {
		t.Fatalf("unexpected response topic: %s", respTopic)
	}

	// gateway-api/v3: a heartbeat for each device, in its own namespace.
	healthTopic, err := GatewayHealthTopic("site-a")
	if err != nil || healthTopic != "ori/site-a/gateway/health" {
		t.Fatalf("unexpected heartbeat topic: %s (%v)", healthTopic, err)
	}
	for _, bad := range []string{"", "a/b", "+", "#", "a|b"} {
		if _, err := GatewayHealthTopic(bad); err == nil {
			t.Fatalf("heartbeat topic built for device %q", bad)
		}
	}
	if family, ok := PayloadFamily(healthTopic); !ok || family != FamilyGatewayHealth {
		t.Fatalf("the heartbeat topic is in family %q (%v)", family, ok)
	}
	if _, ok := PayloadFamily("ori/gateway/health"); ok {
		t.Fatal("v2's site-wide heartbeat topic is still a payload family")
	}

	if GatewayReasoningRequestTopicFilter != "ori/+/reasoning/request" {
		t.Fatalf("unexpected request subscription topic: %s", GatewayReasoningRequestTopicFilter)
	}
	if HeartbeatMessageType != "gateway.heartbeat" {
		t.Fatalf("unexpected heartbeat message type: %s", HeartbeatMessageType)
	}
	if RuntimeHeartbeatMessageType != "runtime.heartbeat" {
		t.Fatalf("unexpected runtime heartbeat message type: %s", RuntimeHeartbeatMessageType)
	}
	if RuntimeNodeHeartbeatTopicFilter != "ori/+/runtime/heartbeat" {
		t.Fatalf("unexpected runtime heartbeat filter: %s", RuntimeNodeHeartbeatTopicFilter)
	}
	if HeartbeatAuthScheme != "hmac-sha256" {
		t.Fatalf("unexpected heartbeat auth scheme: %s", HeartbeatAuthScheme)
	}

	runtimeBeatTopic, err := RuntimeNodeHeartbeatTopic("site-a")
	if err != nil {
		t.Fatal(err)
	}
	if runtimeBeatTopic != "ori/site-a/runtime/heartbeat" {
		t.Fatalf("unexpected runtime heartbeat topic: %s", runtimeBeatTopic)
	}
	deviceID, err := DeviceIDFromRuntimeNodeHeartbeatTopic(runtimeBeatTopic)
	if err != nil {
		t.Fatal(err)
	}
	if deviceID != "site-a" {
		t.Fatalf("unexpected runtime heartbeat topic device_id: %s", deviceID)
	}

	exportReqTopic, err := ExportRequestTopic("site-a")
	if err != nil {
		t.Fatal(err)
	}
	if exportReqTopic != "ori/site-a/export/request" {
		t.Fatalf("unexpected export request topic: %s", exportReqTopic)
	}

	exportRespTopic, err := ExportResponseTopic("site-a", "req-1")
	if err != nil {
		t.Fatal(err)
	}
	if exportRespTopic != "ori/site-a/export/response/req-1" {
		t.Fatalf("unexpected export response topic: %s", exportRespTopic)
	}

	exportRespFilter, err := ExportResponseTopicFilter("site-a")
	if err != nil {
		t.Fatal(err)
	}
	if exportRespFilter != "ori/site-a/export/response/+" {
		t.Fatalf("unexpected export response filter: %s", exportRespFilter)
	}
}

func TestTopicHelpersRejectInvalidDeviceIDs(t *testing.T) {
	invalid := []string{
		"",
		" site-a",
		"site-a ",
		"site/a",
		"site+a",
		"site#a",
		"site|a",
	}

	for _, deviceID := range invalid {
		if topic, err := RequestTopic(deviceID); err == nil {
			t.Fatalf("RequestTopic(%q) returned %q, expected error", deviceID, topic)
		}
		if topic, err := ResponseTopic(deviceID); err == nil {
			t.Fatalf("ResponseTopic(%q) returned %q, expected error", deviceID, topic)
		}
		if topic, err := ExportRequestTopic(deviceID); err == nil {
			t.Fatalf("ExportRequestTopic(%q) returned %q, expected error", deviceID, topic)
		}
		if topic, err := RuntimeNodeHeartbeatTopic(deviceID); err == nil {
			t.Fatalf("RuntimeNodeHeartbeatTopic(%q) returned %q, expected error", deviceID, topic)
		}
		if topic, err := ExportResponseTopicFilter(deviceID); err == nil {
			t.Fatalf("ExportResponseTopicFilter(%q) returned %q, expected error", deviceID, topic)
		}
	}

	invalidRequestIDs := []string{"req/1", "req 1", "req	1", "req+1", "", strings.Repeat("a", 129)}
	for _, requestID := range invalidRequestIDs {
		if topic, err := ExportResponseTopic("site-a", requestID); err == nil {
			t.Fatalf("ExportResponseTopic returned %q, expected invalid request_id error", topic)
		}
	}
}

func TestTopicHelpersDoNotUseLegacyGatewayNamespace(t *testing.T) {
	reqTopic, err := RequestTopic("site-a")
	if err != nil {
		t.Fatal(err)
	}
	respTopic, err := ResponseTopic("site-a")
	if err != nil {
		t.Fatal(err)
	}

	legacyFragments := []string{
		"ori/gateway/site-a/reason/request",
		"ori/gateway/site-a/reason/response",
		"/reason/request",
		"/reason/response",
	}
	for _, fragment := range legacyFragments {
		if strings.Contains(reqTopic, fragment) {
			t.Fatalf("request topic %q contains legacy fragment %q", reqTopic, fragment)
		}
		if strings.Contains(respTopic, fragment) {
			t.Fatalf("response topic %q contains legacy fragment %q", respTopic, fragment)
		}
	}
}

func TestValidateResponseForRequestRequiresCorrelation(t *testing.T) {
	req := ReasoningRequest{RequestID: "req-1", DeviceID: "site-a", Prompt: "p", ActionTierHint: "A"}
	resp := ReasoningResponse{RequestID: "other"}
	if err := ValidateResponseForRequest(req, resp); err == nil {
		t.Fatal("expected request_id mismatch error")
	}
}

func TestValidateRequestRejectsInvalidDeviceID(t *testing.T) {
	req := ReasoningRequest{RequestID: "req-1", DeviceID: "site/a", Prompt: "p", ActionTierHint: "A"}
	if err := ValidateRequest(req); err == nil {
		t.Fatal("expected invalid device_id error")
	}
}

func TestValidateRequestRejectsInvalidRequestID(t *testing.T) {
	req := ReasoningRequest{RequestID: "req/1", DeviceID: "site-a", Prompt: "p", ActionTierHint: "A"}
	if err := ValidateRequest(req); err == nil {
		t.Fatal("expected invalid request_id error")
	}
}

func TestValidateRequestRejectsInvalidTier(t *testing.T) {
	req := ReasoningRequest{RequestID: "req-1", DeviceID: "site-a", Prompt: "p", ActionTierHint: "cloud"}
	if err := ValidateRequest(req); err == nil {
		t.Fatal("expected invalid tier error")
	}
}

func TestNewErrorResponsePreservesRequestID(t *testing.T) {
	resp := NewErrorResponse("req-1", "site-a", "provider timeout")
	if resp.RequestID != "req-1" {
		t.Fatalf("unexpected request_id: %s", resp.RequestID)
	}
	if resp.Error == nil || *resp.Error != "provider timeout" {
		t.Fatalf("expected error response, got %#v", resp.Error)
	}
}

// TestReasoningReplyAndHeartbeatCarryNoDroppedMember: a gateway-api/v3
// reasoning reply, an error reply included, carries no action report
// (action_tier, confidence, proposed_action), and the gateway heartbeat no
// sim_available, whatever the producer set.
func TestReasoningReplyAndHeartbeatCarryNoDroppedMember(t *testing.T) {
	bounded := "provider timeout"
	auth := &HeartbeatAuth{Scheme: HeartbeatAuthScheme, SignedAtMS: 1, Signature: "s"}
	payloads := map[string]any{
		"error reply": NewErrorResponse("req-1", "site-a", "provider timeout"),
		"full reply": ReasoningResponse{
			RequestID: "req-1", DeviceID: "site-a", Text: "t", Model: "m",
			TokensUsed: 1, LatencyMS: 1, Error: &bounded, Auth: auth,
		},
		"heartbeat": Heartbeat{
			Status: "healthy", UptimeS: 1, Provider: "echo", TimestampMS: 1,
			WebhookBridge: &WebhookBridgePosture{}, Auth: auth,
		},
	}
	for name, payload := range payloads {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		var members map[string]json.RawMessage
		if err := json.Unmarshal(raw, &members); err != nil {
			t.Fatal(err)
		}
		for _, dropped := range []string{"action_tier", "confidence", "proposed_action", "sim_available"} {
			if _, ok := members[dropped]; ok {
				t.Errorf("%s carries %s: %s", name, dropped, raw)
			}
		}
	}
	if got := NewErrorResponse("req-1", "site-a", "x"); got.RequestID != "req-1" || got.DeviceID != "site-a" {
		t.Fatalf("error reply does not echo its request: %#v", got)
	}
}

func TestGoldenFixturesRoundTrip(t *testing.T) {
	cases := []struct {
		path string
		dest any
	}{
		{"testdata/reasoning_request.json", &ReasoningRequest{}},
		{"testdata/reasoning_response.json", &ReasoningResponse{}},
		{"testdata/reasoning_error_response.json", &ReasoningResponse{}},
		{"testdata/heartbeat.json", &Heartbeat{}},
		{"testdata/runtime_node_heartbeat.json", &RuntimeNodeHeartbeat{}},
		{"testdata/runtime_node_heartbeat_evidence.json", &RuntimeNodeHeartbeat{}},
	}

	for _, tc := range cases {
		fixture, err := os.ReadFile(tc.path)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(fixture, tc.dest); err != nil {
			t.Fatalf("%s did not unmarshal: %v", tc.path, err)
		}
		encoded, err := json.Marshal(tc.dest)
		if err != nil {
			t.Fatalf("%s did not marshal: %v", tc.path, err)
		}
		want := strings.TrimSpace(string(fixture))
		if string(encoded) != want {
			t.Fatalf("%s round-trip drifted:\nwant %s\n got %s", tc.path, want, encoded)
		}
	}
}

func readContractFixture(t *testing.T, path string) []byte {
	t.Helper()
	fixture, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return fixture
}

func assertFixtureRoundTrip(t *testing.T, path string, dest any) {
	t.Helper()
	fixture := readContractFixture(t, path)
	if err := json.Unmarshal(fixture, dest); err != nil {
		t.Fatalf("%s did not unmarshal: %v", path, err)
	}
	encoded, err := json.Marshal(dest)
	if err != nil {
		t.Fatalf("%s did not marshal: %v", path, err)
	}
	want := strings.TrimSpace(string(fixture))
	if string(encoded) != want {
		t.Fatalf("%s round-trip drifted:\nwant %s\n got %s", path, want, encoded)
	}
}

func TestReasoningRequestFixtureRoundTrip(t *testing.T) {
	var req ReasoningRequest
	assertFixtureRoundTrip(t, "testdata/reasoning_request.json", &req)
	if req.RequestID == "" || req.DeviceID != "site-a" || req.ActionTierHint != ActionTierD {
		t.Fatalf("unexpected request fixture: %#v", req)
	}
	if len(req.Context.History) != 1 || req.Context.History[0].Value != 8.1 {
		t.Fatalf("unexpected request history fixture: %#v", req.Context.History)
	}
}

func TestReasoningResponseFixtureRoundTrip(t *testing.T) {
	var resp ReasoningResponse
	assertFixtureRoundTrip(t, "testdata/reasoning_response.json", &resp)
	if resp.RequestID == "" || resp.DeviceID != "site-a" || resp.Error != nil {
		t.Fatalf("unexpected response fixture: %#v", resp)
	}
}

func TestReasoningErrorResponseFixtureIncludesError(t *testing.T) {
	var resp ReasoningResponse
	assertFixtureRoundTrip(t, "testdata/reasoning_error_response.json", &resp)
	if resp.RequestID != "7d4bd5ee-7f7e-4f11-bdab-a4b3fb3ca7a3" {
		t.Fatalf("error response request_id drifted: %q", resp.RequestID)
	}
	if resp.Error == nil || *resp.Error == "" {
		t.Fatalf("error response fixture must include error: %#v", resp)
	}
}

func TestHeartbeatFixtureRoundTrip(t *testing.T) {
	var hb Heartbeat
	fixture := readContractFixture(t, "testdata/heartbeat.json")
	assertFixtureRoundTrip(t, "testdata/heartbeat.json", &hb)
	if hb.UptimeS != 12.5 {
		t.Fatalf("heartbeat uptime_s = %v, want 12.5", hb.UptimeS)
	}
	var raw map[string]any
	if err := json.Unmarshal(fixture, &raw); err != nil {
		t.Fatal(err)
	}
	if raw["uptime_s"] != 12.5 {
		t.Fatalf("heartbeat fixture must use float uptime_s=12.5, got %#v", raw["uptime_s"])
	}
}

func TestRuntimeNodeHeartbeatFixtureRoundTrip(t *testing.T) {
	var hb RuntimeNodeHeartbeat
	assertFixtureRoundTrip(t, "testdata/runtime_node_heartbeat.json", &hb)
	if hb.DeviceID != "dev-01" || hb.ActiveTriggers == nil {
		t.Fatalf("unexpected runtime heartbeat fixture: %#v", hb)
	}
}

func TestSDKFixtureAlignmentDocumented(t *testing.T) {
	doc := string(readContractFixture(t, "testdata/README.md"))
	if !strings.Contains(doc, "ori-sdk") || !strings.Contains(doc, "canonical gateway fixture source") {
		t.Fatalf("fixture README must document SDK alignment, got: %s", doc)
	}
}

func TestHeartbeatWebhookBridgePostureJSON(t *testing.T) {
	beat := Heartbeat{
		Status:        "healthy",
		UptimeS:       1.5,
		Provider:      "echo",
		TimestampMS:   123,
		WebhookBridge: &WebhookBridgePosture{Enabled: true, Ready: true, ProviderCIDRCount: 2},
	}
	payload, err := json.Marshal(beat)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(payload), "webhook_bridge") {
		t.Fatalf("webhook bridge posture omitted: %s", payload)
	}
	var decoded Heartbeat
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.WebhookBridge == nil || !decoded.WebhookBridge.Ready || decoded.WebhookBridge.ProviderCIDRCount != 2 {
		t.Fatalf("posture did not round-trip: %#v", decoded.WebhookBridge)
	}
}

// TestAppNoticeTopicsMatchTheContract holds app-notice/v1's two topics and
// message types exactly, and reads a notice topic's device back.
func TestAppNoticeTopicsMatchTheContract(t *testing.T) {
	notice, err := RuntimeAppNoticeTopic("site-a")
	if err != nil || notice != "ori/site-a/runtime/app-notice" {
		t.Fatalf("notice topic %q, %v", notice, err)
	}
	ack, err := RuntimeAppNoticeAckTopic("site-a")
	if err != nil || ack != "ori/site-a/runtime/app-notice/ack" {
		t.Fatalf("ack topic %q, %v", ack, err)
	}
	if AppNoticeMessageType != "app_notice" || AppNoticeAckMessageType != "app_notice_ack" {
		t.Fatalf("message types %q, %q", AppNoticeMessageType, AppNoticeAckMessageType)
	}
	if device, err := DeviceIDFromRuntimeAppNoticeTopic(notice); err != nil || device != "site-a" {
		t.Fatalf("device %q, %v", device, err)
	}
	for _, topic := range []string{ack, "ori/site-a/runtime/alert-delivery", "ori/+/runtime/app-notice", "x/site-a/runtime/app-notice"} {
		if _, err := DeviceIDFromRuntimeAppNoticeTopic(topic); err == nil {
			t.Errorf("%q read as a notice topic", topic)
		}
	}
	for family, want := range map[string]int{FamilyRuntimeAppNotice: 8192, FamilyRuntimeAppNoticeAck: 4096} {
		if PayloadMaxima[family] != want {
			t.Errorf("%s maximum %d, want %d", family, PayloadMaxima[family], want)
		}
	}
}
