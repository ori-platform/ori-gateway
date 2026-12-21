// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package site

import (
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
	"github.com/ori-platform/ori-gateway/internal/mqttauth/mqttauthtest"
)

func TestRuntimeHeartbeatHandlerUpdatesRegistry(t *testing.T) {
	now := time.UnixMilli(1234567895000)
	clock := newFakeReceiptClock(now.UnixMilli())
	reg := clock.registry()
	handler, err := newSigningHandler(t, reg)
	if err != nil {
		t.Fatal(err)
	}
	var members map[string]any
	if err := json.Unmarshal(runtimeHeartbeatPayload(t, contracts.RuntimeNodeHeartbeat{
		DeviceID:       "dev-01",
		Status:         NodeStatusHealthy,
		LastSeenMS:     1234567890000,
		ActiveTriggers: []string{"high_current"},
	}), &members); err != nil {
		t.Fatal(err)
	}
	// A producer-supplied gateway_seen_ms is admitted and never read: the
	// gateway stamps its own receipt.
	members["gateway_seen_ms"] = 999
	payload, err := json.Marshal(members)
	if err != nil {
		t.Fatal(err)
	}

	if err := handler.Handle("ori/dev-01/runtime/heartbeat", payload); err != nil {
		t.Fatal(err)
	}
	snapshot := reg.Snapshot()
	if len(snapshot) != 1 {
		t.Fatalf("expected one node, got %d", len(snapshot))
	}
	got := snapshot[0]
	if got.DeviceID != "dev-01" || got.Status != NodeStatusHealthy || got.LastSeenMS != 1234567890000 {
		t.Fatalf("unexpected heartbeat: %#v", got)
	}
	if got.GatewaySeen != now.UnixMilli() {
		t.Fatalf("gateway_seen_ms = %d, want %d", got.GatewaySeen, now.UnixMilli())
	}
	if len(got.ActiveTriggers) != 1 || got.ActiveTriggers[0] != "high_current" {
		t.Fatalf("unexpected active triggers: %#v", got.ActiveTriggers)
	}
}

func TestRuntimeHeartbeatHandlerRejectsTopicPayloadDeviceMismatch(t *testing.T) {
	reg := NewRegistry()
	handler, err := newSigningHandler(t, reg)
	if err != nil {
		t.Fatal(err)
	}
	payload := runtimeHeartbeatPayload(t, contracts.RuntimeNodeHeartbeat{
		DeviceID:       "dev-02",
		Status:         NodeStatusHealthy,
		LastSeenMS:     1234567890000,
		ActiveTriggers: []string{},
	})

	err = handler.Handle("ori/dev-01/runtime/heartbeat", payload)
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(reg.Snapshot()) != 0 {
		t.Fatal("registry should not update after rejected heartbeat")
	}
}

func TestRuntimeHeartbeatHandlerRejectsInvalidStatus(t *testing.T) {
	reg := NewRegistry()
	handler, err := newSigningHandler(t, reg)
	if err != nil {
		t.Fatal(err)
	}
	payload := runtimeHeartbeatPayload(t, contracts.RuntimeNodeHeartbeat{
		DeviceID:       "dev-01",
		Status:         "offline",
		LastSeenMS:     1234567890000,
		ActiveTriggers: []string{},
	})

	err = handler.Handle("ori/dev-01/runtime/heartbeat", payload)
	if got := DegradationVerdict(err); got != VerdictRuntimeStatusInvalid {
		t.Fatalf("verdict = %q, want %q (err=%v)", got, VerdictRuntimeStatusInvalid, err)
	}
}

func TestRuntimeHeartbeatHandlerVerifiesSignedHeartbeat(t *testing.T) {
	reg := NewRegistry()
	now := time.UnixMilli(1234567890000)
	verifier, err := mqttauth.NewVerifier(mqttauth.Config{Credentials: mqttauthtest.One(t, "dev-01", "site-local-secret", ""), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewRuntimeHeartbeatHandler(reg, RuntimeHeartbeatHandlerOptions{
		AuthVerifier: verifier,
	})
	if err != nil {
		t.Fatal(err)
	}
	beat := contracts.RuntimeNodeHeartbeat{
		DeviceID:       "dev-01",
		Status:         NodeStatusDegraded,
		LastSeenMS:     now.UnixMilli(),
		ActiveTriggers: []string{},
	}
	auth, err := mqttauth.Sign(beat, contracts.RuntimeHeartbeatMessageType, "dev-01", "", now.UnixMilli(), "site-local-secret")
	if err != nil {
		t.Fatal(err)
	}
	beat.Auth = &auth

	if err := handler.Handle("ori/dev-01/runtime/heartbeat", runtimeHeartbeatPayload(t, beat)); err != nil {
		t.Fatal(err)
	}
	if got := reg.Snapshot()[0]; got.Status != NodeStatusDegraded {
		t.Fatalf("status = %q", got.Status)
	}
}

func TestRuntimeHeartbeatHandlerRejectsUnsignedWhenAuthEnabled(t *testing.T) {
	reg := NewRegistry()
	verifier, err := mqttauth.NewVerifier(mqttauth.Config{Credentials: mqttauthtest.One(t, "dev-01", "site-local-secret", "")})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewRuntimeHeartbeatHandler(reg, RuntimeHeartbeatHandlerOptions{AuthVerifier: verifier})
	if err != nil {
		t.Fatal(err)
	}
	payload := runtimeHeartbeatPayload(t, contracts.RuntimeNodeHeartbeat{
		DeviceID:       "dev-01",
		Status:         NodeStatusHealthy,
		LastSeenMS:     1234567890000,
		ActiveTriggers: []string{},
	})

	err = handler.Handle("ori/dev-01/runtime/heartbeat", payload)
	if err == nil || !strings.Contains(err.Error(), "missing auth") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRuntimeHeartbeatHandlerRejectsReplayedHeartbeat(t *testing.T) {
	reg := NewRegistry()
	now := time.UnixMilli(1234567890000)
	verifier, err := mqttauth.NewVerifier(mqttauth.Config{Credentials: mqttauthtest.One(t, "dev-01", "site-local-secret", ""), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewRuntimeHeartbeatHandler(reg, RuntimeHeartbeatHandlerOptions{AuthVerifier: verifier})
	if err != nil {
		t.Fatal(err)
	}
	beat := contracts.RuntimeNodeHeartbeat{
		DeviceID:       "dev-01",
		Status:         NodeStatusHealthy,
		LastSeenMS:     now.UnixMilli(),
		ActiveTriggers: []string{},
	}
	auth, err := mqttauth.Sign(beat, contracts.RuntimeHeartbeatMessageType, "dev-01", "", now.UnixMilli(), "site-local-secret")
	if err != nil {
		t.Fatal(err)
	}
	beat.Auth = &auth
	payload := runtimeHeartbeatPayload(t, beat)
	if err := handler.Handle("ori/dev-01/runtime/heartbeat", payload); err != nil {
		t.Fatal(err)
	}
	err = handler.Handle("ori/dev-01/runtime/heartbeat", payload)
	if err == nil || !strings.Contains(err.Error(), "replay") {
		t.Fatalf("unexpected error: %v", err)
	}
}

const signingHandlerSecret = "site-local-secret"

// signingHandlerDevices are the runtime devices a signingHandler verifies for.
var signingHandlerDevices = []string{
	"dev-01", "dev-02", "dev-a", "dev-b", "node-a", "node-b", "node-c", "node-1", "node-stale", "node-fresh",
	"node-missing", "node-present", "node-past-ttl", "node-boundary", "node-at-ttl", "edge-01", "edge-02", "edge-03",
}

// deviceSecretOf is the secret a device signs under: the shared name for dev-01,
// a distinct one for every other device.
func deviceSecretOf(device string) string {
	if device == "dev-01" {
		return signingHandlerSecret
	}
	return signingHandlerSecret + "-of-" + device
}

func signingCreds(t *testing.T) *mqttauth.Credentials {
	t.Helper()
	secrets := map[string]mqttauth.DeviceSecret{}
	for _, d := range signingHandlerDevices {
		secrets[d] = mqttauth.DeviceSecret{Current: deviceSecretOf(d)}
	}
	return mqttauthtest.Devices(t, secrets, nil)
}

// signingHandlerNow is the verifier's clock for a signingHandler.
var signingHandlerNow = time.UnixMilli(1234567890000)

var signingSeq atomic.Int64

// signingHandler is a RuntimeHeartbeatHandler that verifies every heartbeat,
// as the gateway does, and signs each body its Handle is given under
// signingHandlerSecret for the device its topic names, keeping the body's
// members exactly as written. Each body takes a later signing time than the
// one before, so none is a replay. A body that is not a JSON object, or a
// topic that names no device, passes through unsigned and is refused as a
// runtime would be.
type signingHandler struct {
	*RuntimeHeartbeatHandler
	t *testing.T
}

func newSigningHandler(t *testing.T, reg *Registry) (*signingHandler, error) {
	t.Helper()
	verifier, err := mqttauth.NewVerifier(mqttauth.Config{Credentials: signingCreds(t), Now: func() time.Time { return signingHandlerNow }})
	if err != nil {
		return nil, err
	}
	h, err := NewRuntimeHeartbeatHandler(reg, RuntimeHeartbeatHandlerOptions{AuthVerifier: verifier})
	if err != nil {
		return nil, err
	}
	return &signingHandler{RuntimeHeartbeatHandler: h, t: t}, nil
}

func (h *signingHandler) Handle(topic string, payload []byte) error {
	deviceID, err := contracts.DeviceIDFromRuntimeNodeHeartbeatTopic(topic)
	if err != nil {
		return h.RuntimeHeartbeatHandler.Handle(topic, payload)
	}
	var members map[string]any
	if err := json.Unmarshal(payload, &members); err != nil || !strings.HasSuffix(string(payload), "}") {
		return h.RuntimeHeartbeatHandler.Handle(topic, payload)
	}
	auth, err := mqttauth.Sign(members, contracts.RuntimeHeartbeatMessageType, deviceID, "", signingHandlerNow.UnixMilli()+signingSeq.Add(1), deviceSecretOf(deviceID))
	if err != nil {
		h.t.Fatal(err)
	}
	authJSON, err := json.Marshal(auth)
	if err != nil {
		h.t.Fatal(err)
	}
	signed := strings.TrimSuffix(string(payload), "}") + `,"auth":` + string(authJSON) + `}`
	if strings.TrimSpace(strings.TrimSuffix(string(payload), "}")) == "{" {
		signed = `{"auth":` + string(authJSON) + `}`
	}
	return h.RuntimeHeartbeatHandler.Handle(topic, []byte(signed))
}

func runtimeHeartbeatPayload(t *testing.T, beat contracts.RuntimeNodeHeartbeat) []byte {
	t.Helper()
	// A runtime always sends active_triggers as an array; a nil slice would
	// marshal as null, which the handler refuses.
	if beat.ActiveTriggers == nil {
		beat.ActiveTriggers = []string{}
	}
	payload, err := json.Marshal(beat)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

// TestRuntimeHeartbeatHandlerAcceptsALastSeenAheadOfTheGatewayClock accepts a
// heartbeat whose last_seen_ms is far ahead of the gateway's clock, at the
// contract's ceiling included, and shows it as reported. A later heartbeat
// back on the gateway's time does not move the report, and the one after it
// does: the comparison is with the previous heartbeat, not the highest seen.
func TestRuntimeHeartbeatHandlerAcceptsALastSeenAheadOfTheGatewayClock(t *testing.T) {
	now := time.UnixMilli(1234567890000)
	for _, ahead := range []int64{now.Add(10 * time.Minute).UnixMilli(), now.Add(24 * 365 * time.Hour).UnixMilli(), 1<<53 - 1} {
		reg := NewRegistry()
		handler, err := newSigningHandler(t, reg)
		if err != nil {
			t.Fatal(err)
		}
		send := func(lastSeen int64) {
			t.Helper()
			payload := runtimeHeartbeatPayload(t, contracts.RuntimeNodeHeartbeat{DeviceID: "dev-01", Status: NodeStatusHealthy, LastSeenMS: lastSeen})
			if err := handler.Handle("ori/dev-01/runtime/heartbeat", payload); err != nil {
				t.Fatalf("last_seen_ms %d refused: %v", lastSeen, err)
			}
		}
		send(ahead)
		if got := reg.Snapshot()[0].LastSeenMS; got != ahead {
			t.Fatalf("last_seen_ms shown as %d, want %d as reported", got, ahead)
		}
		send(now.UnixMilli())
		if got := reg.Snapshot()[0].LastSeenMS; got != now.UnixMilli() {
			t.Fatalf("last_seen_ms shown as %d after the clock came back, want %d", got, now.UnixMilli())
		}
	}
}

func TestRuntimeHeartbeatHandlerIgnoresUnknownFields(t *testing.T) {
	reg := NewRegistry()
	handler, err := newSigningHandler(t, reg)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"device_id":"dev-01","status":"healthy","last_seen_ms":1234567890000,"gateway_seen_ms":0,"active_triggers":[],"node_version":"future"}`)
	if err := handler.Handle("ori/dev-01/runtime/heartbeat", payload); err != nil {
		t.Fatal(err)
	}
	if len(reg.Snapshot()) != 1 {
		t.Fatalf("expected registry update, got %#v", reg.Snapshot())
	}
}

func TestRuntimeHeartbeatHandlerRequiresAVerifier(t *testing.T) {
	if _, err := NewRuntimeHeartbeatHandler(NewRegistry(), RuntimeHeartbeatHandlerOptions{}); err == nil {
		t.Fatal("a heartbeat handler without a verifier was built")
	}
}
