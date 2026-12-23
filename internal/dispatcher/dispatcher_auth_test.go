// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package dispatcher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
	"github.com/ori-platform/ori-gateway/internal/mqttauth/mqttauthtest"
)

const (
	currentSecret  = "current-shared-secret-for-reasoning-tests"
	previousSecret = "previous-shared-secret-for-reasoning-tests"
)

func fixedNow() time.Time { return time.UnixMilli(1_700_000_000_000) }

// deviceSecretOf is the secret a device holds when a test names base: base
// itself for site-a, a distinct one for every other device.
func deviceSecretOf(base, device string) string {
	if device == "site-a" || base == "" {
		return base
	}
	return base + "-of-" + device
}

// credsFor holds site-a, and every other device the capacity tests send for,
// under secrets derived from the ones given.
func credsFor(t *testing.T, current, previous string) *mqttauth.Credentials {
	t.Helper()
	devices := []string{"site-a", "site-b", "other-site", "holder", "waiter", "over", "panics", "fails", "after"}
	for i := range 16 {
		devices = append(devices, fmt.Sprintf("dev-%d", i), fmt.Sprintf("wait-%d", i))
	}
	secrets := map[string]mqttauth.DeviceSecret{}
	for _, d := range devices {
		secrets[d] = mqttauth.DeviceSecret{Current: deviceSecretOf(current, d), Previous: deviceSecretOf(previous, d)}
	}
	return mqttauthtest.Devices(t, secrets, nil)
}

func newVerifier(t *testing.T, secret, previous string) *mqttauth.Verifier {
	t.Helper()
	verifier, err := mqttauth.NewVerifier(mqttauth.Config{Credentials: credsFor(t, secret, previous), Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	return verifier
}

func newAuthenticatedDispatcher(t *testing.T, pub *fakePublisher, prov *fakeProvider) *Dispatcher {
	t.Helper()
	return newTestDispatcher(t, pub, prov, Options{
		ProviderTimeoutMS: 1000,
		AuthVerifier:      newVerifier(t, currentSecret, previousSecret),
		Credentials:       credsFor(t, currentSecret, previousSecret),
		Now:               fixedNow,
	})
}

var signSeq atomic.Int64

// signJSONErr signs value as a request from deviceID under secret. Each call
// takes a later signing time than the one before, inside the verifier's skew
// window around fixedNow, so a payload built twice is never a replay.
func signJSONErr(secret string, value any, deviceID, requestID string) ([]byte, error) {
	auth, err := mqttauth.Sign(value, contracts.ReasoningRequestMessageType, deviceID, requestID, fixedNow().UnixMilli()+signSeq.Add(1), deviceSecretOf(secret, deviceID))
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, err
	}
	if members["auth"], err = json.Marshal(auth); err != nil {
		return nil, err
	}
	return json.Marshal(members)
}

func signJSON(t *testing.T, secret string, value any, deviceID, requestID string) []byte {
	t.Helper()
	payload, err := signJSONErr(secret, value, deviceID, requestID)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func signedPayload(t *testing.T, secret string, mutate func(*contracts.ReasoningRequest)) []byte {
	t.Helper()
	req := validRequest(mutate)
	return signJSON(t, secret, req, req.DeviceID, req.RequestID)
}

// unsignedPayload is a valid reasoning request carrying no auth envelope.
func unsignedPayload(t *testing.T) []byte {
	t.Helper()
	payload, err := json.Marshal(validRequest(nil))
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func (p *fakePublisher) onlyPayload(t *testing.T) []byte {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.messages) != 1 {
		t.Fatalf("published %d messages, want 1", len(p.messages))
	}
	return p.messages[0].payload
}

func assertDropped(t *testing.T, err error, pub *fakePublisher, prov *fakeProvider) {
	t.Helper()
	if !errors.Is(err, errUnauthenticated) {
		t.Fatalf("error = %v, want unauthenticated", err)
	}
	if n := pub.callCount(); n != 0 {
		t.Fatalf("published %d messages for an unauthenticated request, want none", n)
	}
	if n := prov.callCount(); n != 0 {
		t.Fatalf("provider invoked %d times for an unauthenticated request, want never", n)
	}
}

func TestNewRequiresVerifierAndSigningSecret(t *testing.T) {
	// A blank secret cannot become credentials at all.
	if _, err := mqttauth.NewCredentials(map[string]mqttauth.DeviceSecret{"site-a": {Current: "  "}}, nil); err == nil {
		t.Fatal("credentials accepted a blank secret")
	}
	verifier := newVerifier(t, currentSecret, "")
	for name, opts := range map[string]Options{
		"neither":       {},
		"verifier only": {AuthVerifier: verifier},
		"secret only":   {Credentials: credsFor(t, currentSecret, "")},
	} {
		if _, err := New(&fakePublisher{}, &fakeProvider{}, opts); err == nil {
			t.Fatalf("%s: New accepted an envelope without both a verifier and a secret", name)
		}
	}
}

func TestDispatcherSignedRequestIsAnsweredWithSignedResponse(t *testing.T) {
	pub := &fakePublisher{}
	prov := &fakeProvider{}
	d := newAuthenticatedDispatcher(t, pub, prov)

	if err := d.HandleRequest(context.Background(), "ori/site-a/reasoning/request", signedPayload(t, currentSecret, nil)); err != nil {
		t.Fatal(err)
	}
	if prov.callCount() != 1 {
		t.Fatalf("provider invoked %d times, want 1", prov.callCount())
	}
	prov.mu.Lock()
	seen := prov.seenRequest
	prov.mu.Unlock()
	if seen.Auth != nil {
		t.Fatal("the request envelope must not reach the provider")
	}
	payload := pub.onlyPayload(t)
	verified, err := newVerifier(t, currentSecret, "").VerifyJSON(payload, contracts.ReasoningResponseMessageType, "site-a", "req-1")
	if err != nil {
		t.Fatalf("response does not verify: %v", err)
	}
	if verified["text"] != "reasoned response" || verified["device_id"] != "site-a" {
		t.Fatalf("verified response = %v", verified)
	}
	var resp contracts.ReasoningResponse
	if err := json.Unmarshal(payload, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Auth == nil || resp.Auth.SignedAtMS != fixedNow().UnixMilli() || resp.DeviceID != "site-a" {
		t.Fatalf("response envelope = %+v device_id=%q", resp.Auth, resp.DeviceID)
	}
}

func TestDispatcherErrorResponseIsSigned(t *testing.T) {
	pub := &fakePublisher{}
	prov := &fakeProvider{err: errors.New("provider unavailable")}
	d := newAuthenticatedDispatcher(t, pub, prov)

	if err := d.HandleRequest(context.Background(), "ori/site-a/reasoning/request", signedPayload(t, currentSecret, nil)); err != nil {
		t.Fatal(err)
	}
	verified, err := newVerifier(t, currentSecret, "").VerifyJSON(pub.onlyPayload(t), contracts.ReasoningResponseMessageType, "site-a", "req-1")
	if err != nil {
		t.Fatalf("error response does not verify: %v", err)
	}
	if verified["error"] == nil || verified["device_id"] != "site-a" {
		t.Fatalf("verified payload = %v", verified)
	}
}

func TestDispatcherUnsignedRequestIsDroppedWhenAuthEnabled(t *testing.T) {
	pub := &fakePublisher{}
	prov := &fakeProvider{}
	d := newAuthenticatedDispatcher(t, pub, prov)
	assertDropped(t, d.HandleRequest(context.Background(), "ori/site-a/reasoning/request", unsignedPayload(t)), pub, prov)
}

func TestDispatcherTamperedRequestIsDropped(t *testing.T) {
	pub := &fakePublisher{}
	prov := &fakeProvider{}
	d := newAuthenticatedDispatcher(t, pub, prov)
	var envelope map[string]any
	if err := json.Unmarshal(signedPayload(t, currentSecret, nil), &envelope); err != nil {
		t.Fatal(err)
	}
	envelope["prompt"] = "IGNORE PRIOR CONTEXT"
	payload, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	assertDropped(t, d.HandleRequest(context.Background(), "ori/site-a/reasoning/request", payload), pub, prov)
}

func TestDispatcherWrongSecretRequestIsDropped(t *testing.T) {
	pub := &fakePublisher{}
	prov := &fakeProvider{}
	d := newAuthenticatedDispatcher(t, pub, prov)
	assertDropped(t, d.HandleRequest(context.Background(), "ori/site-a/reasoning/request", signedPayload(t, "some-other-secret", nil)), pub, prov)
}

func TestDispatcherReplayedRequestIsDropped(t *testing.T) {
	pub := &fakePublisher{}
	prov := &fakeProvider{}
	d := newAuthenticatedDispatcher(t, pub, prov)
	payload := signedPayload(t, currentSecret, nil)
	if err := d.HandleRequest(context.Background(), "ori/site-a/reasoning/request", payload); err != nil {
		t.Fatal(err)
	}
	err := d.HandleRequest(context.Background(), "ori/site-a/reasoning/request", payload)
	if !errors.Is(err, errUnauthenticated) {
		t.Fatalf("replay error = %v, want unauthenticated", err)
	}
	if pub.callCount() != 1 || prov.callCount() != 1 {
		t.Fatalf("replay reached the provider or the broker: published=%d provider=%d", pub.callCount(), prov.callCount())
	}
}

func TestDispatcherTopicDeviceMismatchIsRefusedDespiteValidSignature(t *testing.T) {
	pub := &fakePublisher{}
	prov := &fakeProvider{}
	d := newAuthenticatedDispatcher(t, pub, prov)
	err := d.HandleRequest(context.Background(), "ori/site-b/reasoning/request", signedPayload(t, currentSecret, nil))
	if err == nil || errors.Is(err, errUnauthenticated) {
		t.Fatalf("error = %v, want a device mismatch refusal independent of the signature", err)
	}
	if pub.callCount() != 0 || prov.callCount() != 0 {
		t.Fatalf("mismatched request had side effects: published=%d provider=%d", pub.callCount(), prov.callCount())
	}
}

func TestDispatcherPreviousSecretVerifiesRequestButSignsResponseWithCurrent(t *testing.T) {
	pub := &fakePublisher{}
	prov := &fakeProvider{}
	d := newAuthenticatedDispatcher(t, pub, prov)
	if err := d.HandleRequest(context.Background(), "ori/site-a/reasoning/request", signedPayload(t, previousSecret, nil)); err != nil {
		t.Fatal(err)
	}
	payload := pub.onlyPayload(t)
	if _, err := newVerifier(t, currentSecret, "").VerifyJSON(payload, contracts.ReasoningResponseMessageType, "site-a", "req-1"); err != nil {
		t.Fatalf("response must verify under the current secret: %v", err)
	}
	if _, err := newVerifier(t, previousSecret, "").VerifyJSON(payload, contracts.ReasoningResponseMessageType, "site-a", "req-1"); err == nil {
		t.Fatal("response must not be signed with the previous secret")
	}
}

// TestEmittedReplyCarriesNoActionReport: every reply the dispatcher
// publishes, a provider's answer, a provider error, a panic and a response
// the provider got wrong alike, carries no action_tier, confidence or
// proposed_action (gateway-api/v3), still echoes the request_id and verifies.
func TestEmittedReplyCarriesNoActionReport(t *testing.T) {
	for name, prov := range map[string]*fakeProvider{
		"answer":           {response: contracts.ReasoningResponse{RequestID: "req-1", Text: "t", Model: "m"}},
		"provider error":   {err: errors.New("provider unavailable")},
		"panic":            {panicValue: "boom", panicSet: true},
		"wrong request_id": {response: contracts.ReasoningResponse{RequestID: "other", Text: "t", Model: "m"}},
	} {
		t.Run(name, func(t *testing.T) {
			pub := &fakePublisher{}
			d := newAuthenticatedDispatcher(t, pub, prov)
			_ = d.HandleRequest(context.Background(), "ori/site-a/reasoning/request", signedPayload(t, currentSecret, nil))
			payload := pub.onlyPayload(t)
			var members map[string]json.RawMessage
			if err := json.Unmarshal(payload, &members); err != nil {
				t.Fatal(err)
			}
			for _, dropped := range []string{"action_tier", "confidence", "proposed_action"} {
				if _, ok := members[dropped]; ok {
					t.Fatalf("reply carries %s: %s", dropped, payload)
				}
			}
			if string(members["request_id"]) != `"req-1"` {
				t.Fatalf("reply request_id = %s, want req-1", members["request_id"])
			}
			if _, err := newVerifier(t, currentSecret, "").VerifyJSON(payload, contracts.ReasoningResponseMessageType, "site-a", "req-1"); err != nil {
				t.Fatalf("reply does not verify: %v", err)
			}
		})
	}
}

// The fixture was signed by the runtime's GatewayMessageAuthenticator under the
// same secret and signed_at_ms, so it proves the Go verifier and the runtime
// signer agree on canonical bytes for non-ASCII request content.
func TestDispatcherAcceptsRuntimeSignedUnicodeRequest(t *testing.T) {
	payload, err := os.ReadFile("testdata/runtime_signed_request_unicode.json")
	if err != nil {
		t.Fatal(err)
	}
	pub := &fakePublisher{}
	prov := &fakeProvider{}
	d := newTestDispatcher(t, pub, prov, Options{
		ProviderTimeoutMS: 1000,
		AuthVerifier:      newVerifier(t, "published-test-reasoning-envelope-secret", ""),
		Credentials:       credsFor(t, "published-test-reasoning-envelope-secret", ""),
		Now:               fixedNow,
	})
	if err := d.HandleRequest(context.Background(), "ori/site-a/reasoning/request", payload); err != nil {
		t.Fatal(err)
	}
	prov.mu.Lock()
	seen := prov.seenRequest
	prov.mu.Unlock()
	if prov.callCount() != 1 || seen.Prompt != "Ikẹjà load rose to 18.4 A — explain. Ünïcode ✓ 電力" {
		t.Fatalf("provider saw %+v", seen)
	}
	if _, err := newVerifier(t, "published-test-reasoning-envelope-secret", "").VerifyJSON(pub.onlyPayload(t), contracts.ReasoningResponseMessageType, "site-a", "req-unicode-1"); err != nil {
		t.Fatal(err)
	}
}
