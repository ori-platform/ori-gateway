// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package dispatcher

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/contracts"
)

// interopFixturePath holds the responses this dispatcher emits for a fixed
// clock and the published test secret, exactly as published. ori-runtime
// vendors the file and verifies every response with its own
// GatewayMessageAuthenticator, which is the inverse of the Unicode request
// fixture: runtime-signed bytes into Go, Go-signed bytes into the runtime.
// Regenerate with ORI_UPDATE_INTEROP_FIXTURE=1 when emission changes, and
// carry the new file to the runtime in the same change.
const interopFixturePath = "testdata/gateway_signed_reasoning_responses.json"

type interopFixture struct {
	Secret   string            `json:"secret"`
	SignedAt int64             `json:"signed_at_ms"`
	DeviceID string            `json:"device_id"`
	Cases    []interopResponse `json:"cases"`
}

type interopResponse struct {
	Name          string          `json:"name"`
	RequestID     string          `json:"request_id"`
	ProviderError string          `json:"provider_error,omitempty"`
	Response      json.RawMessage `json:"response"`
}

func TestGatewaySignedResponsesMatchTheRuntimeInteropFixture(t *testing.T) {
	const secret = "published-test-reasoning-envelope-secret"
	fixture := interopFixture{Secret: secret, SignedAt: fixedNow().UnixMilli(), DeviceID: "site-a"}
	for _, tc := range []struct {
		name      string
		requestID string
		err       error
	}{
		{"reply", "interop-1", nil},
		{"error_response", "interop-2", errors.New("provider unavailable")},
	} {
		pub := &fakePublisher{}
		prov := &fakeProvider{err: tc.err}
		if tc.err == nil {
			prov.response = contracts.ReasoningResponse{RequestID: tc.requestID, Text: "Ikẹjà ✓ 電力 — " + tc.name, Model: "fake-model", TokensUsed: 3, LatencyMS: 4}
		}
		d := newTestDispatcher(t, pub, prov, Options{
			ProviderTimeoutMS: 1000,
			AuthVerifier:      newVerifier(t, secret, ""),
			Credentials:       credsFor(t, secret, ""),
			Now:               fixedNow,
		})
		payload := signedPayloadWithSecret(t, secret, tc.requestID)
		if err := d.HandleRequest(context.Background(), "ori/site-a/reasoning/request", payload); err != nil {
			t.Fatal(err)
		}
		emitted := pub.onlyPayload(t)
		fixture.Cases = append(fixture.Cases, interopResponse{
			Name: tc.name, RequestID: tc.requestID, ProviderError: errText(tc.err), Response: json.RawMessage(emitted),
		})
	}
	encoded, err := json.MarshalIndent(fixture, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	encoded = append(encoded, '\n')
	if os.Getenv("ORI_UPDATE_INTEROP_FIXTURE") == "1" {
		if err := os.WriteFile(interopFixturePath, encoded, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	stored, err := os.ReadFile(interopFixturePath)
	if err != nil {
		t.Fatalf("%v; regenerate with ORI_UPDATE_INTEROP_FIXTURE=1", err)
	}
	if !bytes.Equal(stored, encoded) {
		t.Fatal("the stored interop fixture no longer matches what the dispatcher emits; regenerate it and carry it to ori-runtime")
	}
}

func signedPayloadWithSecret(t *testing.T, secret, requestID string) []byte {
	t.Helper()
	return signedPayload(t, secret, func(r *contracts.ReasoningRequest) { r.RequestID = requestID })
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
