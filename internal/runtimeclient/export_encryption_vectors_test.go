// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package runtimeclient

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/exportseal"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
	"github.com/ori-platform/ori-gateway/internal/mqttauth/mqttauthtest"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// exportEncryptionCorpus is gateway-api/v2's export-encryption-v2 vectors.
type exportEncryptionCorpus struct {
	Format  string            `json:"format"`
	Secrets map[string]string `json:"secrets"`
	Cases   []struct {
		Name   string `json:"name"`
		Reader struct {
			Request struct {
				DeviceID   string `json:"device_id"`
				RequestID  string `json:"request_id"`
				ExportType string `json:"export_type"`
			} `json:"request"`
			Holds []string `json:"holds"`
		} `json:"reader"`
		Response  map[string]any  `json:"response"`
		Expected  string          `json:"expected"`
		Plaintext json.RawMessage `json:"plaintext"`
	} `json:"cases"`
}

func loadExportEncryptionCorpus(t *testing.T) exportEncryptionCorpus {
	t.Helper()
	raw, err := specvectors.Read("gateway-api/vectors/export-encryption-v2.json")
	if err != nil {
		t.Fatalf("the export-encryption vectors are required: %v", err)
	}
	var corpus exportEncryptionCorpus
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	if corpus.Format != mqttauth.ExportFormat || corpus.Secrets["current"] == "" || corpus.Secrets["previous"] == "" || len(corpus.Cases) == 0 {
		t.Fatal("the corpus lacks its format, its secrets or its cases")
	}
	return corpus
}

// refusedAtVerification are the cases whose clear device_id or request_id
// differs from the request waiting on the topic. The Export Auth Envelope
// verifier holds both to the request before any response is opened, so each
// is not verified: dropped, logged, and the request waits until its bound.
// The opener's own order 4 refuses them too, as the mqttauth test shows.
var refusedAtVerification = map[string]bool{
	"clear_device_id_changed":        true,
	"clear_request_id_changed":       true,
	"moved_request_id_header_copied": true,
	"moved_device_id_header_copied":  true,
}

// TestExportEncryptionCorpusThroughTheClient drives every known answer and
// every refusal in the vectors through MQTTClient's real verify-then-open
// path: the client publishes the reader's request, the response is signed
// as the runtime signs it and handed to the client's response handler.
func TestExportEncryptionCorpusThroughTheClient(t *testing.T) {
	corpus := loadExportEncryptionCorpus(t)
	now := time.UnixMilli(1_787_000_003_000)
	reasons := map[string]bool{}
	for _, tc := range corpus.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			current := corpus.Secrets["current"]
			previous := ""
			for _, held := range tc.Reader.Holds {
				if held == "previous" {
					previous = corpus.Secrets["previous"]
				}
			}
			req := tc.Reader.Request
			logs := &lockedBuffer{}
			b := newFakeBroker()
			c, err := NewMQTTClient(b,
				WithRequestIDFunc(func() (string, error) { return req.RequestID, nil }),
				WithMessageAuth(mqttauthtest.One(t, req.DeviceID, current, previous), func() time.Time { return now }),
				WithMessageEncryption(mqttauthtest.One(t, req.DeviceID, current, previous)),
				WithExportWait(300*time.Millisecond),
				WithLogger(slog.New(slog.NewTextHandler(logs, nil))))
			if err != nil {
				t.Fatal(err)
			}
			b.publishHook = func(_ string, payload []byte) {
				response := cloneJSONMap(t, tc.Response)
				auth, err := mqttauth.Sign(response, contracts.ExportResponseMessageType, req.DeviceID, req.RequestID, now.UnixMilli(), current)
				if err != nil {
					t.Error(err)
					return
				}
				response["auth"] = auth
				encoded, err := json.Marshal(response)
				if err != nil {
					t.Error(err)
					return
				}
				b.respondRaw(req.DeviceID, req.RequestID, encoded)
			}
			items, err := c.exportAll(context.Background(), exportRequest{DeviceID: req.DeviceID, ExportType: req.ExportType})

			switch {
			case tc.Expected == "accepted":
				if err != nil {
					t.Fatalf("known answer refused: %v", err)
				}
				var want exportResponse
				if err := json.Unmarshal(tc.Plaintext, &want); err != nil {
					t.Fatal(err)
				}
				if canonical(t, items) != canonical(t, want.Items) || want.RequestID != req.RequestID ||
					want.DeviceID != req.DeviceID || want.ExportType != req.ExportType || !want.Complete {
					t.Fatalf("opened %#v, want the plaintext %s", items, tc.Plaintext)
				}
			case refusedAtVerification[tc.Name]:
				if !errors.Is(err, ErrExportTimeout) {
					t.Fatalf("export = %v, want the request to wait out its bound", err)
				}
				if logged := logs.once(func(s string) bool { return strings.Contains(s, "not verified") }); !strings.Contains(logged, "not verified") {
					t.Fatalf("the unverified response was not logged:\n%s", logged)
				}
			case tc.Expected == contracts.ReasonDuplicateMember:
				// Order 6: dropped under the Payload Member Rule; the
				// request keeps waiting until its bound.
				if !errors.Is(err, ErrExportTimeout) {
					t.Fatalf("export = %v, want the request to wait out its bound", err)
				}
				want := "reason=" + tc.Expected
				if logged := logs.once(func(s string) bool { return strings.Contains(s, want) }); !strings.Contains(logged, want) {
					t.Fatalf("the member rule refusal was not logged with %s:\n%s", want, logged)
				}
				reasons[tc.Expected] = true
			default:
				refusal, ok := errors.AsType[*mqttauth.ExportRefusal](err)
				if !ok || refusal.Reason != tc.Expected {
					t.Fatalf("export = %v, want refused as %s", err, tc.Expected)
				}
				if errors.Is(err, ErrExportTimeout) {
					t.Fatal("a refusal at orders 1 to 5 or 7 must fail the export, not wait")
				}
				want := "reason=" + tc.Expected
				if logged := logs.once(func(s string) bool { return strings.Contains(s, want) }); !strings.Contains(logged, want) {
					t.Fatalf("the refusal was not logged with %s:\n%s", want, logged)
				}
				reasons[tc.Expected] = true
			}
			assertNoExportSecretsLogged(t, logs.String(), corpus.Secrets, tc.Response, tc.Plaintext)
		})
	}
	for _, reason := range []string{
		mqttauth.ReasonExportFormatUnknown, mqttauth.ReasonExportKeyUnknown, mqttauth.ReasonExportEncodingMalformed,
		mqttauth.ReasonExportDestinationMismatch, mqttauth.ReasonExportDecryptionFailed, contracts.ReasonDuplicateMember,
	} {
		if !reasons[reason] {
			t.Errorf("no case reached the client refused as %s", reason)
		}
	}
}

// assertNoExportSecretsLogged refuses a log carrying a secret, the
// envelope's nonce or ciphertext, or any row value of the plaintext.
func assertNoExportSecretsLogged(t *testing.T, logged string, secrets map[string]string, response map[string]any, plaintext json.RawMessage) {
	t.Helper()
	forbidden := []string{}
	for _, secret := range secrets {
		forbidden = append(forbidden, secret)
	}
	if envelope, ok := response["encryption"].(map[string]any); ok {
		for _, member := range []string{"nonce", "ciphertext"} {
			if value, ok := envelope[member].(string); ok && len(value) >= 8 {
				forbidden = append(forbidden, value)
			}
		}
	}
	forbidden = append(forbidden, "notify_operator")
	if len(plaintext) > 0 {
		forbidden = append(forbidden, string(plaintext))
	}
	for _, value := range forbidden {
		if strings.Contains(logged, value) {
			t.Fatalf("the log carries key material, an envelope value or plaintext (%.12q...):\n%s", value, logged)
		}
	}
}

func cloneJSONMap(t *testing.T, in map[string]any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func canonical(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"value": value})
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	out, err := canonicaljson.Marshal(decoded)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// TestThePreviousSecretOpensOnlyItsOwnKeyID: a page the runtime sealed under
// the gateway's previous secret opens while the gateway holds it, and is
// refused export_key_unknown once it does not, whatever the auth layer does.
// The gateway never tries the current secret on it.
func TestThePreviousSecretOpensOnlyItsOwnKeyID(t *testing.T) {
	const current, previous = exportCurrentSecret, "export-test-previous-secret-fedcba9876543210"
	now := time.UnixMilli(1_787_000_003_000)
	for _, holdsPrevious := range []bool{true, false} {
		b := newFakeBroker()
		held := ""
		if holdsPrevious {
			held = previous
		}
		c, err := NewMQTTClient(b, WithRequestIDFunc(func() (string, error) { return "r", nil }),
			WithMessageAuth(testCreds(t, current, held), func() time.Time { return now }),
			WithMessageEncryption(testCreds(t, current, held)), WithExportWait(300*time.Millisecond))
		if err != nil {
			t.Fatal(err)
		}
		b.publishHook = func(_ string, _ []byte) {
			plain := withEnvelope(map[string]any{"request_id": "r", "device_id": "edge-1", "export_type": "tier_c_decision_log"})
			sealed, err := exportseal.Payload(previous, plain)
			if err != nil {
				t.Error(err)
				return
			}
			// Signed under the current secret, so only the key decides.
			b.respondRaw("edge-1", "r", signedExportPayload(t, sealed, current, now))
		}
		_, err = c.exportAll(context.Background(), exportRequest{DeviceID: "edge-1", ExportType: "tier_c_decision_log"})
		refusal, refused := errors.AsType[*mqttauth.ExportRefusal](err)
		switch {
		case holdsPrevious && err != nil:
			t.Fatalf("holding the previous secret: %v, want opened", err)
		case !holdsPrevious && (!refused || refusal.Reason != mqttauth.ReasonExportKeyUnknown):
			t.Fatalf("without the previous secret: %v, want refused as %s", err, mqttauth.ReasonExportKeyUnknown)
		}
	}
}

// TestExportRequestsAreSignedUnderTheCurrentSecretOnly: with a previous
// secret held for opening and verifying, every request the client sends
// verifies under the current secret, and not under the previous one.
func TestExportRequestsAreSignedUnderTheCurrentSecretOnly(t *testing.T) {
	const current, previous = exportCurrentSecret, "export-test-previous-secret-fedcba9876543210"
	now := time.UnixMilli(1_787_000_003_000)
	b := newFakeBroker()
	c, err := NewMQTTClient(b, WithRequestIDFunc(func() (string, error) { return "r", nil }),
		WithMessageAuth(testCreds(t, current, previous), func() time.Time { return now }),
		WithMessageEncryption(testCreds(t, current, previous)), WithExportWait(50*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.exportAll(context.Background(), exportRequest{DeviceID: "edge-1", ExportType: "tier_c_decision_log"})
	b.mu.Lock()
	published := b.publishes
	b.mu.Unlock()
	if len(published) != 1 {
		t.Fatalf("%d requests published, want 1", len(published))
	}
	for secret, want := range map[string]bool{current: true, previous: false} {
		verifier, err := mqttauth.NewVerifier(mqttauth.Config{Credentials: testCreds(t, secret, ""), Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		_, err = verifier.VerifyJSON(published[0].payload, contracts.ExportRequestMessageType, "edge-1", "r")
		if (err == nil) != want {
			t.Fatalf("request verified under the %s secret: %v, want %t", map[bool]string{true: "current", false: "previous"}[want], err == nil, want)
		}
	}
}
