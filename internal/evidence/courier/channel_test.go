// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestHTTPChannelMatchesIngestAuthenticationVector(t *testing.T) {
	vector := ingestAuthenticationVector(t)
	payload := checkpointVectorWire(t)
	var captured *http.Request
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		captured = req.Clone(req.Context())
		body, err := io.ReadAll(req.Body)
		if err != nil {
			t.Fatal(err)
		}
		captured.Body = io.NopCloser(strings.NewReader(string(body)))
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body: io.NopCloser(strings.NewReader(
				`{"artifact_digest":"` + vector.ArtifactDigest + `","authority_artifacts":[],"outcome":"accepted","reason":"","retriable":false,"v":1}`,
			)),
		}, nil
	})}
	channel, err := NewHTTPChannel(HTTPChannelOptions{
		Endpoint:   "https://authority.invalid/v1/evidence/artifacts",
		ClientID:   vector.Request.ClientID,
		Secret:     vector.Secret,
		HTTPClient: client,
		Now:        func() time.Time { return time.UnixMilli(vector.Request.SentAtMS) },
		Nonce: func(out []byte) error {
			nonce, err := hex.DecodeString(vector.Request.Nonce)
			if err != nil {
				return err
			}
			copy(out, nonce)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := channel.Deliver(context.Background(), QueuedArtifact{
		Type: ArtifactCheckpoint, Payload: payload,
	})
	if err != nil || !result.Accepted {
		t.Fatalf("deliver = %#v, %v", result, err)
	}
	if captured.Header.Get("X-Ori-Evidence-Key-Id") != vector.KeyID {
		t.Fatalf("key id = %q", captured.Header.Get("X-Ori-Evidence-Key-Id"))
	}
	if captured.Header.Get("X-Ori-Evidence-Artifact-Digest") != vector.ArtifactDigest {
		t.Fatalf("digest = %q", captured.Header.Get("X-Ori-Evidence-Artifact-Digest"))
	}
	if captured.Header.Get("Authorization") != vector.ExpectedAuthorization {
		t.Fatalf("authorization = %q", captured.Header.Get("Authorization"))
	}
	got, err := io.ReadAll(captured.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(payload) {
		t.Fatal("HTTP channel changed the queued artifact bytes")
	}
}

func TestHTTPChannelRefusesNonHTTPSOrWrongPath(t *testing.T) {
	for _, endpoint := range []string{
		"http://authority.invalid/v1/evidence/artifacts",
		"https://authority.invalid/ingest",
		"https://authority.invalid/v1/evidence/artifacts?device=d",
	} {
		if _, err := NewHTTPChannel(HTTPChannelOptions{
			Endpoint: endpoint,
			ClientID: "gateway-test-01",
			Secret:   "published-test-evidence-ingest-secret-with-256-bit-entropy-do-not-use",
		}); err == nil {
			t.Fatalf("accepted unsafe endpoint %q", endpoint)
		}
	}
}

func TestHTTPChannelRequiresContractualBackpressureAndHonorsRetryAfter(t *testing.T) {
	channel, err := NewHTTPChannel(HTTPChannelOptions{
		Endpoint: "https://authority.invalid/v1/evidence/artifacts", ClientID: "gateway-test-01",
		Secret: "published-test-evidence-ingest-secret-with-256-bit-entropy-do-not-use",
		HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			digest := req.Header.Get("X-Ori-Evidence-Artifact-Digest")
			return &http.Response{
				StatusCode: http.StatusTooManyRequests,
				Header:     http.Header{"Content-Type": []string{"application/json"}, "Retry-After": []string{"17"}},
				Body:       io.NopCloser(strings.NewReader(`{"artifact_digest":"` + digest + `","authority_artifacts":[],"outcome":"pending","reason":"rate_limited","retriable":true,"v":1}`)),
			}, nil
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := channel.Deliver(context.Background(), QueuedArtifact{Type: ArtifactCheckpoint, Payload: checkpointVectorWire(t)})
	if err != nil {
		t.Fatal(err)
	}
	if result.Accepted || !result.Retriable || result.RetryAfter != 17*time.Second {
		t.Fatalf("backpressure result = %#v", result)
	}
}

func TestHTTPChannelRejectsNonContractualStatusBodyPair(t *testing.T) {
	channel, err := NewHTTPChannel(HTTPChannelOptions{
		Endpoint: "https://authority.invalid/v1/evidence/artifacts", ClientID: "gateway-test-01",
		Secret: "published-test-evidence-ingest-secret-with-256-bit-entropy-do-not-use",
		HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			digest := req.Header.Get("X-Ori-Evidence-Artifact-Digest")
			return &http.Response{StatusCode: http.StatusInternalServerError, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"artifact_digest":"` + digest + `","authority_artifacts":[],"outcome":"pending","reason":"busy","retriable":true,"v":1}`))}, nil
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := channel.Deliver(context.Background(), QueuedArtifact{Type: ArtifactCheckpoint, Payload: checkpointVectorWire(t)}); err == nil {
		t.Fatal("uncontracted status/body pair was accepted")
	}
}

func TestHTTPChannelNeverFollowsRedirectWithEvidenceCredentials(t *testing.T) {
	var calls atomic.Int32
	channel, err := NewHTTPChannel(HTTPChannelOptions{
		Endpoint: "https://authority.invalid/v1/evidence/artifacts", ClientID: "gateway-test-01",
		Secret: "published-test-evidence-ingest-secret-with-256-bit-entropy-do-not-use",
		HTTPClient: &http.Client{Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			calls.Add(1)
			return &http.Response{
				StatusCode: http.StatusTemporaryRedirect,
				Header:     http.Header{"Content-Type": []string{"application/json"}, "Location": []string{"https://other.invalid/v1/evidence/artifacts"}},
				Body:       io.NopCloser(strings.NewReader(`{"artifact_digest":"","authority_artifacts":[],"outcome":"refused","reason":"redirect","retriable":false,"v":1}`)),
			}, nil
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := channel.Deliver(context.Background(), QueuedArtifact{Type: ArtifactCheckpoint, Payload: checkpointVectorWire(t)}); err == nil {
		t.Fatal("redirect was treated as an authority response")
	}
	if calls.Load() != 1 {
		t.Fatalf("evidence request followed redirect: %d HTTP requests", calls.Load())
	}
}

func checkpointVectorWire(t *testing.T) []byte {
	t.Helper()
	raw, err := specvectors.Read("gateway-api/vectors/outbound-evidence.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Cases []struct {
			Name               string `json:"name"`
			DecodedArtifactHex string `json:"decoded_artifact_hex"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	for _, testCase := range vector.Cases {
		if testCase.Name == "checkpoint_carriage" {
			wire, err := hex.DecodeString(testCase.DecodedArtifactHex)
			if err != nil {
				t.Fatal(err)
			}
			checkpointRaw, err := specvectors.Read("evidence-exchange/vectors/checkpoint.json")
			if err != nil {
				t.Fatal(err)
			}
			var checkpoints struct {
				Cases []struct {
					Name     string         `json:"name"`
					Artifact map[string]any `json:"artifact"`
				} `json:"cases"`
			}
			if err := json.Unmarshal(checkpointRaw, &checkpoints); err != nil {
				t.Fatal(err)
			}
			for _, checkpoint := range checkpoints.Cases {
				if checkpoint.Name == "valid" {
					canonical, err := json.Marshal(checkpoint.Artifact)
					if err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(canonical, wire) {
						t.Fatal("gateway carriage bytes drifted from the evidence-exchange checkpoint")
					}
					return wire
				}
			}
			t.Fatal("checkpoint vector has no valid case")
			return wire
		}
	}
	t.Fatal("outbound evidence vector has no checkpoint_carriage case")
	return nil
}

func ingestAuthenticationVector(t *testing.T) struct {
	Secret                string `json:"secret"`
	KeyID                 string `json:"key_id"`
	ArtifactDigest        string `json:"artifact_digest"`
	ExpectedAuthorization string `json:"expected_authorization"`
	Request               struct {
		ClientID string `json:"client_id"`
		SentAtMS int64  `json:"sent_at_ms"`
		Nonce    string `json:"nonce"`
	} `json:"request"`
} {
	t.Helper()
	raw, err := specvectors.Read("evidence-transport/vectors/ingest-auth-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Secret                string `json:"secret"`
		KeyID                 string `json:"key_id"`
		ArtifactDigest        string `json:"artifact_digest"`
		ExpectedAuthorization string `json:"expected_authorization"`
		Request               struct {
			ClientID string `json:"client_id"`
			SentAtMS int64  `json:"sent_at_ms"`
			Nonce    string `json:"nonce"`
		} `json:"request"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	return vector
}

// TestAdmitRefusesTheArtifactTypesIngestAuthRefusesBeforeItsVerifier holds the
// gateway's side of evidence-transport/v2's two type refusals in
// ingest-auth-v2.json: the authority refuses a device-side
// commissioning_authorization and a type outside the carried vocabulary as
// 400 malformed before any verifier, and the courier never takes custody of
// either, so it can never send one. The case names are read from the corpus,
// so a corpus that drops or renames them fails here rather than passing
// unexamined.
func TestAdmitRefusesTheArtifactTypesIngestAuthRefusesBeforeItsVerifier(t *testing.T) {
	raw, err := specvectors.Read("evidence-transport/vectors/ingest-auth-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		NegativeCases []struct {
			Name     string `json:"name"`
			Expected string `json:"expected"`
			Status   int    `json:"status"`
			Reason   string `json:"reason"`
		} `json:"negative_cases"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	// Outside the vocabulary is every type but the three the courier
	// carries outbound: the types it holds only on the return path, the
	// empty type, and spellings that differ from a carried one.
	types := map[string][]ArtifactType{
		"device_side_commissioning_authorization": {ArtifactType("commissioning_authorization")},
		"unknown_artifact_type": {
			ArtifactType("not_a_carried_artifact_type"), ArtifactType(""),
			artifactDeliveryReceipt, artifactEpochConfirmation, artifactCustodyAcknowledgement, artifactEvidenceDisposition,
			ArtifactType("Checkpoint"), ArtifactType("checkpoint "),
		},
	}
	found := 0
	for _, c := range corpus.NegativeCases {
		kinds, ok := types[c.Name]
		if !ok {
			continue
		}
		found++
		if c.Expected != "refused_malformed_before_verifier" || c.Status != http.StatusBadRequest || c.Reason != "malformed" {
			t.Fatalf("%s: the corpus expects %s %d %s, not a 400 malformed refusal before the verifier", c.Name, c.Expected, c.Status, c.Reason)
		}
		for _, kind := range kinds {
			t.Run(c.Name+"/"+string(kind), func(t *testing.T) {
				q := openTestQueue(t, 10, 1<<20)
				courier, err := NewCourier(q, nil)
				if err != nil {
					t.Fatal(err)
				}
				_, err = courier.Admit(kind, checkpointBytes(0))
				if err == nil || !strings.Contains(err.Error(), "unsupported outbound artifact type") {
					t.Fatalf("Admit(%q) = %v, want a refusal of an unsupported artifact type", kind, err)
				}
				if q.Len() != 0 {
					t.Fatalf("%d entries queued after refusing %q", q.Len(), kind)
				}
			})
		}
	}
	if found != len(types) {
		t.Fatalf("ingest-auth-v2.json holds %d of the %d type refusals this test reads", found, len(types))
	}
}

// TestHTTPChannelRefusesAnAmbiguousResponseMember holds the authority's
// response to members named once and spelled exactly, at the top level and in
// each returned artifact entry: encoding/json would otherwise act on the last
// duplicate or a case variant. Such a response is an unrecognised outcome.
func TestHTTPChannelRefusesAnAmbiguousResponseMember(t *testing.T) {
	receipt := base64Std([]byte(`{"v":1,"device_id":"site-a-edge-01"}`))
	for name, tc := range map[string]struct {
		status int
		body   func(digest string) string
	}{
		"outcome named twice": {http.StatusUnprocessableEntity, func(digest string) string {
			return `{"v":1,"outcome":"accepted","outcome":"refused","reason":"unknown_key","retriable":false,"artifact_digest":"` + digest + `","authority_artifacts":[]}`
		}},
		"a case-variant outcome": {http.StatusUnprocessableEntity, func(digest string) string {
			return `{"v":1,"Outcome":"refused","reason":"unknown_key","retriable":false,"artifact_digest":"` + digest + `","authority_artifacts":[]}`
		}},
		"a returned entry's type named twice": {http.StatusOK, func(digest string) string {
			return `{"v":1,"outcome":"accepted","reason":"","retriable":false,"artifact_digest":"` + digest + `","authority_artifacts":[{"artifact_type":"epoch_confirmation","artifact_type":"delivery_receipt","artifact_b64":"` + receipt + `"}]}`
		}},
		"a returned entry's case-variant type": {http.StatusOK, func(digest string) string {
			return `{"v":1,"outcome":"accepted","reason":"","retriable":false,"artifact_digest":"` + digest + `","authority_artifacts":[{"Artifact_Type":"delivery_receipt","artifact_b64":"` + receipt + `"}]}`
		}},
		// RFC 4648 standard Base64 admits no line break, which Go's strict
		// decoder would skip.
		"a returned entry's artifact_b64 with a line break": {http.StatusOK, func(digest string) string {
			return `{"v":1,"outcome":"accepted","reason":"","retriable":false,"artifact_digest":"` + digest + `","authority_artifacts":[{"artifact_type":"delivery_receipt","artifact_b64":"` + receipt[:8] + `\n` + receipt[8:] + `"}]}`
		}},
	} {
		t.Run(name, func(t *testing.T) {
			channel, err := NewHTTPChannel(HTTPChannelOptions{
				Endpoint: "https://authority.invalid/v1/evidence/artifacts", ClientID: "gateway-test-01",
				Secret: "published-test-evidence-ingest-secret-with-256-bit-entropy-do-not-use",
				HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					digest := req.Header.Get("X-Ori-Evidence-Artifact-Digest")
					return &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": []string{"application/json"}},
						Body: io.NopCloser(strings.NewReader(tc.body(digest)))}, nil
				})},
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := channel.Deliver(context.Background(), QueuedArtifact{Type: ArtifactCheckpoint, Payload: checkpointVectorWire(t)}); !errors.Is(err, ErrUnrecognisedOutcome) {
				t.Fatalf("Deliver = %v, want an unrecognised outcome", err)
			}
		})
	}
}
