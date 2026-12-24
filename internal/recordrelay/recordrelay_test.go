// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package recordrelay

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

const (
	testDevice = "site-a-edge-01"
	secretA    = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"
	secretB    = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
)

type published struct {
	topic    string
	qos      byte
	retained bool
	payload  []byte
}

type harness struct {
	relay   *Relay
	creds   *mqttauth.Credentials
	mu      sync.Mutex
	held    map[string][][]byte
	refuse  bool
	dropped []int
	out     []published
	fail    error
}

func newHarness(t *testing.T, devices ...string) *harness {
	t.Helper()
	if len(devices) == 0 {
		devices = []string{testDevice}
	}
	secrets := map[string]mqttauth.DeviceSecret{}
	for i, d := range devices {
		secrets[d] = mqttauth.DeviceSecret{Current: []string{secretA, secretB}[i%2]}
	}
	creds, err := mqttauth.NewCredentials(secrets, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{creds: creds, held: map[string][][]byte{}}
	h.relay, err = New(Options{
		Credentials: creds,
		Clock:       mqttauth.NewSigningClock(time.Now, nil),
		QoS:         1,
		Publish: func(_ context.Context, topic string, qos byte, retained bool, payload []byte) error {
			h.mu.Lock()
			defer h.mu.Unlock()
			if h.fail != nil {
				return h.fail
			}
			h.out = append(h.out, published{topic, qos, retained, payload})
			return nil
		},
		Submit: func(device string, batch []byte) bool {
			h.mu.Lock()
			defer h.mu.Unlock()
			if h.refuse {
				return false
			}
			h.held[device] = append(h.held[device], append([]byte(nil), batch...))
			return true
		},
		Dropped: func(length int) { h.mu.Lock(); h.dropped = append(h.dropped, length); h.mu.Unlock() },
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// batchPayload is the Record Relay payload for device carrying batch,
// signed under secret at signedAt.
func batchPayload(t *testing.T, device string, batch []byte, secret string, signedAt int64) []byte {
	t.Helper()
	payload := map[string]any{"batch_b64": base64.StdEncoding.EncodeToString(batch), "device_id": device}
	auth, err := mqttauth.Sign(payload, contracts.RelayBatchMessageType, device, "", signedAt, secret)
	if err != nil {
		t.Fatal(err)
	}
	payload["auth"] = auth
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func batchTopic(t *testing.T, device string) string {
	t.Helper()
	topic, err := contracts.RelayBatchTopic(device)
	if err != nil {
		t.Fatal(err)
	}
	return topic
}

var lastSignedAt int64

// signedAt is a fresh signing time, past every one before it, so no
// envelope falls below a verifier's replay floor or replays another.
func signedAt() int64 {
	lastSignedAt = max(time.Now().UnixMilli(), lastSignedAt+1)
	return lastSignedAt
}

func (h *harness) heldFor(device string) [][]byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.held[device]
}

const minimalBatch = `{"device_id":"site-a-edge-01","records":[],"v":1}`

// TestAVerifiedBatchIsHandedOnAsItsExactBytes: a batch whose envelope
// verifies under its topic device's secret is handed to the hop as the
// decoded bytes, unchanged, and its replay is refused.
func TestAVerifiedBatchIsHandedOnAsItsExactBytes(t *testing.T) {
	h := newHarness(t)
	batch := []byte(minimalBatch)
	payload := batchPayload(t, testDevice, batch, secretA, signedAt())
	h.relay.HandleBatch(batchTopic(t, testDevice), payload)
	if got := h.heldFor(testDevice); len(got) != 1 || !bytes.Equal(got[0], batch) {
		t.Fatalf("held %q, want the decoded batch", got)
	}
	h.relay.HandleBatch(batchTopic(t, testDevice), payload)
	if got := h.heldFor(testDevice); len(got) != 1 {
		t.Fatal("a replayed batch was handed on")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.out) != 0 {
		t.Fatal("admission answered on the acceptance topic")
	}
}

// TestABatchFailingAStepIsDropped: each step's failure drops the batch,
// hands nothing on and answers nothing.
func TestABatchFailingAStepIsDropped(t *testing.T) {
	batch := []byte(minimalBatch)
	sign := func(t *testing.T, payload map[string]any, device, secret string) []byte {
		auth, err := mqttauth.Sign(payload, contracts.RelayBatchMessageType, device, "", signedAt(), secret)
		if err != nil {
			t.Fatal(err)
		}
		payload["auth"] = auth
		raw, _ := json.Marshal(payload)
		return raw
	}
	cases := map[string]func(t *testing.T) (topic string, payload []byte){
		"another device's secret": func(t *testing.T) (string, []byte) {
			return batchTopic(t, testDevice), batchPayload(t, testDevice, batch, secretB, signedAt())
		},
		"the payload names another device": func(t *testing.T) (string, []byte) {
			return batchTopic(t, testDevice), batchPayload(t, "site-a-edge-02", batch, secretA, signedAt())
		},
		"another message type": func(t *testing.T) (string, []byte) {
			payload := map[string]any{"batch_b64": base64.StdEncoding.EncodeToString(batch), "device_id": testDevice}
			auth, _ := mqttauth.Sign(payload, contracts.RelayAcceptanceMessageType, testDevice, "", signedAt(), secretA)
			payload["auth"] = auth
			raw, _ := json.Marshal(payload)
			return batchTopic(t, testDevice), raw
		},
		"stale": func(t *testing.T) (string, []byte) {
			return batchTopic(t, testDevice), batchPayload(t, testDevice, batch, secretA, time.Now().Add(-time.Hour).UnixMilli())
		},
		"no batch_b64": func(t *testing.T) (string, []byte) {
			return batchTopic(t, testDevice), sign(t, map[string]any{"device_id": testDevice}, testDevice, secretA)
		},
		"batch_b64 not a string": func(t *testing.T) (string, []byte) {
			return batchTopic(t, testDevice), sign(t, map[string]any{"batch_b64": 7, "device_id": testDevice}, testDevice, secretA)
		},
		"batch_b64 unpadded": func(t *testing.T) (string, []byte) {
			text := strings.TrimRight(base64.StdEncoding.EncodeToString(batch), "=")
			return batchTopic(t, testDevice), sign(t, map[string]any{"batch_b64": text, "device_id": testDevice}, testDevice, secretA)
		},
		"batch_b64 URL-safe": func(t *testing.T) (string, []byte) {
			text := base64.URLEncoding.EncodeToString([]byte(`{"device_id":"site-a-edge-01","records":[],"v":1,"x":"??>"}`))
			return batchTopic(t, testDevice), sign(t, map[string]any{"batch_b64": text, "device_id": testDevice}, testDevice, secretA)
		},
		"the batch names another device": func(t *testing.T) (string, []byte) {
			return batchTopic(t, testDevice), batchPayload(t, testDevice, []byte(`{"device_id":"site-a-edge-02","records":[],"v":1}`), secretA, signedAt())
		},
		"the batch's device_id absent": func(t *testing.T) (string, []byte) {
			return batchTopic(t, testDevice), batchPayload(t, testDevice, []byte(`{"records":[],"v":1}`), secretA, signedAt())
		},
		"the batch fails the member rule": func(t *testing.T) (string, []byte) {
			return batchTopic(t, testDevice), batchPayload(t, testDevice, []byte(`{"device_id":"site-a-edge-01","Device_ID":"x","records":[],"v":1}`), secretA, signedAt())
		},
		"the batch over the body bound": func(t *testing.T) (string, []byte) {
			big := []byte(`{"device_id":"site-a-edge-01","pad":"` + strings.Repeat("a", MaxBatchBytes) + `","records":[],"v":1}`)
			return batchTopic(t, testDevice), batchPayload(t, testDevice, big, secretA, signedAt())
		},
		"another topic": func(t *testing.T) (string, []byte) {
			return "ori/site-a-edge-01/relay/acceptance", batchPayload(t, testDevice, batch, secretA, signedAt())
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			topic, payload := build(t)
			h.relay.HandleBatch(topic, payload)
			if got := h.heldFor(testDevice); len(got) != 0 {
				t.Fatal("handed on")
			}
			h.mu.Lock()
			defer h.mu.Unlock()
			if len(h.out) != 0 || len(h.dropped) != 0 {
				t.Fatal("answered, or counted as a volume drop")
			}
		})
	}
}

// TestABatchTheHopCannotHoldIsCountedAndItsReplayKeyNotRecorded: a batch
// over the hop's held bound is counted as a volume drop, and the same
// message is admitted once the hop has room.
func TestABatchTheHopCannotHoldIsCountedAndItsReplayKeyNotRecorded(t *testing.T) {
	h := newHarness(t)
	h.refuse = true
	payload := batchPayload(t, testDevice, []byte(minimalBatch), secretA, signedAt())
	h.relay.HandleBatch(batchTopic(t, testDevice), payload)
	h.mu.Lock()
	if len(h.dropped) != 1 || h.dropped[0] != len(payload) {
		t.Fatalf("dropped %v, want one volume drop of the payload's length", h.dropped)
	}
	h.refuse = false
	h.mu.Unlock()
	h.relay.HandleBatch(batchTopic(t, testDevice), payload)
	if got := h.heldFor(testDevice); len(got) != 1 {
		t.Fatal("a batch the hop could not hold left its replay key behind")
	}
}

// gatewayDrops are the corpus batches the gateway drops at admission, with
// the step that drops them; every other batch case is handed on unchanged,
// for the cloud service to judge. The gateway verifies no record.
var gatewayDrops = map[string]string{
	"body_bound_exceeded":                                              ReasonOverBodyBound,
	"body_bound_exceeded_29_largest_tier_c_decisions":                  ReasonOverBodyBound,
	"body_bound_exceeded_18_largest_app_notices":                       ReasonOverBodyBound,
	"malformed_not_json":                                               ReasonMemberRulePrefix + contracts.ReasonMalformedJSON,
	"malformed_two_objects":                                            ReasonMemberRulePrefix + contracts.ReasonTrailingData,
	"malformed_not_object":                                             ReasonMemberRulePrefix + contracts.ReasonNotAnObject,
	"malformed_device_id_not_string":                                   ReasonDeviceMismatch,
	"malformed_duplicate_member":                                       ReasonMemberRulePrefix + contracts.ReasonDuplicateMember,
	"malformed_duplicate_member_by_escape":                             ReasonMemberRulePrefix + contracts.ReasonDuplicateMember,
	"malformed_unpaired_surrogate":                                     ReasonMemberRulePrefix + contracts.ReasonInvalidUnicode,
	"malformed_byte_order_mark":                                        ReasonMemberRulePrefix + contracts.ReasonMalformedJSON,
	"malformed_nesting_at_depth_33_beside_good_record":                 ReasonMemberRulePrefix + contracts.ReasonNestingTooDeep,
	"malformed_nesting_at_depth_33_not_canonical":                      ReasonMemberRulePrefix + contracts.ReasonNestingTooDeep,
	"malformed_duplicate_member_in_body_beside_good_record":            ReasonMemberRulePrefix + contracts.ReasonDuplicateMember,
	"malformed_case_variant_pair_in_body_beside_good_record":           ReasonMemberRulePrefix + contracts.ReasonCaseVariantMember,
	"malformed_case_variant_of_body_name_beside_good_record":           ReasonMemberRulePrefix + contracts.ReasonCaseVariantMember,
	"malformed_non_ascii_case_variant_of_body_name_beside_good_record": ReasonMemberRulePrefix + contracts.ReasonCaseVariantMember,
	"malformed_case_variant_pair_nested_in_body_beside_good_record":    ReasonMemberRulePrefix + contracts.ReasonCaseVariantMember,
	"malformed_case_variant_of_record_name_beside_good_record":         ReasonMemberRulePrefix + contracts.ReasonCaseVariantMember,
}

// TestRelayCorpusBatchesAreAdmittedOrDroppedAtTheirStep drives every batch
// case of the relay corpus through admission, published on its batch's
// device's topic: a batch is dropped only at the step gatewayDrops names,
// and every other is handed on as its exact bytes.
func TestRelayCorpusBatchesAreAdmittedOrDroppedAtTheirStep(t *testing.T) {
	raw, err := specvectors.Read("gateway-cloud-hop/vectors/gateway-cloud-hop-relay-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Batches []struct {
			Name string `json:"name"`
			Body string `json:"body"`
		} `json:"batches"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil || len(corpus.Batches) == 0 {
		t.Fatalf("relay corpus: %v", err)
	}
	seen := map[string]bool{}
	for _, c := range corpus.Batches {
		seen[c.Name] = true
		t.Run(c.Name, func(t *testing.T) {
			device := testDevice
			if d, ok := contracts.RelayBatchDevice([]byte(c.Body)); ok && contracts.ValidRoutingID(d) {
				device = d
			}
			h := newHarness(t, device)
			got := admitBatch(device, map[string]any{"batch_b64": base64.StdEncoding.EncodeToString([]byte(c.Body))},
				func(d string, b []byte) bool { h.held[d] = append(h.held[d], b); return true })
			if want := gatewayDrops[c.Name]; got != want {
				t.Fatalf("dropped %q, want %q", got, want)
			}
			if got != "" {
				return
			}
			h.relay.HandleBatch(batchTopic(t, device), batchPayload(t, device, []byte(c.Body), secretA, signedAt()))
			if held := h.heldFor(device); len(held) != 2 || !bytes.Equal(held[1], []byte(c.Body)) {
				t.Fatal("not handed on as its exact bytes through the topic")
			}
		})
	}
	for name := range gatewayDrops {
		if !seen[name] {
			t.Errorf("gatewayDrops names %q, which is no corpus case", name)
		}
	}
}

// TestTheAnswerIsPublishedAsItsExactBytes: a stored answer reaches the
// device's acceptance topic, QoS 1 and not retained, as an envelope signed
// relay_acceptance under that device's current secret, whose answer_b64
// decodes to the answer's exact bytes.
func TestTheAnswerIsPublishedAsItsExactBytes(t *testing.T) {
	h := newHarness(t, testDevice, "site-a-edge-02")
	answer := []byte(`{"acceptance_b64":"","body_digest":"sha256:00","outcome":"stored","reason":"","refused":[{"index":0,"reason":"malformed"}],"v":1}`)
	// The verifier's replay floor starts at its own clock, so it is built
	// before the acceptance is signed.
	verifier, err := mqttauth.NewVerifier(mqttauth.Config{Credentials: h.creds})
	if err != nil {
		t.Fatal(err)
	}
	h.relay.PublishAnswer(context.Background(), "site-a-edge-02", answer)
	h.mu.Lock()
	out := h.out
	h.mu.Unlock()
	if len(out) != 1 || out[0].topic != "ori/site-a-edge-02/relay/acceptance" || out[0].qos != 1 || out[0].retained {
		t.Fatalf("published %+v", out)
	}
	if err := contracts.AdmitPayload(contracts.FamilyRelayAcceptance, out[0].payload); err != nil {
		t.Fatal(err)
	}
	unsigned, err := verifier.VerifyJSON(out[0].payload, contracts.RelayAcceptanceMessageType, "site-a-edge-02", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.VerifyJSON(out[0].payload, contracts.RelayAcceptanceMessageType, testDevice, ""); err == nil {
		t.Fatal("the acceptance verified under another device")
	}
	decoded, err := base64.StdEncoding.DecodeString(unsigned["answer_b64"].(string))
	if err != nil || !bytes.Equal(decoded, answer) {
		t.Fatalf("answer_b64 decodes to %q", decoded)
	}
	if len(unsigned) != 2 {
		t.Fatalf("acceptance members %v, want answer_b64 and device_id beside auth", unsigned)
	}
}

// TestAFailedPublishIsDropped: a publish that fails leaves nothing held.
func TestAFailedPublishIsDropped(t *testing.T) {
	h := newHarness(t)
	h.fail = errors.New("broker down")
	h.relay.PublishAnswer(context.Background(), testDevice, []byte(`{}`))
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.out) != 0 {
		t.Fatal("published")
	}
}

// sizeCase is a payload-size-v3 relay case.
type sizeCase struct {
	Name            string `json:"name"`
	Topic           string `json:"topic"`
	Member          string `json:"member"`
	DecodedBytes    int    `json:"decoded_bytes"`
	DeviceIDScalars int    `json:"device_id_scalars"`
	Length          int    `json:"length"`
	SHA256          string `json:"sha256"`
	Verdict         string `json:"verdict"`
}

func relaySizeCase(t *testing.T, name string) sizeCase {
	t.Helper()
	raw, err := specvectors.Read("gateway-api/vectors/payload-size-v3.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Relay []sizeCase `json:"relay"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	for _, c := range corpus.Relay {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("payload-size-v3 relay case %q is missing", name)
	return sizeCase{}
}

// TestTheAcceptanceAtItsBoundFitsItsMaximum drives payload-size-v3's
// relay_acceptance_at_bound: the gateway's acceptance for a 128-character
// device, an answer of 32768 bytes and the largest signing time is within
// the case's length, which its topic's maximum admits. The gateway's encoding
// is not the case's escaped one, so the length bound is compared.
func TestTheAcceptanceAtItsBoundFitsItsMaximum(t *testing.T) {
	c := relaySizeCase(t, "relay_acceptance_at_bound")
	device := strings.Repeat("a", c.DeviceIDScalars)
	creds, err := mqttauth.NewCredentials(map[string]mqttauth.DeviceSecret{device: {Current: secretA}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := encodeAcceptance(device, bytes.Repeat([]byte("a"), c.DecodedBytes), 1<<53-1, creds)
	if err != nil {
		t.Fatal(err)
	}
	maximum, _ := contracts.PayloadMaximum(c.Topic)
	if c.Verdict != "admitted" || len(encoded) > c.Length || c.Length > maximum {
		t.Fatalf("the acceptance is %d bytes, the case %d, the maximum %d", len(encoded), c.Length, maximum)
	}
}

// TestTheBatchAtItsBoundIsAdmitted drives payload-size-v3's
// relay_batch_at_bound: a batch payload at the case's bounds is within its
// topic's maximum and is handed on.
func TestTheBatchAtItsBoundIsAdmitted(t *testing.T) {
	c := relaySizeCase(t, "relay_batch_at_bound")
	device := strings.Repeat("a", c.DeviceIDScalars)
	prefix := `{"device_id":"` + device + `","pad":"`
	suffix := `","records":[],"v":1}`
	batch := []byte(prefix + strings.Repeat("a", c.DecodedBytes-len(prefix)-len(suffix)) + suffix)
	if len(batch) != c.DecodedBytes {
		t.Fatalf("built %d bytes", len(batch))
	}
	h := newHarness(t, device)
	payload := batchPayload(t, device, batch, secretA, signedAt())
	maximum, _ := contracts.PayloadMaximum(c.Topic)
	if c.Verdict != "admitted" || len(payload) > c.Length || c.Length > maximum {
		t.Fatalf("the batch payload is %d bytes, the case %d, the maximum %d", len(payload), c.Length, maximum)
	}
	if err := contracts.AdmitPayload(contracts.FamilyRelayBatch, payload); err != nil {
		t.Fatal(err)
	}
	h.relay.HandleBatch(batchTopic(t, device), payload)
	if got := h.heldFor(device); len(got) != 1 || !bytes.Equal(got[0], batch) {
		t.Fatal("the batch at its bound was not handed on")
	}
}
