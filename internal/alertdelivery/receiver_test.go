// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package alertdelivery

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
	"github.com/ori-platform/ori-gateway/internal/mqttauth/mqttauthtest"
)

const testSecret = "alert-delivery-test-secret-of-32-bytes!"

type published struct {
	topic    string
	qos      byte
	retained bool
	payload  []byte
}

type recorder struct {
	sent []published
	err  error
}

func (r *recorder) publish(_ context.Context, topic string, qos byte, retained bool, payload []byte) error {
	r.sent = append(r.sent, published{topic, qos, retained, payload})
	return r.err
}

func newTestReceiver(t *testing.T, secret string, max int) (*Receiver, *recorder) {
	t.Helper()
	store := openStore(t, filepath.Join(t.TempDir(), "q"), max)
	rec := &recorder{}
	clock := mqttauth.NewSigningClock(time.Now, nil)
	decided := time.UnixMilli(1_787_000_000_123)
	r, err := NewReceiver(store, []string{"site-a-edge-01"}, rec.publish, clock, mqttauthtest.One(t, "site-a-edge-01", secret, ""), func() time.Time { return decided }, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r, rec
}

func caseNamed(t *testing.T, c corpus, verdict string) recordCase {
	t.Helper()
	for _, rc := range c.Records {
		if rc.ExpectedGateway == verdict && rc.TopicDevice == "site-a-edge-01" && slices.Contains(rc.ConfiguredDevices, "site-a-edge-01") {
			return rc
		}
	}
	t.Fatalf("no record case refused %s on site-a-edge-01", verdict)
	return recordCase{}
}

const topic = "ori/site-a-edge-01/runtime/alert-delivery"

// TestTheAcknowledgementIsTheContractsEnvelope: a queued record is answered on
// the device's ack topic, QoS 1, not retained, with exactly the contract's
// members, under the runtime-gateway HMAC with an empty request_id, admitted
// under the member rule and within the family's maximum.
func TestTheAcknowledgementIsTheContractsEnvelope(t *testing.T) {
	c := loadCorpus(t)
	// The verifier's replay floor starts at its own clock, so it is built
	// before the acknowledgement is signed.
	verifier, err := mqttauth.NewVerifier(mqttauth.Config{Credentials: mqttauthtest.One(t, "site-a-edge-01", testSecret, "")})
	if err != nil {
		t.Fatal(err)
	}
	r, rec := newTestReceiver(t, testSecret, 4)
	record := []byte(c.CarriageSequences[0].Events[0].Message)
	if err := r.Handle(context.Background(), topic, record); err != nil {
		t.Fatal(err)
	}
	if len(rec.sent) != 1 {
		t.Fatalf("published %d", len(rec.sent))
	}
	got := rec.sent[0]
	if got.topic != "ori/site-a-edge-01/runtime/alert-delivery/ack" || got.qos != 1 || got.retained {
		t.Fatalf("published on %s qos %d retained %v", got.topic, got.qos, got.retained)
	}
	if err := contracts.AdmitPayload(contracts.FamilyRuntimeAlertDeliveryAck, got.payload); err != nil || len(got.payload) > 4096 {
		t.Fatalf("ack refused by the member rule (%v) or %d bytes", err, len(got.payload))
	}
	unsigned, err := verifier.VerifyJSON(got.payload, "alert_delivery_ack", "site-a-edge-01", "")
	if err != nil {
		t.Fatalf("ack does not verify: %v", err)
	}
	want := c.CarriageSequences[0].Events[0].ExpectedAck
	if len(unsigned) != 5 || unsigned["device_id"] != want.DeviceID || unsigned["outcome"] != want.Outcome ||
		unsigned["reason"] != want.Reason || unsigned["record_digest"] != want.RecordDigest {
		t.Fatalf("ack members %v, want %+v", unsigned, *want)
	}
	var ack acknowledgement
	if err := json.Unmarshal(got.payload, &ack); err != nil || ack.AcknowledgedAtMS != r.now().UnixMilli() {
		t.Fatalf("acknowledged_at_ms %d, want the receiver's clock %d (%v)", ack.AcknowledgedAtMS, r.now().UnixMilli(), err)
	}
}

// TestEachAcknowledgementIsSignedLater: signed_at_ms strictly increases, a
// replayed record's acknowledgement included.
func TestEachAcknowledgementIsSignedLater(t *testing.T) {
	c := loadCorpus(t)
	r, rec := newTestReceiver(t, testSecret, 4)
	record := []byte(c.CarriageSequences[0].Events[0].Message)
	for range 3 {
		if err := r.Handle(context.Background(), topic, record); err != nil {
			t.Fatal(err)
		}
	}
	var last int64
	for i, p := range rec.sent {
		var ack acknowledgement
		if err := json.Unmarshal(p.payload, &ack); err != nil || ack.Auth == nil {
			t.Fatalf("ack %d: %v", i, err)
		}
		if ack.Auth.SignedAtMS <= last {
			t.Fatalf("ack %d signed at %d, after %d", i, ack.Auth.SignedAtMS, last)
		}
		last = ack.Auth.SignedAtMS
	}
}

// TestRefusalsAreCountedByReason: checks 3, 4, 6 and 7 count per node, each
// under its reason, and replayed is not a refusal.
func TestRefusalsAreCountedByReason(t *testing.T) {
	c := loadCorpus(t)
	r, rec := newTestReceiver(t, testSecret, 1)
	record := []byte(c.CarriageSequences[0].Events[0].Message)
	for _, reason := range []string{ReasonNotCanonical, ReasonUnsupportedVersion, ReasonMalformed, ReasonDeviceMismatch} {
		if err := r.Handle(context.Background(), topic, []byte(caseNamed(t, c, reason).Record)); err != nil {
			t.Fatal(err)
		}
	}
	_ = r.Handle(context.Background(), topic, record)
	_ = r.Handle(context.Background(), topic, record) // replayed
	other := []byte(c.CarriageSequences[1].Events[0].Message)
	if string(other) == string(record) {
		other = []byte(c.CarriageSequences[1].Events[1].Message)
	}
	if v := Judge(func(string) bool { return true }, "site-a-edge-01", other); v != "" {
		t.Fatalf("second record judged %s", v)
	}
	_ = r.Handle(context.Background(), topic, other) // queue_full
	want := map[string]int64{
		ReasonNotCanonical: 1, ReasonUnsupportedVersion: 1, ReasonMalformed: 1, ReasonDeviceMismatch: 1,
		ReasonQueueFull: 1, ReasonStoreUnavailable: 0,
	}
	got := r.Refused("site-a-edge-01")
	if len(got) != len(want) {
		t.Fatalf("refused %v", got)
	}
	for reason, n := range want {
		if got[reason] != n {
			t.Fatalf("refused %v, want %v", got, want)
		}
	}
	if len(rec.sent) != 7 {
		t.Fatalf("published %d acknowledgements, want 7", len(rec.sent))
	}
	var ack acknowledgement
	if err := json.Unmarshal(rec.sent[0].payload, &ack); err != nil || ack.Auth == nil || ack.Outcome != OutcomeRefused || ack.Reason != ReasonNotCanonical {
		t.Fatalf("refusal not signed or wrong %+v (%v)", ack, err)
	}
}

// TestAnUnconfiguredDeviceIsNeitherAdmittedNorAnswered: check 5 publishes
// nothing, commits nothing and counts nothing in site health.
func TestAnUnconfiguredDeviceIsNeitherAdmittedNorAnswered(t *testing.T) {
	c := loadCorpus(t)
	r, rec := newTestReceiver(t, testSecret, 4)
	if err := r.Handle(context.Background(), "ori/site-b-edge-09/runtime/alert-delivery", []byte(c.CarriageSequences[0].Events[0].Message)); err != nil {
		t.Fatal(err)
	}
	if len(rec.sent) != 0 || r.store.Custody("site-b-edge-09").QueuedCount != 0 || r.store.Custody("site-a-edge-01").QueuedCount != 0 {
		t.Fatalf("an unconfigured device's message was answered or held")
	}
	if r.Refused("site-b-edge-09")[ReasonMalformed] != 0 {
		t.Fatal("counted")
	}
	if err := r.Handle(context.Background(), "ori/site-a-edge-01/runtime/posture", nil); err == nil {
		t.Fatal("a topic of another family was handled")
	}
}

// TestAFailedPublishStillHoldsAndCounts: custody does not wait on the
// acknowledgement, and the failure is returned.
func TestAFailedPublishStillHoldsAndCounts(t *testing.T) {
	c := loadCorpus(t)
	r, rec := newTestReceiver(t, testSecret, 4)
	rec.err = errors.New("broker gone")
	if err := r.Handle(context.Background(), topic, []byte(c.CarriageSequences[0].Events[0].Message)); err == nil {
		t.Fatal("a failed publish returned nil")
	}
	if r.store.Custody("site-a-edge-01").QueuedCount != 1 {
		t.Fatal("the record was not held")
	}
	_ = r.Handle(context.Background(), topic, []byte(caseNamed(t, c, ReasonMalformed).Record))
	if r.Refused("site-a-edge-01")[ReasonMalformed] != 1 {
		t.Fatal("a refusal whose acknowledgement failed was not counted")
	}
}

func TestNewReceiverNeedsAClockAndASecretToSign(t *testing.T) {
	store := openStore(t, filepath.Join(t.TempDir(), "q"), 1)
	if _, err := NewReceiver(store, nil, (&recorder{}).publish, nil, mqttauthtest.One(t, "site-a-edge-01", testSecret, ""), nil, nil); err == nil {
		t.Fatal("a receiver without a clock was built")
	}
	clock := mqttauth.NewSigningClock(time.Now, nil)
	if _, err := NewReceiver(store, nil, (&recorder{}).publish, clock, nil, nil, nil); err == nil {
		t.Fatal("a receiver without credentials was built")
	}
	// A blank secret cannot become credentials at all.
	for _, secret := range []string{"", "  "} {
		if _, err := mqttauth.NewCredentials(map[string]mqttauth.DeviceSecret{"site-a-edge-01": {Current: secret}}, nil); err == nil {
			t.Fatalf("credentials with secret %q were built", secret)
		}
	}
}
