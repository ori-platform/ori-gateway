// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
	"github.com/ori-platform/ori-gateway/internal/mqttauth/mqttauthtest"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// goldenCase is one case of gateway-api's evidence fixtures.
type goldenCase struct {
	Name                       string          `json:"name"`
	MessageType                string          `json:"message_type"`
	SignedAtMS                 int64           `json:"signed_at_ms"`
	Payload                    json.RawMessage `json:"payload"`
	CanonicalPayloadWithoutHex string          `json:"canonical_payload_without_auth_hex"`
	CanonicalPayloadWithout    string          `json:"canonical_payload_without_auth"`
	SigningString              string          `json:"signing_string"`
	ExpectedSignature          string          `json:"expected_signature"`
}

func loadGolden(t *testing.T, path string) (string, map[string]goldenCase) {
	t.Helper()
	raw, err := specvectors.Read(path)
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		SharedSecret string       `json:"shared_secret"`
		Cases        []goldenCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	cases := map[string]goldenCase{}
	for _, c := range fixture.Cases {
		cases[c.Name] = c
	}
	return fixture.SharedSecret, cases
}

// decodeGolden decodes a fixture payload with its numbers exact, and returns
// it without auth.
func decodeGolden(t *testing.T, payload json.RawMessage) map[string]any {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	var out map[string]any
	if err := decoder.Decode(&out); err != nil {
		t.Fatal(err)
	}
	delete(out, "auth")
	return out
}

// decodeWhole decodes a message, auth included, with its numbers exact.
func decodeWhole(t *testing.T, payload []byte) map[string]any {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	var out map[string]any
	if err := decoder.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// checkGoldenSignature holds a message's signing string and signature, as
// the gateway computes them, to the fixture's.
func checkGoldenSignature(t *testing.T, c goldenCase, deviceID, secret string, withoutAuth []byte) {
	t.Helper()
	if want := c.CanonicalPayloadWithout; want != "" && string(withoutAuth) != want {
		t.Fatalf("%s: canonical payload\n got %s\nwant %s", c.Name, withoutAuth, want)
	}
	if want := c.CanonicalPayloadWithoutHex; want != "" && hex.EncodeToString(withoutAuth) != want {
		t.Fatalf("%s: canonical payload bytes differ", c.Name)
	}
	if got := mqttauth.SigningInput(c.MessageType, deviceID, "", c.SignedAtMS, withoutAuth); got != c.SigningString {
		t.Fatalf("%s: signing string\n got %q\nwant %q", c.Name, got, c.SigningString)
	}
	auth, err := mqttauth.Sign(json.RawMessage(withoutAuth), c.MessageType, deviceID, "", c.SignedAtMS, secret)
	if err != nil {
		t.Fatal(err)
	}
	if auth.Signature != c.ExpectedSignature {
		t.Fatalf("%s: signature %s, want %s", c.Name, auth.Signature, c.ExpectedSignature)
	}
}

// TestTheGoldenInboundFixtureIsReproducedByteForByte: the inbound message
// the gateway publishes for the fixture's artifact is the fixture's payload
// byte for byte, and the acknowledgement's signature is the one the gateway
// computes when it verifies it (gateway-evidence-carriage/v1 *Fixtures*).
func TestTheGoldenInboundFixtureIsReproducedByteForByte(t *testing.T) {
	secret, cases := loadGolden(t, "gateway-api/vectors/inbound-evidence.json")

	inbound, ok := cases["inbound_custody_acknowledgement"]
	if !ok || inbound.MessageType != contracts.EvidenceInboundMessageType {
		t.Fatal("the fixture has no inbound custody acknowledgement")
	}
	var envelope struct {
		DeviceID     string          `json:"device_id"`
		ArtifactType string          `json:"artifact_type"`
		Artifact     json.RawMessage `json:"artifact"`
	}
	if err := json.Unmarshal(inbound.Payload, &envelope); err != nil {
		t.Fatal(err)
	}
	artifact, err := canonicaljson.MarshalWire(envelope.Artifact)
	if err != nil {
		t.Fatal(err)
	}
	got, err := encodeInbound(envelope.DeviceID, AuthorityArtifactType(envelope.ArtifactType), artifact, inbound.SignedAtMS, mqttauthtest.One(t, envelope.DeviceID, secret, ""))
	if err != nil {
		t.Fatal(err)
	}
	want, err := canonicaljson.MarshalWire(inbound.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("inbound message\n got %s\nwant %s", got, want)
	}
	withoutAuth, err := mqttauth.CanonicalJSONWithoutAuth(decodeGolden(t, inbound.Payload))
	if err != nil {
		t.Fatal(err)
	}
	checkGoldenSignature(t, inbound, envelope.DeviceID, secret, withoutAuth)

	ack, ok := cases["ingest_acknowledgement_applied"]
	if !ok || ack.MessageType != contracts.EvidenceInboundAckMessageType {
		t.Fatal("the fixture has no inbound acknowledgement")
	}
	ackFields := decodeGolden(t, ack.Payload)
	withoutAuth, err = mqttauth.CanonicalJSONWithoutAuth(ackFields)
	if err != nil {
		t.Fatal(err)
	}
	ackDevice := ackFields["device_id"].(string)
	checkGoldenSignature(t, ack, ackDevice, secret, withoutAuth)
	// The gateway's own verifier, as HandleAck runs it, accepts it.
	verifier, err := mqttauth.NewVerifier(mqttauth.Config{Credentials: mqttauthtest.One(t, ackDevice, secret, ""), Now: func() time.Time { return time.UnixMilli(ack.SignedAtMS) }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.VerifyJSON(ack.Payload, ack.MessageType, ackDevice, ""); err != nil {
		t.Fatalf("the golden acknowledgement does not verify: %v", err)
	}
}

// TestTheGoldenQueuedAcknowledgementIsReproduced: the outbound queued
// acknowledgement the gateway signs for the fixture's values is the
// fixture's message, its signature over its canonical payload included.
func TestTheGoldenQueuedAcknowledgementIsReproduced(t *testing.T) {
	secret, cases := loadGolden(t, "gateway-api/vectors/outbound-evidence.json")
	c, ok := cases["queued_acknowledgement"]
	if !ok || c.MessageType != contracts.EvidenceOutboundAckMessageType {
		t.Fatal("the fixture has no queued acknowledgement")
	}
	var ack outboundAck
	if err := json.Unmarshal(c.Payload, &ack); err != nil {
		t.Fatal(err)
	}
	ack.Auth = nil
	encoded, err := encodeOutboundAck(ack, c.SignedAtMS, mqttauthtest.One(t, ack.DeviceID, secret, ""))
	if err != nil {
		t.Fatal(err)
	}
	var published outboundAck
	if err := json.Unmarshal(encoded, &published); err != nil {
		t.Fatal(err)
	}
	if published.Auth == nil || published.Auth.Signature != c.ExpectedSignature || published.Auth.SignedAtMS != c.SignedAtMS {
		t.Fatalf("queued acknowledgement auth %+v, want signature %s", published.Auth, c.ExpectedSignature)
	}
	// The fixture fixes the message's value and signature, not its member
	// order: the published acknowledgement is the fixture's JSON value.
	if got, want := decodeWhole(t, encoded), decodeWhole(t, c.Payload); !reflect.DeepEqual(got, want) {
		t.Fatalf("queued acknowledgement\n got %v\nwant %v", got, want)
	}
	withoutAuth, err := mqttauth.CanonicalJSONWithoutAuth(decodeGolden(t, encoded))
	if err != nil {
		t.Fatal(err)
	}
	checkGoldenSignature(t, c, ack.DeviceID, secret, withoutAuth)
}
