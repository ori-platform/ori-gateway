// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package alertdelivery

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"
	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/mqttauth/mqttauthtest"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

const sizeTopInt = 9007199254740991

var hmacSignature = regexp.MustCompile(`"hmac-sha256:[0-9a-f]{64}"`)

// TestTheAcknowledgementFitsTheFloor builds the acknowledgement with the
// receiver's own encoder at the corpus's bounds: a 128-character device_id,
// outcome refused with the longest reason an acknowledgement carries, and
// every integer at 9007199254740991. It is the corpus's payload, byte for
// byte once its signature is zeroed, within the floor.
func TestTheAcknowledgementFitsTheFloor(t *testing.T) {
	raw, err := specvectors.Read("gateway-api/vectors/payload-size-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Replies []struct {
			Name    string `json:"name"`
			Length  int    `json:"length"`
			SHA256  string `json:"sha256"`
			Verdict string `json:"verdict"`
		} `json:"replies"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	longest := ""
	for _, reason := range CountedReasons {
		if len(reason) > len(longest) {
			longest = reason
		}
	}
	encoded, err := encodeAck(acknowledgement{
		AcknowledgedAtMS: sizeTopInt, DeviceID: strings.Repeat("a", 128), Outcome: OutcomeRefused,
		Reason: longest, RecordDigest: "sha256:" + strings.Repeat("0", 64),
	}, sizeTopInt, mqttauthtest.One(t, strings.Repeat("a", 128), "runtime-gateway-envelope-secret", ""))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(hmacSignature.FindAll(encoded, -1)); n != 1 {
		t.Fatalf("%d signatures", n)
	}
	zeroed := hmacSignature.ReplaceAll(encoded, []byte(`"hmac-sha256:`+strings.Repeat("0", 64)+`"`))
	canonical, err := canonicaljson.MarshalWire(zeroed)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(canonical)
	for _, c := range corpus.Replies {
		if c.Name != "alert_delivery_ack" {
			continue
		}
		if len(encoded) != c.Length || hex.EncodeToString(sum[:]) != c.SHA256 {
			t.Fatalf("acknowledgement is %d bytes, %x; the corpus has %d, %s", len(encoded), sum, c.Length, c.SHA256)
		}
		if len(encoded) > contracts.PayloadFloor || c.Verdict != "admitted" {
			t.Fatalf("acknowledgement is %d bytes against the %d-byte floor", len(encoded), contracts.PayloadFloor)
		}
		return
	}
	t.Fatal("the corpus has no alert_delivery_ack reply")
}
