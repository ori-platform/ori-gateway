// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/evidence/custody"
)

const mismatchEpoch = "sha256:7f1b65b8b24f69807441d80c8901207cf22657a9630b12901418a99efbd36f0a"

// TestIngressDeviceIDMismatchCreatesNothing holds the third condition of
// evidence-transport/v2 *Registration reservation*: a carriage whose topic,
// carriage and artifact device_id disagree is no admission. It creates no
// queue entry and no custody, signals no handoff, and is never answered
// queued; gateway-evidence-carriage/v1 answers it refused binding_mismatch on
// the topic device's own acknowledgement topic, and nothing else is
// published. Both devices are configured, so the refusal is the mismatch's
// and not an unconfigured device's. Every disagreement is tried, for an anchor
// registration and for a delivery envelope; a carriage on which all three
// agree is admitted by the same harness, so the refusals are not vacuous.
func TestIngressDeviceIDMismatchCreatesNothing(t *testing.T) {
	const own, other = "site-a-edge-01", "site-b-edge-02"
	artifacts := map[ArtifactType]func(device string) []byte{
		ArtifactAnchorRegistration: func(device string) []byte {
			return fmt.Appendf(nil, `{"v":1,"device_id":%q,"anchor_epoch_id":%q,"signature":"ed25519:opaque"}`, device, mismatchEpoch)
		},
		ArtifactDeliveryEnvelope: func(device string) []byte {
			return fmt.Appendf(nil, `{"v":1,"anchor_epoch_id":%q,"device_id":%q,"local_seq":1,"signature":"ed25519:opaque"}`, mismatchEpoch, device)
		},
	}
	for _, tc := range []struct {
		name                     string
		topic, carriage, payload string
		admitted                 bool
	}{
		{"all three agree", own, own, own, true},
		{"the carriage names another device", own, other, own, false},
		{"the artifact names another device", own, own, other, false},
		{"the carriage and artifact name another device", own, other, other, false},
		{"the carriage and artifact name the topic's device on another's topic", other, own, own, false},
		{"all three differ", own, other, "site-c-edge-03", false},
	} {
		for kind, artifactFor := range artifacts {
			t.Run(fmt.Sprintf("%s/%s", tc.name, kind), func(t *testing.T) {
				q, err := OpenDurableQueue(QueueOptions{
					Directory: filepath.Join(t.TempDir(), "queue"), MaxItems: 20, MaxBytes: 1 << 24,
					Devices: []string{own, other, "site-c-edge-03"},
					Now:     func() time.Time { return time.UnixMilli(1787000000900) },
				})
				if err != nil {
					t.Fatal(err)
				}
				signer, err := custody.NewSigner("published-test-custody-secret-with-enough-entropy-0123456789")
				if err != nil {
					t.Fatal(err)
				}
				courier, err := NewCourier(q, signer)
				if err != nil {
					t.Fatal(err)
				}
				now := time.UnixMilli(1787000000950)
				returns := testReturnSink(t, now)
				var published []publishedEvidenceMessage
				handler, err := NewRuntimeIngress(courier, returns, testAckClock(t, func() time.Time { return now }),
					func(_ context.Context, topic string, qos byte, retained bool, payload []byte) error {
						published = append(published, publishedEvidenceMessage{topic, qos, retained, append([]byte(nil), payload...)})
						return nil
					}, envCreds(t, "runtime-gateway-envelope-secret", ""), func() time.Time { return now })
				if err != nil {
					t.Fatal(err)
				}
				var handoffs []string
				handler.SetHandoff(func(deviceID string, _ HandoffKind) { handoffs = append(handoffs, deviceID) })
				artifact := artifactFor(tc.payload)
				carriage, err := json.Marshal(map[string]any{
					"device_id": tc.carriage, "artifact_type": string(kind),
					"artifact_b64": base64.StdEncoding.EncodeToString(artifact),
				})
				if err != nil {
					t.Fatal(err)
				}
				if err := handler.Handle(context.Background(), "ori/"+tc.topic+"/evidence/outbound", carriage); err != nil {
					t.Fatal(err)
				}
				if len(published) != 1 {
					t.Fatalf("published %d messages, want one outbound acknowledgement", len(published))
				}
				var ack outboundAck
				if err := json.Unmarshal(published[0].payload, &ack); err != nil {
					t.Fatal(err)
				}
				sum := sha256.Sum256(artifact)
				if published[0].topic != "ori/"+tc.topic+"/evidence/outbound/ack" || ack.DeviceID != tc.topic ||
					ack.ArtifactDigest != "sha256:"+hex.EncodeToString(sum[:]) {
					t.Fatalf("acknowledgement %s on %s", published[0].payload, published[0].topic)
				}
				wantCustody := 0
				if kind == ArtifactDeliveryEnvelope {
					wantCustody = 1
				}
				if tc.admitted {
					if ack.Outcome != "queued" || q.Len() != 1 || returns.Len() != wantCustody || len(handoffs) != 1 {
						t.Fatalf("the agreeing carriage was not admitted: ack %+v, queued %d, custody %d, handoffs %v",
							ack, q.Len(), returns.Len(), handoffs)
					}
					return
				}
				if ack.Outcome != "refused" || ack.Reason != "binding_mismatch" {
					t.Fatalf("a device_id mismatch was answered %+v, want refused binding_mismatch", ack)
				}
				if q.Len() != 0 || len(q.Lanes()) != 0 {
					t.Fatalf("a device_id mismatch created a queue entry: %d queued, lanes %v", q.Len(), q.Lanes())
				}
				if returns.Len() != 0 {
					t.Fatalf("a device_id mismatch was given custody: %d return entries", returns.Len())
				}
				if len(handoffs) != 0 {
					t.Fatalf("a device_id mismatch signalled a handoff for %v", handoffs)
				}
			})
		}
	}
}
