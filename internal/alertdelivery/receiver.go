// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package alertdelivery

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
)

// PublishFunc publishes payload on topic.
type PublishFunc func(ctx context.Context, topic string, qos byte, retained bool, payload []byte) error

// CountedReasons are the refusal reasons of checks 3, 4, 6 and 7, which site
// health counts per node (gateway-api/v2 Alert-delivery custody).
var CountedReasons = []string{
	ReasonNotCanonical, ReasonUnsupportedVersion, ReasonMalformed,
	ReasonDeviceMismatch, ReasonQueueFull, ReasonStoreUnavailable,
}

// Receiver judges each message on a configured device's alert-delivery topic,
// commits a record to custody, and answers with a custody acknowledgement.
type Receiver struct {
	store      *Store
	configured map[string]bool
	publish    PublishFunc
	// clock and secret sign each acknowledgement while gateway.auth is on;
	// with it off, secret is empty and acknowledgements go unsigned.
	clock  *mqttauth.SigningClock
	secret string
	now    func() time.Time

	mu      sync.Mutex
	refused map[string]map[string]int64
}

// NewReceiver returns a receiver for devices. A non-empty secret needs clock.
func NewReceiver(store *Store, devices []string, publish PublishFunc, clock *mqttauth.SigningClock, secret string, now func() time.Time) (*Receiver, error) {
	if store == nil || publish == nil || (secret != "" && clock == nil) {
		return nil, fmt.Errorf("alertdelivery: receiver requires a store, a publisher and, with auth on, the signing clock")
	}
	if now == nil {
		now = time.Now
	}
	configured := make(map[string]bool, len(devices))
	refused := make(map[string]map[string]int64, len(devices))
	for _, device := range devices {
		configured[device] = true
		refused[device] = make(map[string]int64, len(CountedReasons))
		for _, reason := range CountedReasons {
			refused[device][reason] = 0
		}
	}
	return &Receiver{store: store, configured: configured, publish: publish, clock: clock, secret: secret, now: now, refused: refused}, nil
}

// Handle judges one message that passed checks 1 and 2 on topic, and
// publishes its acknowledgement. A message for an unconfigured device is
// neither admitted nor answered. A refusal at checks 3, 4, 6 or 7 is counted
// before the acknowledgement is published, so a failed publish still counts.
func (r *Receiver) Handle(ctx context.Context, topic string, payload []byte) error {
	device, err := contracts.DeviceIDFromRuntimeAlertDeliveryTopic(topic)
	if err != nil {
		return err
	}
	decision := Decide(r.store, func(d string) bool { return r.configured[d] }, device, payload)
	if !decision.Answer {
		return nil
	}
	if decision.Outcome == OutcomeRefused {
		r.mu.Lock()
		r.refused[device][decision.Reason]++
		r.mu.Unlock()
	}
	ack := acknowledgement{
		AcknowledgedAtMS: r.now().UnixMilli(),
		DeviceID:         decision.DeviceID,
		Outcome:          decision.Outcome,
		Reason:           decision.Reason,
		RecordDigest:     decision.RecordDigest,
	}
	encoded, err := r.encode(ack)
	if err != nil {
		return err
	}
	ackTopic, err := contracts.RuntimeAlertDeliveryAckTopic(device)
	if err != nil {
		return err
	}
	if err := r.publish(ctx, ackTopic, 1, false, encoded); err != nil {
		return fmt.Errorf("alertdelivery: publish acknowledgement: %w", err)
	}
	return nil
}

// encode signs ack, with auth on, at the shared signing clock's next value.
func (r *Receiver) encode(ack acknowledgement) ([]byte, error) {
	if r.secret == "" {
		return json.Marshal(ack)
	}
	signedAt, err := r.clock.Next()
	if err != nil {
		return nil, fmt.Errorf("alertdelivery: sign acknowledgement: %w", err)
	}
	return encodeAck(ack, signedAt, r.secret)
}

// encodeAck signs ack at signedAt as an ordinary runtime-bound envelope with
// an empty request_id (gateway-api/v2 Runtime Alert Delivery
// Acknowledgement), and encodes it.
func encodeAck(ack acknowledgement, signedAt int64, secret string) ([]byte, error) {
	auth, err := mqttauth.Sign(ack, contracts.AlertDeliveryAckMessageType, ack.DeviceID, "", signedAt, secret)
	if err != nil {
		return nil, fmt.Errorf("alertdelivery: sign acknowledgement: %w", err)
	}
	ack.Auth = &auth
	return json.Marshal(ack)
}

// Refused is device's count of refusals by reason since the gateway started,
// one entry for each of CountedReasons.
func (r *Receiver) Refused(device string) map[string]int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	counts := make(map[string]int64, len(CountedReasons))
	for _, reason := range CountedReasons {
		counts[reason] = r.refused[device][reason]
	}
	return counts
}

type acknowledgement struct {
	AcknowledgedAtMS int64                    `json:"acknowledged_at_ms"`
	DeviceID         string                   `json:"device_id"`
	Outcome          string                   `json:"outcome"`
	Reason           string                   `json:"reason"`
	RecordDigest     string                   `json:"record_digest"`
	Auth             *contracts.HeartbeatAuth `json:"auth,omitempty"`
}
