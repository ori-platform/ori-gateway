// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package appnotice

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/ori-platform/ori-gateway/internal/asynclog"
	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/logpace"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
)

// PublishFunc publishes payload on topic.
type PublishFunc func(ctx context.Context, topic string, qos byte, retained bool, payload []byte) error

// Options configure a Receiver.
type Options struct {
	Store *Store
	// Devices is gateway.device_ids: check 3 admits only these.
	Devices []string
	// Secret signs every acknowledgement and verifies a notice;
	// PreviousSecret only verifies.
	Secret         string
	PreviousSecret string
	// Clock is the shared signing clock every acknowledgement is signed from.
	Clock   *mqttauth.SigningClock
	Publish PublishFunc
	// Now is the wall clock: envelope freshness, a commit's received_at_ms
	// and an acknowledgement's acknowledged_at_ms. Nil is time.Now.
	Now    func() time.Time
	Logger *slog.Logger
}

// Receiver judges each message on a configured device's notice topic in
// app-notice/v1's order, commits an admitted notice to the store, and
// answers with a signed acknowledgement.
type Receiver struct {
	store      *Store
	configured map[string]bool
	verifier   *mqttauth.Verifier
	publish    PublishFunc
	clock      *mqttauth.SigningClock
	secret     string
	now        func() time.Time
	lines      *logpace.Pacer
}

// NewReceiver returns a receiver under opts.
func NewReceiver(opts Options) (*Receiver, error) {
	if opts.Store == nil || opts.Publish == nil || opts.Clock == nil || opts.Secret == "" {
		return nil, errors.New("appnotice: the receiver needs its store, publisher, signing clock and secret")
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	// The verifier logs from the handler, so its lines are written off it.
	queued, _ := asynclog.New(logger.Handler(), "app notice verifier log lines dropped behind a logger that blocked")
	verifier, err := mqttauth.NewVerifier(mqttauth.Config{
		SharedSecret: opts.Secret, PreviousSharedSecret: opts.PreviousSecret, Now: now, Logger: queued,
	})
	if err != nil {
		return nil, fmt.Errorf("appnotice: %w", err)
	}
	configured := make(map[string]bool, len(opts.Devices))
	for _, device := range opts.Devices {
		configured[device] = true
	}
	return &Receiver{
		store: opts.Store, configured: configured, verifier: verifier, publish: opts.Publish,
		clock: opts.Clock, secret: opts.Secret, now: now,
		lines: logpace.New(logger, "app notice log lines dropped behind a logger that blocked"),
	}, nil
}

// Handle judges one message on topic that passed checks 1 and 2, the
// broker's size, volume and member rule, and publishes its acknowledgement.
// A message refused at checks 3 or 4, or whose alert_id check 5 refuses, is
// not answered.
func (r *Receiver) Handle(ctx context.Context, topic string, payload []byte) error {
	device, err := contracts.DeviceIDFromRuntimeAppNoticeTopic(topic)
	if err != nil {
		return err
	}
	// Check 3.
	if !r.configured[device] {
		return nil
	}
	// Check 4: the envelope, under the alert_id as its request_id. A notice
	// with no alert_id string has no envelope to verify, and check 5 would
	// leave it unanswered too.
	alertID, ok := stringMember(payload, "alert_id")
	if !ok {
		return nil
	}
	var members map[string]any
	if err := r.verifier.VerifyJSONCorrelatedThenDecide(payload, contracts.AppNoticeMessageType, device, "alert_id", alertID,
		func(unsigned map[string]any) (bool, error) {
			members = unsigned
			return true, nil
		}); err != nil {
		r.lines.Log(slog.LevelWarn, "app notice: envelope not verified; not answered", []slog.Attr{slog.String("device_id", device)})
		return nil
	}
	// Check 5, then check 6.
	judged := Judge(members, device)
	if !judged.Answered {
		return nil
	}
	outcome, reason, seq := OutcomeRefused, judged.Reason, int64(0)
	if reason == "" {
		outcome, reason, seq = r.store.Commit(device, judged.Notice)
	}
	if outcome == OutcomeWithheld {
		r.lines.Log(slog.LevelWarn, "app notice: refused commit not yet undone; not answered", []slog.Attr{slog.String("device_id", device)})
		return nil
	}
	ack := acknowledgement{
		V: 1, MessageType: contracts.AppNoticeAckMessageType, DeviceID: device, AlertID: alertID,
		Outcome: outcome, Reason: reason, AcknowledgedAtMS: r.now().UnixMilli(),
	}
	encoded, err := r.encode(ack)
	if err != nil {
		return err
	}
	ackTopic, err := contracts.RuntimeAppNoticeAckTopic(device)
	if err != nil {
		return err
	}
	published := r.publish(ctx, ackTopic, 1, false, encoded)
	key := []slog.Attr{slog.String("device_id", device), slog.String("outcome", outcome)}
	if reason != "" {
		key = append(key, slog.String("reason", reason))
	}
	r.lines.Log(slog.LevelInfo, "app notice: acknowledged", key, slog.Int64("seq", seq), slog.Bool("ack_published", published == nil))
	if published != nil {
		return fmt.Errorf("appnotice: publish acknowledgement: %w", published)
	}
	return nil
}

// encode signs ack at the shared signing clock's next value, with the
// alert_id as its request_id.
func (r *Receiver) encode(ack acknowledgement) ([]byte, error) {
	signedAt, err := r.clock.Next()
	if err != nil {
		return nil, fmt.Errorf("appnotice: sign acknowledgement: %w", err)
	}
	auth, err := mqttauth.Sign(ack, contracts.AppNoticeAckMessageType, ack.DeviceID, ack.AlertID, signedAt, r.secret)
	if err != nil {
		return nil, fmt.Errorf("appnotice: sign acknowledgement: %w", err)
	}
	ack.Auth = &auth
	return json.Marshal(ack)
}

// acknowledgement is app-notice/v1's acknowledgement, exactly its members.
type acknowledgement struct {
	V                int                      `json:"v"`
	MessageType      string                   `json:"message_type"`
	DeviceID         string                   `json:"device_id"`
	AlertID          string                   `json:"alert_id"`
	Outcome          string                   `json:"outcome"`
	Reason           string                   `json:"reason"`
	AcknowledgedAtMS int64                    `json:"acknowledged_at_ms"`
	Auth             *contracts.HeartbeatAuth `json:"auth,omitempty"`
}

// stringMember returns payload's top-level member name when it is a
// non-empty JSON string.
func stringMember(payload []byte, name string) (string, bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(payload, &m) != nil {
		return "", false
	}
	raw, ok := m[name]
	var value string
	if !ok || !bytes.HasPrefix(bytes.TrimSpace(raw), []byte(`"`)) || json.Unmarshal(raw, &value) != nil || value == "" {
		return "", false
	}
	return value, true
}
