// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package recordrelay is the MQTT leg of the record relay (gateway-api/v3
// Record Relay): it admits each runtime's relay batch and hands its exact
// bytes to the cloud hop, and carries each stored answer back to the
// runtime as its exact bytes. It verifies no record and judges no answer
// beyond the hop's response rule: the records are the runtime's, the
// acceptance the cloud service's, and what the runtime counts as confirmed
// is its own. It holds nothing: a batch lives in the hop's memory only while
// it is in flight, and nothing of it is written or kept across a restart.
package recordrelay

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/ori-platform/ori-gateway/internal/canonb64"
	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/logpace"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
)

// The reasons a batch is dropped, each counted in a paced log line with
// nothing of the payload.
const (
	ReasonNotVerified      = "not_verified"
	ReasonNotBase64        = "batch_not_base64"
	ReasonOverBodyBound    = "over_body_bound"
	ReasonDeviceMismatch   = "device_mismatch"
	ReasonHeldLimit        = "held_limit"
	ReasonMemberRulePrefix = "member_rule_"
)

// MaxBatchBytes is the largest decoded batch the hop carries, the hop's
// request body bound (gateway-cloud-hop/v2 Endpoint).
const MaxBatchBytes = 65536

// maxBatchB64 is the padded Base64 length of MaxBatchBytes: a longer text
// decodes to more, and is refused before it is decoded.
const maxBatchB64 = (MaxBatchBytes + 2) / 3 * 4

// PublishFunc publishes payload on topic.
type PublishFunc func(ctx context.Context, topic string, qos byte, retained bool, payload []byte) error

// SubmitFunc hands one admitted batch's exact bytes to the hop for device,
// and reports whether the hop holds it.
type SubmitFunc func(device string, batch []byte) bool

// Options configure a Relay.
type Options struct {
	// Credentials verify each batch and sign each acceptance under the
	// secret of the device its topic names.
	Credentials *mqttauth.Credentials
	Clock       *mqttauth.SigningClock
	Publish     PublishFunc
	Submit      SubmitFunc
	// QoS is the relay topics' QoS.
	QoS byte
	// Dropped counts a batch the hop could not hold, as a volume drop; nil
	// counts nothing.
	Dropped func(length int)
	Now     func() time.Time
	Logger  *slog.Logger
}

// Relay admits batches and publishes acceptances.
type Relay struct {
	opts     Options
	verifier *mqttauth.Verifier
	lines    *logpace.Pacer
	logger   *slog.Logger
}

// New builds a relay with a verifier of its own, whose replay state is each
// device's for the relay batch.
func New(opts Options) (*Relay, error) {
	if opts.Credentials == nil || opts.Clock == nil || opts.Publish == nil || opts.Submit == nil {
		return nil, errors.New("recordrelay: requires the device credentials, the signing clock, a publisher and the hop")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	verifier, err := mqttauth.NewVerifier(mqttauth.Config{Credentials: opts.Credentials, Now: opts.Now, Logger: opts.Logger})
	if err != nil {
		return nil, fmt.Errorf("recordrelay: verifier: %w", err)
	}
	return &Relay{
		opts: opts, verifier: verifier, logger: opts.Logger,
		lines: logpace.New(opts.Logger, "record relay log lines dropped behind a logger that blocked"),
	}, nil
}

// HandleBatch admits one message on a device's relay batch topic, which the
// broker wrapper has admitted by length, volume and the Payload Member Rule
// (step 1), and hands the batch to the hop. In this order it verifies the
// envelope under the topic device's secret with the payload's device_id the
// topic's (step 2), decodes batch_b64 and admits the decoded bytes under
// the rule (step 3), and checks the batch's device_id is the topic's (step
// 4). A batch that fails any step, or that the hop cannot hold, is dropped,
// counted with its reason, and neither answered nor forwarded. Only a batch
// the hop holds records the envelope's replay key, so a dropped one adds no
// state.
func (r *Relay) HandleBatch(topic string, payload []byte) {
	device, err := contracts.DeviceIDFromRelayBatchTopic(topic)
	if err != nil {
		return
	}
	reason := ""
	err = r.verifier.VerifyJSONThenDecide(payload, contracts.RelayBatchMessageType, device, "", func(unsigned map[string]any) (bool, error) {
		reason = admitBatch(device, unsigned, r.opts.Submit)
		return reason == "", nil
	})
	if err != nil && reason == "" {
		reason = ReasonNotVerified
	}
	if reason == "" {
		return
	}
	if reason == ReasonHeldLimit && r.opts.Dropped != nil {
		r.opts.Dropped(len(payload))
	}
	r.lines.Log(slog.LevelWarn, "record relay: batch dropped",
		[]slog.Attr{slog.String("device_id", device), slog.String("reason", reason)})
}

// admitBatch applies steps 3 and 4 to a verified payload and submits the
// batch, returning the reason it is dropped, or "" when the hop holds it.
func admitBatch(device string, unsigned map[string]any, submit SubmitFunc) string {
	text, ok := unsigned["batch_b64"].(string)
	if !ok {
		return ReasonNotBase64
	}
	if len(text) > maxBatchB64 {
		return ReasonOverBodyBound
	}
	batch, ok := canonb64.Std(text)
	if !ok {
		return ReasonNotBase64
	}
	if len(batch) > MaxBatchBytes {
		return ReasonOverBodyBound
	}
	var refused *contracts.MemberRuleError
	if err := contracts.AdmitRelayBatch(batch); errors.As(err, &refused) {
		return ReasonMemberRulePrefix + refused.Reason
	} else if err != nil {
		return ReasonMemberRulePrefix + contracts.ReasonMalformedJSON
	}
	if owner, ok := contracts.RelayBatchDevice(batch); !ok || owner != device {
		return ReasonDeviceMismatch
	}
	if !submit(device, batch) {
		return ReasonHeldLimit
	}
	return ""
}

// acceptance is the Relay Acceptance payload.
type acceptance struct {
	AnswerB64 string                   `json:"answer_b64"`
	Auth      *contracts.HeartbeatAuth `json:"auth,omitempty"`
	DeviceID  string                   `json:"device_id"`
}

// PublishAnswer carries answer, the exact bytes of a stored record_relay
// answer for device, to the device's acceptance topic, signed at the shared
// signing clock's next value under the device's current secret. A publish
// that fails is logged and dropped: the runtime sends the records again.
func (r *Relay) PublishAnswer(ctx context.Context, device string, answer []byte) {
	encoded, err := r.encode(device, answer)
	if err != nil {
		r.logger.Warn("record relay: the acceptance was not signed", "device_id", device)
		return
	}
	topic, err := contracts.RelayAcceptanceTopic(device)
	if err != nil {
		return
	}
	if err := r.opts.Publish(ctx, topic, r.opts.QoS, false, encoded); err != nil {
		r.lines.Log(slog.LevelWarn, "record relay: the acceptance was not published",
			[]slog.Attr{slog.String("device_id", device)})
	}
}

func (r *Relay) encode(device string, answer []byte) ([]byte, error) {
	signedAt, err := r.opts.Clock.Next()
	if err != nil {
		return nil, err
	}
	return encodeAcceptance(device, answer, signedAt, r.opts.Credentials)
}

func encodeAcceptance(device string, answer []byte, signedAt int64, creds *mqttauth.Credentials) ([]byte, error) {
	payload := acceptance{AnswerB64: base64.StdEncoding.EncodeToString(answer), DeviceID: device}
	auth, err := creds.Sign(payload, contracts.RelayAcceptanceMessageType, device, "", signedAt)
	if err != nil {
		return nil, err
	}
	payload.Auth = &auth
	return json.Marshal(payload)
}
