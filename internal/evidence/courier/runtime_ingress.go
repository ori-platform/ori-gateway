// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ori-platform/ori-gateway/internal/canonb64"
	"github.com/ori-platform/ori-gateway/internal/evidence/faults"
	"github.com/ori-platform/ori-gateway/internal/evidence/signingclock"
	"io"
	"time"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
)

type EvidencePublishFunc func(context.Context, string, byte, bool, []byte) error

type RuntimeIngress struct {
	courier        *Courier
	returns        *DurableAuthoritySink
	publish        EvidencePublishFunc
	envelopeSecret string
	now            func() time.Time
	signingClock   *signingclock.Clock
	notify         func()
	handoff        func(deviceID string, kind HandoffKind)
	faults         *faults.Recorder
}

// The two forms of admission a fault is tracked for (gateway-evidence-carriage/v1):
// durable outbound queueing, and for a delivery envelope, durable staging of its
// required custody return. Each clears only when a later admission of the same
// form completes; a store probe clears neither.
const (
	admissionQueueSource   = "admission.queue"
	admissionCustodySource = "admission.custody"
)

// SetFaultRecorder names where admission failures are recorded: raised when
// evidence the courier must retain could not be admitted, cleared when an
// admission next completes.
func (h *RuntimeIngress) SetFaultRecorder(faults *faults.Recorder) {
	h.faults = faults
}

// NewRuntimeIngress builds the runtime-facing side of the courier. Custody
// acknowledgements it issues are queued in returns, the same durable queue the
// authority's artifacts travel back through, so the runtime's acknowledgement
// retires them and a lost one is redelivered rather than reissued.
func NewRuntimeIngress(courier *Courier, returns *DurableAuthoritySink, signingClock *signingclock.Clock, publish EvidencePublishFunc, envelopeSecret string, now func() time.Time) (*RuntimeIngress, error) {
	if courier == nil || returns == nil || signingClock == nil || publish == nil {
		return nil, fmt.Errorf("evidence: runtime ingress requires courier, return queue, signing clock and publisher")
	}
	if envelopeSecret == "" {
		return nil, fmt.Errorf("evidence: runtime ingress requires the MQTT envelope secret")
	}
	if now == nil {
		now = time.Now
	}
	return &RuntimeIngress{courier: courier, returns: returns, signingClock: signingClock, publish: publish, envelopeSecret: envelopeSecret, now: now}, nil
}

// SetReturnNotifier names what to wake once a custody acknowledgement is queued.
func (h *RuntimeIngress) SetReturnNotifier(notify func()) {
	h.notify = notify
}

// HandoffKind is what made a handoff for a device (evidence-transport/v2).
type HandoffKind int

const (
	// HandoffAdmitted is a newly admitted outbound artifact.
	HandoffAdmitted HandoffKind = iota + 1
	// HandoffQueueFull is an authenticated admission refused queue_full. It
	// admits no bytes, so it hands off no artifact.
	HandoffQueueFull
)

// SetHandoff names what to call on a handoff for deviceID: as soon as an
// artifact is held as a new entry (committed, or landed with its directory
// sync failed), whatever later step fails, and
// when an authenticated admission is refused queue_full. A carriage refused
// for anything else, with or without an acknowledgement, is not a handoff, and
// neither is a carriage of bytes already queued.
func (h *RuntimeIngress) SetHandoff(handoff func(deviceID string, kind HandoffKind)) {
	h.handoff = handoff
}

// laneWaker is the part of the delivery worker a handoff wakes.
type laneWaker interface {
	NotifyDevice(deviceID string)
}

// Handoff is what a handoff for deviceID does. Every handoff wakes both of
// that device's lanes only, which retries their handoff-only refusals and
// never touches another device's (evidence-transport/v2). A newly admitted
// artifact is also a receiver state change for that device: it can repair the
// device's receiver-state refusals such as unknown_sequence, and commonly
// follows a runtime release that installs an authority key or version, so its
// retained authority output is retried on that event, never on a fixed short
// loop, and never another device's (gateway-evidence-carriage/v1). A
// queue_full refusal hands off no artifact and releases no hold.
func Handoff(lanes laneWaker, returns *ReturnPublisher) func(deviceID string, kind HandoffKind) {
	return func(deviceID string, kind HandoffKind) {
		lanes.NotifyDevice(deviceID)
		if kind == HandoffAdmitted {
			returns.ReceiverStateChanged(deviceID)
		}
	}
}

func (h *RuntimeIngress) Handle(ctx context.Context, topic string, payload []byte) error {
	deviceID, err := contracts.DeviceIDFromEvidenceOutboundTopic(topic)
	if err != nil {
		return err
	}
	// A topic whose device is not configured is rejected before anything
	// else: no admission, no custody and no acknowledgement of any outcome.
	if !h.courier.queue.Configured(deviceID) {
		_ = h.courier.queue.NoteUnconfiguredDevice(deviceID)
		return faults.ErrUnconfiguredDevice
	}
	var carriage outboundCarriage
	if err := refuseAmbiguousMembers(payload, &carriage); err != nil {
		return fmt.Errorf("evidence: malformed outbound carriage")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&carriage); err != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return fmt.Errorf("evidence: malformed outbound carriage")
	}
	artifactBytes, ok := canonb64.Std(carriage.ArtifactB64)
	if !ok || len(artifactBytes) == 0 {
		return fmt.Errorf("evidence: malformed outbound artifact bytes")
	}
	if carriage.DeviceID != deviceID {
		return h.publishOutboundAck(ctx, deviceID, carriage.ArtifactType, artifactBytes, "refused", "binding_mismatch", h.now().UnixMilli())
	}
	var artifactRouting struct {
		DeviceID string `json:"device_id"`
	}
	if err := decodeRouting(artifactBytes, &artifactRouting); err != nil || artifactRouting.DeviceID == "" {
		return h.publishOutboundAck(ctx, deviceID, carriage.ArtifactType, artifactBytes, "refused", "malformed", h.now().UnixMilli())
	}
	if artifactRouting.DeviceID != deviceID {
		return h.publishOutboundAck(ctx, deviceID, carriage.ArtifactType, artifactBytes, "refused", "binding_mismatch", h.now().UnixMilli())
	}
	kind := ArtifactType(carriage.ArtifactType)
	if err := validateArtifactRoutingFields(kind, artifactBytes, h.courier.queue.RoutingDeviceID); err != nil {
		return h.publishOutboundAck(ctx, deviceID, carriage.ArtifactType, artifactBytes, "refused", "malformed", h.now().UnixMilli())
	}
	admission, err := h.courier.Admit(kind, artifactBytes)
	if admission.New {
		// Held as a new entry, committed or landed unsynced: the handoff is
		// not lost to a later failure, since the runtime's retry finds the
		// bytes already held.
		h.handedOff(deviceID, HandoffAdmitted)
	}
	if err != nil {
		if errors.Is(err, faults.ErrUnconfiguredDevice) {
			// The artifact names an unconfigured device; refused before
			// admission, with no acknowledgement.
			_ = h.courier.queue.NoteUnconfiguredDevice(deviceID)
			return err
		}
		if errors.Is(err, ErrStoppedCustodyFull) {
			// A stop covers it and stopped custody is at its bound: it
			// receives no custody and neither acknowledgement, the runtime
			// keeps its bytes, and nothing is evicted
			// (gateway-evidence-carriage/v1). Not admission_failed: the
			// courier refused it by a defined bound.
			return err
		}
		if errors.Is(err, ErrQueueFull) {
			// A defined, retriable refusal of a full share, not a failure,
			// and a handoff for the device's lanes, signalled once the
			// refusal acknowledgement is published
			// (gateway-evidence-carriage/v1, Outbound Evidence Carriage).
			if err := h.publishOutboundAck(ctx, deviceID, carriage.ArtifactType, artifactBytes, "refused", "queue_full", h.now().UnixMilli()); err != nil {
				return err
			}
			h.handedOff(deviceID, HandoffQueueFull)
			return nil
		}
		if errors.Is(err, errCustodyConstruction) {
			// Queued durably, but the envelope's custody return could not be
			// built: the custody form failed, the queueing form completed.
			h.faults.Note(faults.AdmissionFailed, admissionQueueSource, nil)
			h.faults.Note(faults.AdmissionFailed, admissionCustodySource, err)
			return err
		}
		h.faults.Note(faults.AdmissionFailed, admissionQueueSource, err)
		return err
	}
	// Durable outbound queueing completed, into active or stopped custody.
	h.faults.Note(faults.AdmissionFailed, admissionQueueSource, nil)
	if admission.New {
		// A newly admitted artifact is a handoff, and only a handoff clears
		// device_unconfigured; bytes already held, offered again, are not
		// one (gateway-evidence-carriage/v1, Site Health).
		h.courier.queue.NoteAdmittedDevice(deviceID)
	}
	if admission.Custody != nil {
		// A delivery envelope's custody acknowledgement is staged durably
		// before queued is published, so queued never leads the runtime to
		// expect proof of custody that is not yet durable
		// (gateway-evidence-carriage/v1, Outbound Evidence Carriage).
		// Canonical bytes, because the runtime acknowledges by a digest over
		// the artifact's canonical form and the queue retires by the bytes it
		// holds.
		artifact, err := mqttauth.CanonicalJSONWithoutAuth(admission.Custody)
		if err != nil {
			h.faults.Note(faults.AdmissionFailed, admissionCustodySource, err)
			return fmt.Errorf("evidence: encode custody artifact: %w", err)
		}
		if err := h.returns.Store(ctx, AuthorityArtifact{
			Type: InboundCustodyAcknowledgement, DeviceID: deviceID, Payload: artifact,
		}); err != nil {
			h.faults.Note(faults.AdmissionFailed, admissionCustodySource, err)
			return fmt.Errorf("evidence: queue custody acknowledgement: %w", err)
		}
		h.faults.Note(faults.AdmissionFailed, admissionCustodySource, nil)
		if h.notify != nil {
			h.notify()
		}
	}
	// What follows, publishing the acknowledgement, is not admission, and its
	// failure is not admission_failed: the runtime republishes and the
	// idempotent queue recovers the same entry.
	return h.publishOutboundAck(ctx, deviceID, carriage.ArtifactType, artifactBytes, "queued", "", admission.Queued.EnqueuedAtMS)
}

func (h *RuntimeIngress) handedOff(deviceID string, kind HandoffKind) {
	if h.handoff != nil {
		h.handoff(deviceID, kind)
	}
}

func (h *RuntimeIngress) publishOutboundAck(ctx context.Context, deviceID, artifactType string, artifactBytes []byte, outcome, reason string, acknowledgedAtMS int64) error {
	digest := sha256.Sum256(artifactBytes)
	ack := outboundAck{
		DeviceID:         deviceID,
		ArtifactType:     artifactType,
		ArtifactDigest:   "sha256:" + hex.EncodeToString(digest[:]),
		Outcome:          outcome,
		Reason:           reason,
		AcknowledgedAtMS: acknowledgedAtMS,
	}
	// acknowledged_at_ms is the queue decision and repeats on re-admission;
	// signed_at_ms comes from the durable clock so it never repeats, even
	// across a restart under an unchanged or regressed system clock.
	signedAt, err := h.signingClock.Next()
	if err != nil {
		return err
	}
	encodedAck, err := encodeOutboundAck(ack, signedAt, h.envelopeSecret)
	if err != nil {
		return err
	}
	ackTopic, err := contracts.EvidenceOutboundAckTopic(deviceID)
	if err != nil {
		return err
	}
	if err := h.publish(ctx, ackTopic, 1, false, encodedAck); err != nil {
		return fmt.Errorf("evidence: publish outbound acknowledgement: %w", err)
	}
	return nil
}

// outboundCarriage is the outbound evidence payload a runtime publishes.
type outboundCarriage struct {
	DeviceID     string `json:"device_id"`
	ArtifactType string `json:"artifact_type"`
	ArtifactB64  string `json:"artifact_b64"`
}

// encodeOutboundAck signs and encodes an outbound acknowledgement.
func encodeOutboundAck(ack outboundAck, signedAt int64, secret string) ([]byte, error) {
	auth, err := mqttauth.Sign(ack, contracts.EvidenceOutboundAckMessageType, ack.DeviceID, "", signedAt, secret)
	if err != nil {
		return nil, fmt.Errorf("evidence: sign outbound acknowledgement: %w", err)
	}
	ack.Auth = &auth
	encoded, err := json.Marshal(ack)
	if err != nil {
		return nil, fmt.Errorf("evidence: encode outbound acknowledgement: %w", err)
	}
	return encoded, nil
}

type outboundAck struct {
	DeviceID         string                   `json:"device_id"`
	ArtifactType     string                   `json:"artifact_type"`
	ArtifactDigest   string                   `json:"artifact_digest"`
	Outcome          string                   `json:"outcome"`
	Reason           string                   `json:"reason"`
	AcknowledgedAtMS int64                    `json:"acknowledged_at_ms"`
	Auth             *contracts.HeartbeatAuth `json:"auth,omitempty"`
}

type inboundEnvelope struct {
	DeviceID     string                   `json:"device_id"`
	ArtifactType string                   `json:"artifact_type"`
	Artifact     json.RawMessage          `json:"artifact"`
	Auth         *contracts.HeartbeatAuth `json:"auth,omitempty"`
}
