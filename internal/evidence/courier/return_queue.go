// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"context"
	"errors"
	"fmt"
	"time"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"
	"github.com/ori-platform/ori-gateway/internal/contracts"
)

var (
	errAuthorityArtifactOverMaximum = errors.New("evidence: authority artifact exceeds the inbound maximum")
	errInboundOverMaximum           = errors.New("evidence: inbound message exceeds its topic maximum")
	errQueuedArtifactNotCanonical   = errors.New("evidence: queued authority artifact is not canonicalisable")
	errInboundRefusedByMemberRule   = errors.New("evidence: inbound message refused under the payload member rule")
)

// DurableAuthoritySink stages exact authority artifacts in a queue separate
// from outbound evidence. Store returning nil is the durability boundary the
// delivery worker requires before retiring its outbound entry.
type DurableAuthoritySink struct {
	queue *DurableQueue
}

func OpenDurableAuthoritySink(opts QueueOptions) (*DurableAuthoritySink, error) {
	queue, err := openDurableQueue(opts)
	if err != nil {
		return nil, err
	}
	for _, id := range queue.order {
		if record := queue.entries[id]; record.Type != artifactDeliveryReceipt && record.Type != artifactEpochConfirmation && record.Type != artifactCustodyAcknowledgement {
			return nil, fmt.Errorf("evidence: authority return queue contains an outbound artifact")
		}
	}
	return &DurableAuthoritySink{queue: queue}, nil
}

func (s *DurableAuthoritySink) Store(_ context.Context, artifact AuthorityArtifact) error {
	if s == nil || s.queue == nil {
		return fmt.Errorf("evidence: authority return sink is not configured")
	}
	var kind ArtifactType
	switch artifact.Type {
	case AuthorityDeliveryReceipt:
		kind = artifactDeliveryReceipt
	case AuthorityEpochConfirmation:
		kind = artifactEpochConfirmation
	case InboundCustodyAcknowledgement:
		kind = artifactCustodyAcknowledgement
	default:
		return fmt.Errorf("evidence: unsupported authority artifact type %q", artifact.Type)
	}
	// Courier opacity: the routing device_id is read, never the declared v.
	var routing struct {
		DeviceID string `json:"device_id"`
	}
	if err := decodeRouting(artifact.Payload, &routing); err != nil || routing.DeviceID == "" || routing.DeviceID != artifact.DeviceID {
		return fmt.Errorf("evidence: authority artifact routing mismatch")
	}
	// Staging admits no artifact with no canonical form under
	// evidence-exchange/v2: a number outside its zone or an unpaired surrogate
	// escape. As for one over the maximum, the attempt is then an unrecognised
	// outcome (gateway-evidence-carriage/v1, Artifact Bytes).
	if err := requireCanonicalText(artifact.Payload); err != nil {
		return err
	}
	// Staging admits no artifact the gateway could not forward unchanged
	// without emitting an inbound message the member rule refuses: as one over
	// the maximum, the attempt is then an unrecognised outcome
	// (evidence-transport/v2).
	if err := inboundMemberRefusal(artifact); err != nil {
		return err
	}
	// Staging admits no artifact the inbound hop could not carry: one over
	// MaxAuthorityArtifactBytes canonical bytes is refused, which the delivery
	// attempt records as an unrecognised outcome (gateway-api/v2 Payload Size).
	canonical, err := canonicaljson.MarshalWire(artifact.Payload)
	if err != nil {
		return fmt.Errorf("evidence: authority artifact is not canonicalisable")
	}
	if len(canonical) > contracts.MaxAuthorityArtifactBytes {
		return errAuthorityArtifactOverMaximum
	}
	_, err = s.queue.enqueue(kind, artifact.Payload)
	return err
}

// Probe probes the return store once; see DurableQueue.Probe.
func (s *DurableAuthoritySink) Probe() error {
	if s == nil || s.queue == nil {
		return fmt.Errorf("evidence: authority return sink is not configured")
	}
	return s.queue.Probe()
}

// ProbeLoop probes the return store on the interval; see DurableQueue.Probe.
func (s *DurableAuthoritySink) ProbeLoop(ctx context.Context, interval time.Duration) error {
	if s == nil || s.queue == nil {
		return fmt.Errorf("evidence: authority return sink is not configured")
	}
	return s.queue.ProbeLoop(ctx, interval)
}

func (s *DurableAuthoritySink) Len() int {
	if s == nil || s.queue == nil {
		return 0
	}
	return s.queue.Len()
}
