// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"
	"github.com/ori-platform/ori-gateway/internal/contracts"
)

var (
	errAuthorityArtifactOverMaximum = errors.New("evidence: authority artifact exceeds the inbound maximum")
	errInboundOverMaximum           = errors.New("evidence: inbound message exceeds its topic maximum")
	errQueuedArtifactNotCanonical   = errors.New("evidence: queued authority artifact is not canonicalisable")
	errInboundRefusedByMemberRule   = errors.New("evidence: inbound message refused under the payload member rule")
	// errDispositionNotCarried is an evidence disposition for a device that
	// does not declare gateway-evidence-carriage/v1. It never enters that
	// device's return lane (gateway-evidence-carriage/v1, Return order is per
	// device), and nothing here keeps it outside every lane, so it is not
	// staged: the response carrying it is an unrecognised outcome, retained
	// and backed off, and nothing is discarded.
	errDispositionNotCarried = errors.New("evidence: evidence disposition for a device that does not declare gateway-evidence-carriage/v1")
)

// DurableAuthoritySink stages exact authority artifacts in a queue separate
// from outbound evidence. Store returning nil is the durability boundary the
// delivery worker requires before retiring its outbound entry. The devices
// its QueueOptions.VersionedDevices name are those that declare
// gateway-evidence-carriage/v1, the only ones it stages an evidence
// disposition for.
type DurableAuthoritySink struct {
	queue  *DurableQueue
	staged *stagedLedger
	// stageMu makes an authority artifact's ledger check, enqueue and record
	// one step, and orders the record made before its retirement
	// (ensureStaged) against it, so a copy staged on one lane, or recorded
	// for retirement, cannot be retired and then queued again by the same
	// artifact arriving on another.
	stageMu sync.Mutex
}

func OpenDurableAuthoritySink(opts QueueOptions) (*DurableAuthoritySink, error) {
	queue, err := openDurableQueue(opts, true)
	if err != nil {
		return nil, err
	}
	for _, id := range queue.order {
		if record := queue.entries[id]; record.Type != artifactDeliveryReceipt && record.Type != artifactEpochConfirmation &&
			record.Type != artifactCustodyAcknowledgement && record.Type != artifactEvidenceDisposition {
			return nil, fmt.Errorf("evidence: authority return queue contains an outbound artifact")
		}
	}
	staged, err := openStagedLedger(queue.dir)
	if err != nil {
		return nil, err
	}
	// Every queued authority artifact is staged. One whose ledger record a
	// crash lost, between its durable enqueue and its record, is recorded
	// before anything is forwarded, so its retirement cannot erase it.
	for _, id := range queue.order {
		record := queue.entries[id]
		kind, ok := stagedKind(record.Type)
		if !ok {
			continue
		}
		if err := staged.record(recordDevice(record.Payload), newStagedKey(kind, record.Payload)); err != nil {
			return nil, err
		}
	}
	return &DurableAuthoritySink{queue: queue, staged: staged}, nil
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
	case AuthorityEvidenceDisposition:
		kind = artifactEvidenceDisposition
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
	// Staging is idempotent by digest for the life of the identity
	// (evidence-transport/v2): an authority artifact already staged, even one
	// since retired on the runtime's acknowledgement, is neither queued nor
	// forwarded again, and its repetition is never a staging failure, so it is
	// looked up before any check below. An artifact is queued before it is
	// recorded, so one whose record fails stays queued: the next open records
	// it, and it is recorded before it is retired (ensureStaged).
	staged, ledgered := stagedKind(kind)
	var key stagedKey
	if ledgered {
		s.stageMu.Lock()
		defer s.stageMu.Unlock()
		key = newStagedKey(staged, artifact.Payload)
		if s.staged.has(artifact.DeviceID, key) {
			return nil
		}
	}
	if kind == artifactEvidenceDisposition && !s.queue.versioned[artifact.DeviceID] {
		return errDispositionNotCarried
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
	if _, err = s.queue.enqueue(kind, artifact.Payload); err != nil {
		return err
	}
	if !ledgered {
		return nil
	}
	err = s.staged.record(artifact.DeviceID, key)
	s.queue.noteStore(err)
	return err
}

// ensureStaged records queued in its device's ledger, if its type is one the
// ledger keeps, before the return queue retires it, so a record that failed
// when it was staged cannot let it be staged again once retired.
func (s *DurableAuthoritySink) ensureStaged(queued QueuedArtifact) error {
	kind, ok := stagedKind(queued.Type)
	if !ok {
		return nil
	}
	// Under stageMu, as Store's lookup, enqueue and record are: a Store of the
	// same bytes that has already looked the ledger up finishes its enqueue
	// before this record, so it finds the entry still queued and queues
	// nothing; any later Store finds the record.
	s.stageMu.Lock()
	defer s.stageMu.Unlock()
	err := s.staged.record(recordDevice(queued.Payload), newStagedKey(kind, queued.Payload))
	s.queue.noteStore(err)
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
