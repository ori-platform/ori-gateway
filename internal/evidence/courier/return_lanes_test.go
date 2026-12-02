// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/evidence/signingclock"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
)

const (
	laneDeviceA = "site-a-edge-01"
	laneDeviceB = "site-b-edge-02"
	laneSecret  = "runtime-gateway-envelope-secret"
)

// laneRig drives a return publisher over one durable sink, as the gateway does
// across a restart: a publisher is built for a configured device set, and a
// change of that set is a new publisher over the same sink and signing clock.
type laneRig struct {
	t         *testing.T
	sink      *DurableAuthoritySink
	clock     *signingclock.Clock
	now       time.Time
	publisher *ReturnPublisher
	pubMu     sync.Mutex
	published []publishedEvidenceMessage
	seq       map[string]int
}

func newLaneRig(t *testing.T, devices ...string) *laneRig {
	t.Helper()
	r := &laneRig{t: t, now: time.UnixMilli(1787000003000), seq: map[string]int{}}
	sink, err := OpenDurableAuthoritySink(QueueOptions{
		Directory: filepath.Join(t.TempDir(), "return"), MaxItems: 100, MaxBytes: 1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	r.sink = sink
	r.clock = testAckClock(t, func() time.Time { return r.now })
	r.configure(devices...)
	return r
}

// configure replaces the publisher with one serving devices.
func (r *laneRig) configure(devices ...string) {
	r.t.Helper()
	publisher, err := NewReturnPublisher(r.sink, r.clock, func(_ context.Context, topic string, qos byte, retained bool, payload []byte) error {
		r.pubMu.Lock()
		defer r.pubMu.Unlock()
		r.published = append(r.published, publishedEvidenceMessage{topic, qos, retained, append([]byte(nil), payload...)})
		return nil
	}, laneSecret, "", func() time.Time { return r.now }, time.Second)
	if err != nil {
		r.t.Fatal(err)
	}
	publisher.SetDevices(devices)
	r.publisher = publisher
}

// stage queues the next delivery receipt for device and returns its bytes.
func (r *laneRig) stage(device string) []byte {
	r.t.Helper()
	r.seq[device]++
	artifact := validReceiptBytes(device, r.seq[device], r.seq[device])
	if err := r.sink.Store(context.Background(), AuthorityArtifact{Type: AuthorityDeliveryReceipt, DeviceID: device, Payload: artifact}); err != nil {
		r.t.Fatal(err)
	}
	return artifact
}

// stageEpochConfirmation queues device's epoch confirmation and returns its bytes.
func (r *laneRig) stageEpochConfirmation(device string) []byte {
	r.t.Helper()
	artifact := validEpochConfirmationBytes(device)
	if err := r.sink.Store(context.Background(), AuthorityArtifact{Type: AuthorityEpochConfirmation, DeviceID: device, Payload: artifact}); err != nil {
		r.t.Fatal(err)
	}
	return artifact
}

// carry advances past the retry interval and carries every lane head the
// publisher may, returning the devices and artifacts it published, in order.
func (r *laneRig) carry() map[string][]byte {
	r.t.Helper()
	r.now = r.now.Add(2 * time.Second)
	r.published = nil
	if err := r.publisher.publishHead(context.Background()); err != nil {
		r.t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, message := range r.published {
		var envelope struct {
			DeviceID string          `json:"device_id"`
			Artifact json.RawMessage `json:"artifact"`
		}
		if err := json.Unmarshal(message.payload, &envelope); err != nil {
			r.t.Fatal(err)
		}
		if _, dup := out[envelope.DeviceID]; dup {
			r.t.Fatalf("two heads carried for %s in one pass", envelope.DeviceID)
		}
		out[envelope.DeviceID] = envelope.Artifact
	}
	return out
}

// ack delivers an authenticated acknowledgement of artifact from device.
func (r *laneRig) ack(device string, kind AuthorityArtifactType, artifact []byte, outcome, reason string) error {
	r.t.Helper()
	r.now = r.now.Add(time.Second)
	digest := sha256.Sum256(canonicalBytes(r.t, artifact))
	ack := inboundAck{
		DeviceID: device, ArtifactType: string(kind), ArtifactDigest: "sha256:" + hex.EncodeToString(digest[:]),
		Outcome: outcome, Reason: reason, AcknowledgedAtMS: r.now.UnixMilli(),
	}
	auth, err := mqttauth.Sign(ack, contracts.EvidenceInboundAckMessageType, device, "", r.now.UnixMilli(), laneSecret)
	if err != nil {
		r.t.Fatal(err)
	}
	ack.Auth = &auth
	payload, err := json.Marshal(ack)
	if err != nil {
		r.t.Fatal(err)
	}
	return r.publisher.HandleAck("ori/"+device+"/evidence/inbound/ack", payload)
}

// lane lists device's queued artifacts in order.
func (r *laneRig) lane(device string) [][]byte {
	q := r.sink.queue
	q.mu.Lock()
	defer q.mu.Unlock()
	var out [][]byte
	for _, id := range q.order {
		if q.laneOf[id].Device == device {
			out = append(out, slices.Clone(q.entries[id].Payload))
		}
	}
	return out
}

func equalArtifact(t *testing.T, got, want []byte) bool {
	t.Helper()
	return slices.Equal(canonicalBytes(t, got), canonicalBytes(t, want))
}

// TestReturnPublisherUnacknowledgedHeadDoesNotDelayAnotherDevice leaves device
// A's head unacknowledged and shows device B's heads still go out and retire.
func TestReturnPublisherUnacknowledgedHeadDoesNotDelayAnotherDevice(t *testing.T) {
	r := newLaneRig(t, laneDeviceA, laneDeviceB)
	a1 := r.stage(laneDeviceA)
	r.stage(laneDeviceA)
	b1, b2 := r.stage(laneDeviceB), r.stage(laneDeviceB)

	got := r.carry()
	if !equalArtifact(t, got[laneDeviceA], a1) || !equalArtifact(t, got[laneDeviceB], b1) {
		t.Fatalf("each device's own head must go out together, got %d", len(got))
	}
	if err := r.ack(laneDeviceB, AuthorityDeliveryReceipt, b1, "applied", ""); err != nil {
		t.Fatal(err)
	}
	// A never acknowledges: its head is re-sent on the retry interval, in a
	// newly signed envelope, while B moves on.
	first := r.published
	got = r.carry()
	if !equalArtifact(t, got[laneDeviceA], a1) || !equalArtifact(t, got[laneDeviceB], b2) {
		t.Fatal("device B's next head was delayed by device A's unacknowledged head")
	}
	for _, old := range first {
		for _, now := range r.published {
			if old.topic == now.topic && string(old.payload) == string(now.payload) {
				t.Fatal("a re-sent head was not newly signed")
			}
		}
	}
	if err := r.ack(laneDeviceB, AuthorityDeliveryReceipt, b2, "applied", ""); err != nil {
		t.Fatal(err)
	}
	if len(r.lane(laneDeviceB)) != 0 || len(r.lane(laneDeviceA)) != 2 {
		t.Fatalf("lanes = A %d, B %d; want A kept whole and B drained", len(r.lane(laneDeviceA)), len(r.lane(laneDeviceB)))
	}
}

// TestReturnPublisherRefusalHoldsOnlyItsDevice refuses device A's head with a
// non-retiring reason: A is held and B keeps draining. A is released only by
// its own receiver state change.
func TestReturnPublisherRefusalHoldsOnlyItsDevice(t *testing.T) {
	r := newLaneRig(t, laneDeviceA, laneDeviceB)
	a1 := r.stage(laneDeviceA)
	b1 := r.stage(laneDeviceB)
	r.carry()
	if err := r.ack(laneDeviceA, AuthorityDeliveryReceipt, a1, "refused", "unknown_key"); err != nil {
		t.Fatal(err)
	}
	if r.publisher.heldFor(laneDeviceA) == "" || r.publisher.heldFor(laneDeviceB) != "" {
		t.Fatal("the hold must be device A's alone")
	}
	got := r.carry()
	if _, ok := got[laneDeviceA]; ok {
		t.Fatal("a held head was carried")
	}
	if !equalArtifact(t, got[laneDeviceB], b1) {
		t.Fatal("device B's head was held by device A's refusal")
	}
	// Another device's state change releases nothing.
	r.publisher.ReceiverStateChanged(laneDeviceB)
	if _, ok := r.carry()[laneDeviceA]; ok {
		t.Fatal("device B's receiver state change released device A's hold")
	}
	r.publisher.ReceiverStateChanged(laneDeviceA)
	if !equalArtifact(t, r.carry()[laneDeviceA], a1) {
		t.Fatal("device A's own receiver state change did not release its hold")
	}
}

// TestReturnPublisherKeepsPerDeviceOrder interleaves two devices' returns: each
// lane delivers in its own arrival order, and only an acknowledgement of the
// head retires; one that names a later entry retires nothing.
func TestReturnPublisherKeepsPerDeviceOrder(t *testing.T) {
	r := newLaneRig(t, laneDeviceA, laneDeviceB)
	var want = map[string][][]byte{}
	for range 3 {
		want[laneDeviceA] = append(want[laneDeviceA], r.stage(laneDeviceA))
		want[laneDeviceB] = append(want[laneDeviceB], r.stage(laneDeviceB))
	}
	for i := range 3 {
		got := r.carry()
		for _, device := range []string{laneDeviceA, laneDeviceB} {
			if !equalArtifact(t, got[device], want[device][i]) {
				t.Fatalf("%s: delivery %d is out of its own order", device, i)
			}
		}
		if i < 2 {
			if err := r.ack(laneDeviceA, AuthorityDeliveryReceipt, want[laneDeviceA][i+1], "applied", ""); err == nil {
				t.Fatal("an acknowledgement of a later entry was accepted")
			}
		}
		for _, device := range []string{laneDeviceA, laneDeviceB} {
			if err := r.ack(device, AuthorityDeliveryReceipt, want[device][i], "applied", ""); err != nil {
				t.Fatal(err)
			}
		}
	}
	if r.sink.Len() != 0 {
		t.Fatalf("%d entries remain", r.sink.Len())
	}
}

// TestARemovedDevicesReturnsAreKeptAndNeverDelayAnother restarts the gateway
// without device A while A's head is held. A's lane stays as it stood, durably,
// nothing is published from it and no acknowledgement for it is processed,
// device B keeps draining, and a restart that configures A again resumes its
// lane in order.
func TestARemovedDevicesReturnsAreKeptAndNeverDelayAnother(t *testing.T) {
	r := newLaneRig(t, laneDeviceA, laneDeviceB)
	a1, a2 := r.stage(laneDeviceA), r.stage(laneDeviceA)
	b1 := r.stage(laneDeviceB)
	r.carry()
	if err := r.ack(laneDeviceA, AuthorityDeliveryReceipt, a1, "refused", "unknown_key"); err != nil {
		t.Fatal(err)
	}

	r.configure(laneDeviceB)
	if got := r.carry(); len(got) != 1 || !equalArtifact(t, got[laneDeviceB], b1) {
		t.Fatalf("removed device's lane was published or B was delayed: %d carried", len(got))
	}
	if err := r.ack(laneDeviceA, AuthorityDeliveryReceipt, a1, "applied", ""); err == nil {
		t.Fatal("an acknowledgement for a device not served was processed")
	}
	if err := r.ack(laneDeviceB, AuthorityDeliveryReceipt, b1, "applied", ""); err != nil {
		t.Fatal(err)
	}
	// A staged for the removed device joins its paused lane, after its entries.
	a3 := r.stage(laneDeviceA)
	b2 := r.stage(laneDeviceB)
	if got := r.carry(); len(got) != 1 || !equalArtifact(t, got[laneDeviceB], b2) {
		t.Fatal("device B was delayed by the paused lane")
	}
	lane := r.lane(laneDeviceA)
	if len(lane) != 3 || !equalArtifact(t, lane[0], a1) || !equalArtifact(t, lane[1], a2) || !equalArtifact(t, lane[2], a3) {
		t.Fatal("the removed device's lane did not stay whole and in order")
	}

	r.configure(laneDeviceA, laneDeviceB)
	if got := r.carry(); !equalArtifact(t, got[laneDeviceA], a1) {
		t.Fatal("the restored device's lane did not resume from its head")
	}
	if err := r.ack(laneDeviceA, AuthorityDeliveryReceipt, a1, "applied", ""); err != nil {
		t.Fatal(err)
	}
	if got := r.carry(); !equalArtifact(t, got[laneDeviceA], a2) {
		t.Fatal("the restored device's lane did not continue in order")
	}
}

// TestAnErrorOnOneLaneDoesNotStopAnother keeps an error on one lane from
// reaching another: an unencodable head on A is reported, B still goes out.
func TestAnErrorOnOneLaneDoesNotStopAnother(t *testing.T) {
	r := newLaneRig(t, laneDeviceA, laneDeviceB)
	if _, err := r.sink.queue.enqueue(artifactDeliveryReceipt, []byte(`{"v":1,"device_id":"`+laneDeviceA+`","from_seq":1,"to_seq":1,"signature":"ed25519:authority","Key_ID":"x"}`)); err != nil {
		t.Fatal(err)
	}
	b1 := r.stage(laneDeviceB)
	r.now = r.now.Add(2 * time.Second)
	err := r.publisher.publishHead(context.Background())
	if !errors.Is(err, errInboundRefusedByMemberRule) {
		t.Fatalf("publishHead = %v, want device A's refusal reported", err)
	}
	if len(r.published) != 1 {
		t.Fatalf("%d published, want device B's head alone", len(r.published))
	}
	_ = b1
}
