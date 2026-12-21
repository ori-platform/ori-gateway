// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/evidence/custody"
	"github.com/ori-platform/ori-gateway/internal/evidence/signingclock"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
)

// checkpointSequenceCount is the number of checkpoint_sequences the vendored
// handoff-order corpus carries. A corpus that gains or loses one fails here
// until the new set is read.
const checkpointSequenceCount = 13

type checkpointStep struct {
	Event         string  `json:"event"`
	Kind          string  `json:"kind"`
	ID            string  `json:"id"`
	Epoch         string  `json:"epoch"`
	Reason        string  `json:"reason"`
	Custody       string  `json:"custody"`
	Recorded      optBool `json:"recorded"`
	Durable       optBool `json:"durable"`
	Authenticated optBool `json:"authenticated"`
	Expect        struct {
		HandedOff        expectList `json:"handed_off"`
		GatewayOrder     expectList `json:"gateway_order"`
		LocalWaiting     expectList `json:"local_waiting"`
		LocalStopped     expectList `json:"local_stopped"`
		DeliveryFailures expectList `json:"delivery_failures"`
		MovedCustody     expectList `json:"moved_custody"`
	} `json:"expect"`
}

// expectList is one expectation of a step. An absent member is not asserted;
// a null one is refused at decode, so it can never pass as unasserted. It is
// not a pointer: the decoder sets a pointer to nil on null without calling
// UnmarshalJSON, and calls it for a value.
type expectList struct {
	present bool
	ids     []string
}

// optBool is a step's optional flag: absent is told apart from false, and a
// null one is refused at decode, as for expectList.
type optBool struct {
	present bool
	value   bool
}

func (b *optBool) UnmarshalJSON(raw []byte) error {
	if string(raw) == "null" {
		return fmt.Errorf("a step flag is null")
	}
	b.present = true
	return json.Unmarshal(raw, &b.value)
}

func (l *expectList) UnmarshalJSON(raw []byte) error {
	if string(raw) == "null" {
		return fmt.Errorf("an expectation is null")
	}
	l.present = true
	return json.Unmarshal(raw, &l.ids)
}

type checkpointSequence struct {
	Name  string           `json:"name"`
	Steps []checkpointStep `json:"steps"`
}

// Artifact states of the sequences' runtime. Only these survive a runtime
// restart; a handoff in flight does not.
const (
	rtOpen    = "open"
	rtAcked   = "acked"
	rtFailed  = "failed"
	rtMoved   = "moved"
	rtStopped = "stopped"
)

type rtArtifact struct {
	id, kind, epoch, state string
	payload                []byte
	offered                bool
}

// sentAck is the gateway's reply to one handoff, as the runtime received it
// off the wire, with the bytes that handoff carried.
type sentAck struct {
	raw  []byte
	sent []byte
}

const (
	seqDevice    = "site-a-edge-01"
	seqOther     = "site-b-edge-02"
	seqSecret    = "runtime-gateway-envelope-secret"
	seqMaxItems  = 6
	seqNow       = 1787000000950
	seqDefaultEp = "sha256:7f1b65b8b24f69807441d80c8901207cf22657a9630b12901418a99efbd36f0a"
)

// seqEpoch is the epoch id a sequence's epoch name stands for.
func seqEpoch(name string) string {
	if name == "" {
		return seqDefaultEp
	}
	sum := sha256.Sum256([]byte("epoch-" + name))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// seqReplay is one sequence: a runtime that hands artifacts to the gateway
// over the evidence outbound topic, and the real gateway side, a durable
// queue behind the runtime ingress that answers each handoff with a signed
// acknowledgement.
//
// The runtime is the corpus's own account of it: it hands off every unsent
// envelope and the first checkpoint no outcome has settled, retries what is
// unacknowledged, and settles a checkpoint only on an acknowledgement or
// refusal it verified. The gateway side is not modelled: its queue, its
// admission, its refusals and its signed acknowledgements are the courier's.
type seqReplay struct {
	t       *testing.T
	dir     string
	q       *DurableQueue
	ingress *RuntimeIngress
	sink    *DurableAuthoritySink
	clock   *signingclock.Clock
	signer  *custody.Signer
	now     time.Time
	ids     map[string]string // queue record -> vector id

	verifier  *mqttauth.Verifier
	published [][]byte
	acks      map[string]sentAck

	produced []*rtArtifact
	failures []string
	moved    []string
	envSeq   int
	fillers  int
}

func newSeqReplay(t *testing.T) *seqReplay {
	t.Helper()
	r := &seqReplay{
		t: t, dir: filepath.Join(t.TempDir(), "queue"), now: time.UnixMilli(seqNow),
		ids: map[string]string{}, acks: map[string]sentAck{},
	}
	var err error
	if r.signer, err = custody.NewSigner("published-test-custody-secret-with-enough-entropy-0123456789"); err != nil {
		t.Fatal(err)
	}
	if r.sink = testReturnSink(t, r.now); r.sink == nil {
		t.Fatal("no return sink")
	}
	if r.clock = testAckClock(t, func() time.Time { return r.now }); r.clock == nil {
		t.Fatal("no signing clock")
	}
	r.verifier, err = mqttauth.NewVerifier(mqttauth.Config{Credentials: envCreds(t, seqSecret, ""), Now: func() time.Time { return r.now }})
	if err != nil {
		t.Fatal(err)
	}
	r.openGateway()
	return r
}

// openGateway opens the gateway's queue and ingress over the sequence's
// directory: the first start, and every gateway_restart.
func (r *seqReplay) openGateway() {
	r.t.Helper()
	q, err := OpenDurableQueue(QueueOptions{Directory: r.dir, MaxItems: seqMaxItems, MaxBytes: 1 << 20})
	if err != nil {
		r.t.Fatalf("open the gateway queue: %v", err)
	}
	courier, err := NewCourier(q, r.signer)
	if err != nil {
		r.t.Fatal(err)
	}
	ingress, err := NewRuntimeIngress(courier, r.sink, r.clock, func(_ context.Context, _ string, _ byte, _ bool, payload []byte) error {
		r.published = append(r.published, bytes.Clone(payload))
		return nil
	}, envCreds(r.t, seqSecret, ""), func() time.Time { return r.now })
	if err != nil {
		r.t.Fatal(err)
	}
	r.q, r.ingress = q, ingress
}

func (r *seqReplay) find(id string) *rtArtifact {
	for _, a := range r.produced {
		if a.id == id {
			return a
		}
	}
	r.t.Fatalf("the sequence names %q before producing it", id)
	return nil
}

func (r *seqReplay) produce(step checkpointStep) {
	r.t.Helper()
	a := &rtArtifact{id: step.ID, kind: step.Kind, epoch: step.Epoch, state: rtOpen}
	epoch := seqEpoch(step.Epoch)
	switch step.Kind {
	case "checkpoint":
		a.payload = fmt.Appendf(nil, `{"v":1,"device_id":%q,"anchor_epoch_id":%q,"id":%q}`, seqDevice, epoch, step.ID)
	case "envelope":
		r.envSeq++
		a.payload = fmt.Appendf(nil, `{"v":1,"device_id":%q,"anchor_epoch_id":%q,"local_seq":%d,"id":%q}`, seqDevice, epoch, r.envSeq, step.ID)
	default:
		r.t.Fatalf("produce: unknown kind %q", step.Kind)
	}
	for _, other := range r.produced {
		if other.id == a.id {
			r.t.Fatalf("produce: %q twice", a.id)
		}
	}
	// An artifact sealed into a scope a stop already covers is never offered.
	for _, other := range r.produced {
		if other.state == rtStopped && other.epoch == a.epoch {
			a.state = rtStopped
		}
	}
	r.produced = append(r.produced, a)
}

func (a *rtArtifact) artifactType() ArtifactType {
	if a.kind == "envelope" {
		return ArtifactDeliveryEnvelope
	}
	return ArtifactCheckpoint
}

// eligible is what a drain hands off, in sealing order: every open envelope
// and the first open checkpoint, which is every later checkpoint's
// predecessor.
func (r *seqReplay) eligible() []*rtArtifact {
	var out []*rtArtifact
	checkpoint := false
	for _, a := range r.produced {
		if a.state != rtOpen {
			continue
		}
		if a.kind == "checkpoint" {
			if checkpoint {
				continue
			}
			checkpoint = true
		}
		out = append(out, a)
	}
	return out
}

// handoff publishes one artifact to the gateway's outbound topic and returns
// the acknowledgement the gateway answered with. A refusal the sequence names
// is brought about at the wire: a queue holding no room, bytes with no device,
// or a carriage bound to another device.
func (r *seqReplay) handoff(a *rtArtifact, refuse string) {
	r.t.Helper()
	sent, carriageDevice := a.payload, seqDevice
	switch refuse {
	case "":
	case "queue_full":
		for r.activeItems() < seqMaxItems {
			r.fillers++
			filler := fmt.Appendf(nil, `{"v":1,"device_id":%q,"anchor_epoch_id":%q,"id":"filler-%d"}`, seqOther, seqDefaultEp, r.fillers)
			if _, err := r.q.Enqueue(ArtifactCheckpoint, filler); err != nil {
				r.t.Fatalf("fill the queue: %v", err)
			}
		}
	case "malformed":
		sent = fmt.Appendf(nil, `{"v":1,"id":%q}`, a.id)
	case "binding_mismatch":
		carriageDevice = seqOther
	default:
		r.t.Fatalf("no wire fault brings about the refusal %q", refuse)
	}
	carriage, err := json.Marshal(map[string]any{
		"device_id": carriageDevice, "artifact_type": string(a.artifactType()),
		"artifact_b64": base64.StdEncoding.EncodeToString(sent),
	})
	if err != nil {
		r.t.Fatal(err)
	}
	before := len(r.published)
	if err := r.ingress.Handle(context.Background(), "ori/"+seqDevice+"/evidence/outbound", carriage); err != nil {
		r.t.Fatalf("hand off %s: %v", a.id, err)
	}
	if len(r.published) != before+1 {
		r.t.Fatalf("hand off %s: %d acknowledgements published, want 1", a.id, len(r.published)-before)
	}
	r.acks[a.id] = sentAck{raw: r.published[before], sent: sent}
	a.offered = true
	if refuse == "queue_full" {
		r.dropFillers()
	}
}

func (r *seqReplay) activeItems() int {
	r.q.mu.Lock()
	defer r.q.mu.Unlock()
	return r.q.activeItems
}

func (r *seqReplay) dropFillers() {
	r.t.Helper()
	for _, id := range r.queueIDs() {
		if strings.HasPrefix(id.vector, "filler-") {
			if err := r.q.Remove(id.record); err != nil {
				r.t.Fatalf("drop a filler: %v", err)
			}
		}
	}
}

type queuedID struct{ record, vector string }

// queueIDs is the gateway's queue in order, active and stopped entries both.
func (r *seqReplay) queueIDs() []queuedID {
	r.q.mu.Lock()
	defer r.q.mu.Unlock()
	var out []queuedID
	for _, record := range r.q.order {
		var body struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(recordArtifact(r.q.entries[record]).Payload, &body); err != nil {
			r.t.Fatal(err)
		}
		out = append(out, queuedID{record: record, vector: body.ID})
	}
	return out
}

// gatewayOrder is the gateway's admitted order, as vector ids.
func (r *seqReplay) gatewayOrder() []string {
	out := []string{}
	for _, id := range r.queueIDs() {
		if !strings.HasPrefix(id.vector, "filler-") {
			out = append(out, id.vector)
		}
	}
	return out
}

func (r *seqReplay) recordOf(vector string) string {
	for _, id := range r.queueIDs() {
		if id.vector == vector {
			return id.record
		}
	}
	return ""
}

// verified reports whether the runtime accepts the acknowledgement: the
// signature, the freshness and the replay floor of an outbound ack, and its
// binding to the bytes that handoff carried. It returns the decoded ack.
func (r *seqReplay) verified(ack sentAck) (outboundAck, bool) {
	r.t.Helper()
	var decoded outboundAck
	if err := json.Unmarshal(ack.raw, &decoded); err != nil {
		r.t.Fatalf("decode acknowledgement: %v", err)
	}
	if _, err := r.verifier.VerifyJSON(ack.raw, contracts.EvidenceOutboundAckMessageType, seqDevice, ""); err != nil {
		return decoded, false
	}
	digest := sha256.Sum256(ack.sent)
	if decoded.ArtifactDigest != "sha256:"+hex.EncodeToString(digest[:]) || decoded.DeviceID != seqDevice {
		r.t.Fatalf("an authenticated acknowledgement is bound to other bytes: %+v", decoded)
	}
	return decoded, true
}

// forged is ack with a body member changed after signing.
func (r *seqReplay) forged(ack sentAck) sentAck {
	r.t.Helper()
	var decoded outboundAck
	if err := json.Unmarshal(ack.raw, &decoded); err != nil {
		r.t.Fatal(err)
	}
	decoded.AcknowledgedAtMS++
	raw, err := json.Marshal(decoded)
	if err != nil {
		r.t.Fatal(err)
	}
	return sentAck{raw: raw, sent: ack.sent}
}

// authenticated reads an absent flag as authentic, as the corpus omits it for
// an authentic step.
func authenticated(step checkpointStep) bool {
	return !step.Authenticated.present || step.Authenticated.value
}

func ids(list []*rtArtifact, keep func(*rtArtifact) bool) []string {
	out := []string{}
	for _, a := range list {
		if keep(a) {
			out = append(out, a.id)
		}
	}
	return out
}

func (r *seqReplay) waiting() []string {
	admitted := r.gatewayOrder()
	return ids(r.produced, func(a *rtArtifact) bool {
		return a.kind == "checkpoint" && a.state == rtOpen && !a.offered && !slices.Contains(admitted, a.id)
	})
}

func (r *seqReplay) run(seq checkpointSequence) {
	r.t.Helper()
	for i, step := range seq.Steps {
		where := fmt.Sprintf("step %d (%s)", i, step.Event)
		var handedOff []string
		switch step.Event {
		case "produce":
			r.produce(step)
		case "drain":
			// A refusal the sequence reports before the next drain is the
			// gateway's answer to this drain's handoff of that artifact.
			refusals := map[string]string{}
			for _, later := range seq.Steps[i+1:] {
				if later.Event == "drain" {
					break
				}
				if later.Event == "gateway_refused" {
					refusals[later.ID] = later.Reason
				}
			}
			for _, a := range r.eligible() {
				before := r.gatewayOrder()
				r.handoff(a, refusals[a.id])
				handedOff = append(handedOff, a.id)
				r.checkHandoff(where, a, refusals[a.id], before)
			}
		case "ack", "ack_lost":
			a := r.find(step.ID)
			ack, ok := r.acks[a.id]
			if !ok {
				r.t.Fatalf("%s: no acknowledgement of %s to receive", where, a.id)
			}
			delete(r.acks, a.id)
			if step.Event == "ack" && !authenticated(step) {
				ack = r.forged(ack)
			}
			if step.Event == "ack_lost" {
				break
			}
			decoded, ok := r.verified(ack)
			if !authenticated(step) {
				if ok {
					r.t.Fatalf("%s: an acknowledgement changed after signing verified", where)
				}
				break
			}
			if !ok || decoded.Outcome != "queued" {
				r.t.Fatalf("%s: acknowledgement of %s: verified %v, outcome %q", where, a.id, ok, decoded.Outcome)
			}
			a.state = rtAcked
		case "gateway_refused":
			a := r.find(step.ID)
			ack, ok := r.acks[a.id]
			if !ok {
				r.t.Fatalf("%s: no refusal of %s to receive", where, a.id)
			}
			delete(r.acks, a.id)
			if !authenticated(step) {
				ack = r.forged(ack)
			}
			decoded, ok := r.verified(ack)
			if !authenticated(step) {
				if ok {
					r.t.Fatalf("%s: a refusal changed after signing verified", where)
				}
				break
			}
			if !ok || decoded.Outcome != "refused" || decoded.Reason != step.Reason {
				r.t.Fatalf("%s: gateway answered %q %q (verified %v), corpus refusal %q", where, decoded.Outcome, decoded.Reason, ok, step.Reason)
			}
			switch step.Reason {
			case "queue_full":
				// Retriable: the checkpoint stays a predecessor, offered again.
				a.offered = false
			case "malformed", "binding_mismatch":
				// Terminal, and the runtime settles it only once its failure
				// record is durable.
				if !step.Recorded.present {
					r.t.Fatalf("%s: a terminal refusal without recorded", where)
				}
				if step.Recorded.value {
					a.state = rtFailed
					r.failures = append(r.failures, a.id)
				}
			default:
				r.t.Fatalf("%s: unknown refusal %q", where, step.Reason)
			}
		case "runtime_restart":
			// Only durable runtime state survives: nothing in flight does.
			for _, a := range r.produced {
				a.offered = false
			}
			r.acks = map[string]sentAck{}
		case "gateway_restart":
			r.openGateway()
		case "stop_epoch":
			epoch := seqEpoch(step.Epoch)
			if err := r.q.ApplyStop(Stop{DeviceID: seqDevice, Scope: StopScopeEpoch, AnchorEpochID: epoch}); err != nil {
				r.t.Fatalf("%s: apply stop: %v", where, err)
			}
			for _, a := range r.produced {
				if a.epoch == step.Epoch && a.state == rtOpen {
					a.state = rtStopped
				}
			}
		case "custody_move":
			a := r.find(step.ID)
			if step.Custody != "damaged" && step.Custody != "foreign_identity" {
				r.t.Fatalf("%s: unknown custody %q", where, step.Custody)
			}
			if !step.Durable.present {
				r.t.Fatalf("%s: a custody move without durable", where)
			}
			if step.Durable.value {
				a.state = rtMoved
				r.moved = append(r.moved, a.id)
			}
		default:
			r.t.Fatalf("%s: unknown event", where)
		}
		r.expect(where, step, handedOff)
	}
}

// checkHandoff holds the gateway to its answer to one handoff: queued, with
// the artifact in its queue, or the refusal the corpus names, with the
// handed-off bytes never held.
func (r *seqReplay) checkHandoff(where string, a *rtArtifact, refuse string, before []string) {
	r.t.Helper()
	ack := r.acks[a.id]
	var decoded outboundAck
	if err := json.Unmarshal(ack.raw, &decoded); err != nil {
		r.t.Fatal(err)
	}
	if refuse == "" {
		if decoded.Outcome != "queued" || r.recordOf(a.id) == "" {
			r.t.Fatalf("%s: handoff of %s: outcome %q, held %v", where, a.id, decoded.Outcome, r.recordOf(a.id) != "")
		}
		return
	}
	if decoded.Outcome != "refused" || decoded.Reason != refuse {
		r.t.Fatalf("%s: handoff of %s: outcome %q %q, corpus refusal %q", where, a.id, decoded.Outcome, decoded.Reason, refuse)
	}
	if after := r.gatewayOrder(); !slices.Equal(after, before) {
		r.t.Fatalf("%s: a refused handoff of %s changed the queue from %v to %v", where, a.id, before, after)
	}
}

func (r *seqReplay) expect(where string, step checkpointStep, handedOff []string) {
	r.t.Helper()
	e := step.Expect
	check := func(what string, got []string, want expectList) {
		if want.present && !slices.Equal(got, want.ids) && !(len(got) == 0 && len(want.ids) == 0) {
			r.t.Fatalf("%s: %s %v, corpus %v", where, what, got, want.ids)
		}
	}
	// A stop covers its epoch's held entries and no other epoch's.
	for _, a := range r.produced {
		if record := r.recordOf(a.id); record != "" && r.q.IsStopped(record) != (a.state == rtStopped) {
			r.t.Fatalf("%s: %s stopped in the gateway %v, in the corpus %v", where, a.id, r.q.IsStopped(record), a.state == rtStopped)
		}
	}
	check("handed_off", handedOff, e.HandedOff)
	check("gateway_order", r.gatewayOrder(), e.GatewayOrder)
	check("local_waiting", r.waiting(), e.LocalWaiting)
	check("local_stopped", ids(r.produced, func(a *rtArtifact) bool { return a.state == rtStopped }), e.LocalStopped)
	check("delivery_failures", r.failures, e.DeliveryFailures)
	check("moved_custody", r.moved, e.MovedCustody)
}

// TestCheckpointSequencesAreReplayed drives every checkpoint sequence of the
// handoff-order corpus through the courier's runtime ingress and its durable
// queue, reopening the queue at each gateway_restart. For every step it holds
// what the corpus fixes: what a drain sends and in what order, what the
// gateway holds and in what order (a retry keeps its first position, a
// restart keeps the order, a refusal admits nothing, a stop covers only its
// epoch), what waits behind an unsettled predecessor, what stops the wait (a
// verified acknowledgement, a verified terminal refusal the runtime recorded
// durably, a custody move that committed) and what does not (a lost, forged
// or unrecorded one, a queue_full refusal).
//
// The runtime side of each step is a model of the runtime the corpus
// describes; the gateway side is the courier's own.
func TestCheckpointSequencesAreReplayed(t *testing.T) {
	doc := loadHandoffOrderVectors(t)
	decoder := json.NewDecoder(bytes.NewReader(doc.CheckpointSequences))
	decoder.DisallowUnknownFields()
	var sequences []checkpointSequence
	if err := decoder.Decode(&sequences); err != nil {
		t.Fatalf("decode the checkpoint sequences: %v", err)
	}
	if len(sequences) != checkpointSequenceCount {
		t.Fatalf("the corpus has %d checkpoint sequences, this test reads %d: read the new ones before changing the count", len(sequences), checkpointSequenceCount)
	}
	for _, seq := range sequences {
		t.Run(seq.Name, func(t *testing.T) {
			if len(seq.Steps) == 0 {
				t.Fatal("a sequence with no steps")
			}
			newSeqReplay(t).run(seq)
		})
	}
}

// TestCheckpointExpectationNullIsRefused holds the decode rule that a null
// expectation is refused rather than read as unasserted, and that an absent
// one is left unasserted.
func TestCheckpointExpectationNullIsRefused(t *testing.T) {
	var step checkpointStep
	if err := json.Unmarshal([]byte(`{"event":"drain","expect":{"handed_off":null}}`), &step); err == nil {
		t.Fatal("a null expectation decoded")
	}
	for _, flag := range []string{"recorded", "durable", "authenticated"} {
		step = checkpointStep{}
		if err := json.Unmarshal([]byte(`{"event":"ack","`+flag+`":null}`), &step); err == nil {
			t.Fatalf("a null %s decoded", flag)
		}
	}
	step = checkpointStep{}
	if err := json.Unmarshal([]byte(`{"event":"drain","expect":{"gateway_order":["A"]}}`), &step); err != nil {
		t.Fatal(err)
	}
	if step.Expect.HandedOff.present || !step.Expect.GatewayOrder.present || len(step.Expect.GatewayOrder.ids) != 1 {
		t.Fatalf("absent and present expectations misread: %+v", step.Expect)
	}
}
