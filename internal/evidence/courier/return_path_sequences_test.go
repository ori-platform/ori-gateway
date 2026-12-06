// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/evidence/custody"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

type returnPathArtifact struct {
	ID           string `json:"id"`
	Digest       string `json:"digest"`
	Bytes        int    `json:"bytes"`
	ArtifactType string `json:"artifact_type"`
	Text         string `json:"text"`
}

type returnPathStep struct {
	Event    string `json:"event"`
	DeviceID string `json:"device_id"`
	returnPathArtifact
	Contract  string               `json:"contract"`
	Entry     string               `json:"entry"`
	Artifacts []returnPathArtifact `json:"artifacts"`
	Expect    struct {
		Published *[]string           `json:"published"`
		Lanes     map[string][]string `json:"lanes"`
		Kept      map[string][]string `json:"kept"`
		Faults    *[]string           `json:"faults"`
		Stored    *[2]int             `json:"stored"`
		Retrying  *[]string           `json:"retrying"`
		Outbound  map[string][]string `json:"outbound"`
	} `json:"expect"`
}

type returnPathSequence struct {
	Name         string            `json:"name"`
	Devices      []string          `json:"devices"`
	Declared     map[string]string `json:"declared"`
	Unconfigured []string          `json:"unconfigured"`
	Capacity     *struct {
		Items int `json:"items"`
	} `json:"capacity"`
	Outbound map[string][]string `json:"outbound"`
	Steps    []returnPathStep    `json:"steps"`
}

func loadReturnPathSequences(t *testing.T) []returnPathSequence {
	t.Helper()
	raw, err := specvectors.Read("gateway-evidence-carriage/vectors/return-path.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Sequences []returnPathSequence `json:"sequences"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	if len(corpus.Sequences) == 0 {
		t.Fatal("the return-path corpus holds no sequences")
	}
	return corpus.Sequences
}

// TestReturnPathSequencesAreReplayed replays every sequence of the corpus
// through the real durable sink, the real return publisher and, for a
// sequence with outbound entries, the real delivery worker staging each
// response into that sink. A gateway reads gateway.device_ids and
// evidence.device_carriage at load, so `remove`, `declare` and `restart` are
// each a restart with the changed configuration over the same return store,
// outbound queue and signing clock. Each step's expectation is checked against
// the real stores, what the publisher put on the wire, and the worker's
// projected faults and lane states.
func TestReturnPathSequencesAreReplayed(t *testing.T) {
	for _, seq := range loadReturnPathSequences(t) {
		t.Run(seq.Name, func(t *testing.T) {
			replayReturnPath(t, seq)
		})
	}
}

// replayDeviceSentinel is configured in every replay, since gateway.device_ids
// is never empty; no sequence names it, so nothing is staged for it.
const replayDeviceSentinel = "site-z-edge-99"

// replayChannel answers every outbound entry of a device with the artifacts
// its device's current response step carries.
type replayChannel struct {
	mu     sync.Mutex
	answer map[string][]AuthorityArtifact
}

func (c *replayChannel) Deliver(_ context.Context, queued QueuedArtifact) (DeliveryResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return DeliveryResult{Accepted: true, AuthorityArtifacts: c.answer[recordDevice(queued.Payload)]}, nil
}

type returnPathReplay struct {
	t          *testing.T
	seq        returnPathSequence
	returnDir  string
	outDir     string
	maxItems   int
	configured map[string]bool
	declared   map[string]string
	rig        *laneRig
	outbound   *DurableQueue
	worker     *DeliveryWorker
	channel    *replayChannel
	signer     *custody.Signer
	// Each artifact the sequence names, by digest: its bytes, type, the first
	// id naming it, and its corpus byte weight.
	payload map[string][]byte
	kind    map[string]AuthorityArtifactType
	firstID map[string]string
	weight  map[string]int
	counter int
	// The outbound entries, by id.
	entries map[string][]byte
}

func replayReturnPath(t *testing.T, seq returnPathSequence) {
	dir := t.TempDir()
	signer, err := custody.NewSigner("published-test-custody-secret-with-enough-entropy-0123456789")
	if err != nil {
		t.Fatal(err)
	}
	r := &returnPathReplay{
		t: t, seq: seq, returnDir: filepath.Join(dir, "return"), outDir: filepath.Join(dir, "outbound"), maxItems: 100,
		configured: map[string]bool{replayDeviceSentinel: true}, declared: map[string]string{},
		channel: &replayChannel{answer: map[string][]AuthorityArtifact{}}, signer: signer,
		payload: map[string][]byte{}, kind: map[string]AuthorityArtifactType{}, firstID: map[string]string{},
		weight: map[string]int{}, entries: map[string][]byte{},
	}
	if seq.Capacity != nil {
		// The vector's byte capacity is checked as the corpus weights of what
		// the store holds; the item bound is the one its sequences reach.
		r.maxItems = seq.Capacity.Items
	}
	for _, device := range seq.Devices {
		r.configured[device] = !slices.Contains(seq.Unconfigured, device)
	}
	maps.Copy(r.declared, seq.Declared)
	r.rig = &laneRig{t: t, now: time.UnixMilli(1787000003000), seq: map[string]int{}}
	r.rig.clock = testAckClock(t, func() time.Time { return r.rig.now })
	outbound := openTestQueueAt(t, r.outDir, 100, 1<<20)
	for device, ids := range seq.Outbound {
		for i, id := range ids {
			payload := deviceCheckpoint(device, i+1)
			if _, err := outbound.Enqueue(ArtifactCheckpoint, payload); err != nil {
				t.Fatal(err)
			}
			r.entries[id] = payload
		}
	}
	r.restart()

	for i, step := range seq.Steps {
		switch step.Event {
		case "stage":
			artifact := r.artifact(step.DeviceID, step.returnPathArtifact)
			if err := r.rig.sink.Store(context.Background(), artifact); err != nil {
				t.Fatalf("step %d: stage %s: %v", i, step.ID, err)
			}
		case "response":
			r.respond(i, step)
		case "publish":
			got := r.rig.carry()
			published := []string{}
			for _, device := range seq.Devices {
				if artifact, ok := got[device]; ok {
					published = append(published, r.idOf(artifact))
				}
			}
			if step.Expect.Published != nil && !slices.Equal(published, *step.Expect.Published) {
				t.Errorf("step %d: published %v, want %v", i, published, *step.Expect.Published)
			}
		case "ack":
			r.ackStep(i, step)
		case "remove":
			r.configured[step.DeviceID] = false
			r.restart()
		case "declare":
			r.configured[step.DeviceID], r.declared[step.DeviceID] = true, step.Contract
			r.restart()
		case "restart":
			r.restart()
		default:
			t.Fatalf("step %d: event %q is not replayed", i, step.Event)
		}
		r.check(i, step)
	}
}

// restart opens the return store, the publisher, the outbound queue and the
// worker as a gateway start does, under the configuration now in force.
func (r *returnPathReplay) restart() {
	r.t.Helper()
	var devices, versioned []string
	for _, device := range append([]string{replayDeviceSentinel}, r.seq.Devices...) {
		if !r.configured[device] {
			continue
		}
		devices = append(devices, device)
		if r.declared[device] == carriageVersioned {
			versioned = append(versioned, device)
		}
	}
	sink, err := OpenDurableAuthoritySink(QueueOptions{
		Directory: r.returnDir, MaxItems: r.maxItems, MaxBytes: 1 << 20, Devices: devices, VersionedDevices: versioned,
	})
	if err != nil {
		r.t.Fatal(err)
	}
	r.rig.sink = sink
	r.rig.configure(devices...)
	r.outbound = openTestQueueAt(r.t, r.outDir, 100, 1<<20)
	r.worker, err = NewDeliveryWorker(r.outbound, r.channel, sink, DeliveryWorkerOptions{
		RetryInterval: time.Hour, BackoffBase: time.Hour, MaxBackoff: time.Hour, BlockedReminderInterval: time.Hour,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		r.t.Fatal(err)
	}
}

// artifact is the authority artifact a step names: the same bytes for the
// same digest, distinct bytes for distinct digests.
func (r *returnPathReplay) artifact(device string, a returnPathArtifact) AuthorityArtifact {
	r.t.Helper()
	digest := a.Digest
	if digest == "" {
		digest = a.ID
	}
	if payload, ok := r.payload[digest]; ok {
		return AuthorityArtifact{Type: r.kind[digest], DeviceID: device, Payload: payload}
	}
	r.counter++
	n := r.counter
	var kind AuthorityArtifactType
	var payload []byte
	switch a.ArtifactType {
	case "delivery_receipt":
		kind, payload = AuthorityDeliveryReceipt, validReceiptBytes(device, n, n)
	case "epoch_confirmation":
		kind = AuthorityEpochConfirmation
		payload = fmt.Appendf(nil, `{"v":1,"device_id":%q,"anchor_epoch_id":"epoch-%d","signature":"ed25519:authority"}`, device, n)
	case "evidence_disposition":
		kind = AuthorityEvidenceDisposition
		payload = fmt.Appendf(nil, `{"anchor_epoch_id":"sha256:7f1b65b8b24f69807441d80c8901207cf22657a9630b12901418a99efbd36f0a","decided_at_ms":%d,"device_id":%q,"key_id":"ed25519:authority","scope":"epoch","signature":"ed25519:authority","v":1}`, 1787000000000+n, device)
	case "custody_acknowledgement":
		ack, _, err := r.signer.Acknowledge(device, int64(n), payloadDigest(deviceEnvelope(device, n)), 1787000000000)
		if err != nil {
			r.t.Fatal(err)
		}
		kind = InboundCustodyAcknowledgement
		if payload, err = mqttauth.CanonicalJSONWithoutAuth(ack); err != nil {
			r.t.Fatal(err)
		}
	default:
		r.t.Fatalf("artifact %s has type %s", a.ID, a.ArtifactType)
	}
	if a.Text != "" {
		// A case's own text, with only the routing members added before it;
		// it is never staged, so it is never named again.
		payload = fmt.Appendf(nil, `{"device_id":%q,"from_seq":%d,"to_seq":%d,`, device, n, n)
		payload = append(payload, a.Text[1:]...)
		return AuthorityArtifact{Type: kind, DeviceID: device, Payload: payload}
	}
	weight := a.Bytes
	if weight == 0 {
		weight = 1
	}
	r.payload[digest], r.kind[digest], r.firstID[digest], r.weight[digest] = payload, kind, a.ID, weight
	return AuthorityArtifact{Type: kind, DeviceID: device, Payload: payload}
}

// digestOf is the sequence digest naming payload.
func (r *returnPathReplay) digestOf(payload []byte) string {
	r.t.Helper()
	for digest, artifact := range r.payload {
		if equalArtifact(r.t, artifact, payload) {
			return digest
		}
	}
	r.t.Fatalf("an artifact is not one the sequence staged: %s", payload)
	return ""
}

func (r *returnPathReplay) idOf(payload []byte) string { return r.firstID[r.digestOf(payload)] }

// respond answers the device's outbound head with the step's artifacts
// through the worker's own attempt, and backs it off on a failure as its run
// loop does.
func (r *returnPathReplay) respond(i int, step returnPathStep) {
	r.t.Helper()
	if head, ok := r.outbound.PeekLane(LaneKey{Device: step.DeviceID, Lane: LaneEvidence}); !ok || !equalArtifact(r.t, head.Payload, r.entries[step.Entry]) {
		r.t.Fatalf("step %d: %s is not its device's outbound head", i, step.Entry)
	}
	var answer []AuthorityArtifact
	for _, a := range step.Artifacts {
		answer = append(answer, r.artifact(step.DeviceID, a))
	}
	r.channel.mu.Lock()
	r.channel.answer[step.DeviceID] = answer
	r.channel.mu.Unlock()
	lane := r.worker.lane(LaneKey{Device: step.DeviceID, Lane: LaneEvidence})
	head, _, err := lane.deliverHead(context.Background())
	if err != nil {
		lane.scheduleBackoff(head, err)
	}
}

// ackStep acknowledges the artifact applied. One at its configured device's
// lane head is retired; any other acknowledgement retires nothing, and one
// for a device not configured is not processed at all.
func (r *returnPathReplay) ackStep(i int, step returnPathStep) {
	r.t.Helper()
	digest := step.Digest
	if digest == "" {
		digest = step.ID
	}
	payload, ok := r.payload[digest]
	if !ok {
		r.t.Fatalf("step %d acknowledges %s, which the sequence never staged", i, step.ID)
	}
	head, atHead := r.rig.sink.queue.PeekDevice(step.DeviceID)
	atHead = atHead && equalArtifact(r.t, head.Payload, payload)
	err := r.rig.ack(step.DeviceID, r.kind[digest], payload, "applied", "")
	switch {
	case !r.configured[step.DeviceID]:
		if err == nil {
			r.t.Errorf("step %d: an acknowledgement for a removed device was processed", i)
		}
	case atHead && err != nil:
		r.t.Fatalf("step %d: %v", i, err)
	case !atHead && err == nil:
		r.t.Errorf("step %d: an acknowledgement for %s, not at its lane's head, decided it", i, step.ID)
	}
}

// returnEntries lists device's return store entries in order, those in its
// lane or those kept outside every lane.
func (r *returnPathReplay) returnEntries(device string, kept bool) []string {
	q := r.rig.sink.queue
	q.mu.Lock()
	var payloads [][]byte
	for _, id := range q.order {
		if q.laneOf[id].Device == device && q.kept[id] == kept {
			payloads = append(payloads, slices.Clone(q.entries[id].Payload))
		}
	}
	q.mu.Unlock()
	out := []string{}
	for _, payload := range payloads {
		out = append(out, r.idOf(payload))
	}
	return out
}

func (r *returnPathReplay) outboundIDs(device string) []string {
	q := r.outbound
	q.mu.Lock()
	defer q.mu.Unlock()
	out := []string{}
	for _, qid := range q.order {
		if q.laneOf[qid].Device != device {
			continue
		}
		for id, payload := range r.entries {
			if equalArtifact(r.t, q.entries[qid].Payload, payload) {
				out = append(out, id)
			}
		}
	}
	return out
}

func (r *returnPathReplay) check(i int, step returnPathStep) {
	r.t.Helper()
	expect := step.Expect
	for device, want := range expect.Lanes {
		if got := r.returnEntries(device, false); !slices.Equal(got, want) {
			r.t.Errorf("step %d: %s lane %v, want %v", i, device, got, want)
		}
	}
	for device, want := range expect.Kept {
		if got := r.returnEntries(device, true); !slices.Equal(got, want) {
			r.t.Errorf("step %d: %s kept %v, want %v", i, device, got, want)
		}
	}
	if expect.Faults != nil {
		if got := r.worker.Status().Faults; !slices.Equal(got, *expect.Faults) {
			r.t.Errorf("step %d: faults %v, want %v", i, got, *expect.Faults)
		}
	}
	if expect.Stored != nil {
		q := r.rig.sink.queue
		q.mu.Lock()
		var payloads [][]byte
		for _, id := range q.order {
			payloads = append(payloads, slices.Clone(q.entries[id].Payload))
		}
		items, bytes := len(q.entries), q.bytes
		q.mu.Unlock()
		weight := 0
		for _, payload := range payloads {
			weight += r.weight[r.digestOf(payload)]
		}
		if items != expect.Stored[0] || weight != expect.Stored[1] {
			r.t.Errorf("step %d: stored %d items of weight %d, want %v", i, items, weight, *expect.Stored)
		}
		var sizes int64
		q.mu.Lock()
		for _, size := range q.sizes {
			sizes += size
		}
		q.mu.Unlock()
		if bytes != sizes {
			r.t.Errorf("step %d: %d bytes counted toward capacity, %d stored", i, bytes, sizes)
		}
	}
	for device, want := range expect.Outbound {
		if got := r.outboundIDs(device); !slices.Equal(got, want) {
			r.t.Errorf("step %d: %s outbound %v, want %v", i, device, got, want)
		}
	}
	if expect.Retrying != nil {
		retrying := []string{}
		for _, device := range r.seq.Devices {
			ids := r.outboundIDs(device)
			if entry, ok := laneEntry(r.worker, LaneKey{Device: device, Lane: LaneEvidence}); ok && entry.State == DeviceBackingOff && len(ids) > 0 {
				retrying = append(retrying, ids[0])
			}
		}
		if !slices.Equal(retrying, *expect.Retrying) {
			r.t.Errorf("step %d: retrying %v, want %v", i, retrying, *expect.Retrying)
		}
	}
}
