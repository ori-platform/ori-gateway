// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"
)

// scriptedChannel answers each device's outbound envelope with the artifacts
// its script holds, once its gate, if it has one, is closed.
type scriptedChannel struct {
	mu     sync.Mutex
	calls  map[string]int
	gate   map[string]chan struct{}
	script map[string][]AuthorityArtifact
}

func (c *scriptedChannel) Deliver(ctx context.Context, queued QueuedArtifact) (DeliveryResult, error) {
	device := recordDevice(queued.Payload)
	c.mu.Lock()
	c.calls[device]++
	gate, artifacts := c.gate[device], c.script[device]
	c.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return DeliveryResult{}, ctx.Err()
		}
	}
	return DeliveryResult{Accepted: true, AuthorityArtifacts: artifacts}, nil
}

func (c *scriptedChannel) callsFor(device string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls[device]
}

// replayReturnPathResponseSequence replays a sequence whose steps are the
// evidence authority's responses to outbound entries, through the real
// delivery worker staging into the real durable return sink, and the return
// publisher over that sink. A device's response is its channel's answer to its
// entry; the worker's own back-off retries an entry whose response could not be
// staged, which is the sequence's repeated response.
func replayReturnPathResponseSequence(t *testing.T, seq returnPathSequence) {
	rig := newLaneRig(t, seq.Devices...)
	outbound := openTestQueue(t, 100, 1<<20)
	type entry struct {
		id      string
		payload []byte
	}
	entries := map[string][]entry{}
	for device, ids := range seq.Outbound {
		for i, id := range ids {
			payload := deviceEnvelope(device, i+1)
			if _, err := outbound.Enqueue(ArtifactDeliveryEnvelope, payload); err != nil {
				t.Fatal(err)
			}
			entries[device] = append(entries[device], entry{id, payload})
		}
	}
	channel := &scriptedChannel{calls: map[string]int{}, gate: map[string]chan struct{}{}, script: map[string][]AuthorityArtifact{}}
	// The authority answers each device once its first response step is
	// reached, so a later device's response is not delivered early.
	gates := map[string]bool{}
	for _, step := range seq.Steps {
		if step.Event == "response" && !gates[step.DeviceID] && len(gates) > 0 {
			channel.gate[step.DeviceID] = make(chan struct{})
		}
		if step.Event == "response" {
			gates[step.DeviceID] = true
		}
	}
	artifacts := map[string][]byte{}
	for _, step := range seq.Steps {
		if step.Event != "response" {
			continue
		}
		var staged []AuthorityArtifact
		for n, a := range step.Artifacts {
			if a.ArtifactType != "delivery_receipt" {
				t.Fatalf("response artifact %s is %s, which the courier does not carry on a lane", a.ID, a.ArtifactType)
			}
			payload := validReceiptBytes(step.DeviceID, n+1, n+1)
			if a.Text != "" {
				// Only the routing members are added before the case's own text.
				payload = fmt.Appendf(nil, `{"device_id":%q,"from_seq":%d,"to_seq":%d,`, step.DeviceID, n+1, n+1)
				payload = append(payload, a.Text[1:]...)
			} else {
				artifacts[a.ID] = payload
			}
			staged = append(staged, AuthorityArtifact{Type: AuthorityDeliveryReceipt, DeviceID: step.DeviceID, Payload: payload})
		}
		channel.script[step.DeviceID] = staged
	}
	worker, err := NewDeliveryWorker(outbound, channel, rig.sink, DeliveryWorkerOptions{
		RetryInterval: 5 * time.Millisecond, BackoffBase: 5 * time.Millisecond, MaxBackoff: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	startWorker(t, worker)

	idOf := func(payload []byte) string {
		for id, artifact := range artifacts {
			if equalArtifact(t, artifact, payload) {
				return id
			}
		}
		t.Fatalf("a queued artifact is not one the sequence staged: %s", payload)
		return ""
	}
	laneIDs := func(device string) []string {
		out := []string{}
		for _, payload := range rig.lane(device) {
			out = append(out, idOf(payload))
		}
		return out
	}
	outboundIDs := func(device string) []string {
		out := []string{}
		outbound.mu.Lock()
		defer outbound.mu.Unlock()
		for _, id := range outbound.order {
			if outbound.laneOf[id].Device != device {
				continue
			}
			for _, e := range entries[device] {
				if equalArtifact(t, outbound.entries[id].Payload, e.payload) {
					out = append(out, e.id)
				}
			}
		}
		return out
	}
	deviceOfEntry := func(id string) string {
		for device, list := range entries {
			if slices.ContainsFunc(list, func(e entry) bool { return e.id == id }) {
				return device
			}
		}
		t.Fatalf("entry %s is not in the sequence's outbound lanes", id)
		return ""
	}
	matches := func(expect returnPathStep) bool {
		for device, want := range expect.Expect.Lanes {
			if !slices.Equal(laneIDs(device), want) {
				return false
			}
		}
		for device, want := range expect.Expect.Outbound {
			if !slices.Equal(outboundIDs(device), want) {
				return false
			}
		}
		for _, id := range expect.Expect.Retrying {
			e, ok := laneEntry(worker, LaneKey{Device: deviceOfEntry(id), Lane: LaneEvidence})
			if !ok || e.State != DeviceBackingOff {
				return false
			}
		}
		stored := expect.Expect.Stored
		return stored == nil || (rig.sink.Len() == stored[0] && rig.sink.Len() == stored[1])
	}

	responses := map[string]int{}
	for i, step := range seq.Steps {
		switch step.Event {
		case "response":
			responses[step.DeviceID]++
			if gate := channel.gate[step.DeviceID]; gate != nil && responses[step.DeviceID] == 1 {
				close(gate)
			}
			want := responses[step.DeviceID]
			waitFor(t, "the response to be delivered", func() bool { return channel.callsFor(step.DeviceID) >= want })
		case "publish":
			got := rig.carry()
			published := []string{}
			for _, device := range seq.Devices {
				if artifact, ok := got[device]; ok {
					published = append(published, idOf(artifact))
				}
			}
			if step.Expect.Published != nil && !slices.Equal(published, *step.Expect.Published) {
				t.Errorf("step %d: published %v, want %v", i, published, *step.Expect.Published)
			}
		default:
			t.Fatalf("step %d: event %q is not replayed", i, step.Event)
		}
		if len(step.Expect.Kept) != 0 || len(step.Expect.Faults) != 0 {
			t.Fatalf("step %d expects kept artifacts or faults the courier does not implement", i)
		}
		waitFor(t, fmt.Sprintf("step %d expectation (lanes A %v B %v, outbound A %v B %v, stored %d)", i, laneIDs(seq.Devices[0]), laneIDs(seq.Devices[1]), outboundIDs(seq.Devices[0]), outboundIDs(seq.Devices[1]), rig.sink.Len()), func() bool { return matches(step) })
	}
}
