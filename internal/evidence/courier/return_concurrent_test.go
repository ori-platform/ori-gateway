// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

// publishRecorder is a publish function whose calls for a blocked device wait
// on a gate, as a broker publish waiting for its PUBACK does, and records every
// call.
type publishRecorder struct {
	mu      sync.Mutex
	calls   map[string]int
	gate    map[string]chan struct{}
	started chan string
}

func newPublishRecorder(blocked ...string) *publishRecorder {
	r := &publishRecorder{calls: map[string]int{}, gate: map[string]chan struct{}{}, started: make(chan string, 16)}
	for _, device := range blocked {
		r.gate[device] = make(chan struct{})
	}
	return r
}

func (r *publishRecorder) publish(_ context.Context, topic string, _ byte, _ bool, _ []byte) error {
	device := strings.Split(topic, "/")[1]
	r.mu.Lock()
	r.calls[device]++
	gate := r.gate[device]
	r.mu.Unlock()
	r.started <- device
	if gate != nil {
		<-gate
	}
	return nil
}

func (r *publishRecorder) count(device string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[device]
}

func (r *publishRecorder) await(t *testing.T) string {
	t.Helper()
	select {
	case device := <-r.started:
		return device
	case <-time.After(5 * time.Second):
		t.Fatal("no publication started")
		return ""
	}
}

func newConcurrentPublisher(t *testing.T, publish EvidencePublishFunc) (*ReturnPublisher, *laneRig) {
	t.Helper()
	r := newLaneRig(t, laneDeviceA, laneDeviceB)
	publisher, err := NewReturnPublisher(r.sink, r.clock, publish, envCreds(t, laneSecret, ""), time.Now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	publisher.SetDevices([]string{laneDeviceA, laneDeviceB})
	return publisher, r
}

// TestAStalledPublicationForOneDeviceDoesNotDelayAnother holds device A's
// transport call open: device B's head is still published, A has one
// publication outstanding however often the loop wakes, and releasing A
// completes it with nothing published twice.
func TestAStalledPublicationForOneDeviceDoesNotDelayAnother(t *testing.T) {
	recorder := newPublishRecorder(laneDeviceA)
	publisher, rig := newConcurrentPublisher(t, recorder.publish)
	rig.stage(laneDeviceA)
	rig.stage(laneDeviceB)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- publisher.Run(ctx) }()
	first, second := recorder.await(t), recorder.await(t)
	if first == second {
		t.Fatalf("both publications were for %s", first)
	}
	for range 5 {
		publisher.Notify()
	}
	time.Sleep(50 * time.Millisecond)
	if recorder.count(laneDeviceA) != 1 {
		t.Fatalf("device A has %d publications, want one outstanding", recorder.count(laneDeviceA))
	}
	close(recorder.gate[laneDeviceA])
	publisher.Notify()
	time.Sleep(50 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if recorder.count(laneDeviceA) != 1 || recorder.count(laneDeviceB) != 1 {
		t.Fatalf("published A %d, B %d times; want once each", recorder.count(laneDeviceA), recorder.count(laneDeviceB))
	}
}

// TestRunJoinsAnOutstandingPublication ends Run while a publication is
// outstanding: Run does not return until it has ended, and starts no other.
func TestRunJoinsAnOutstandingPublication(t *testing.T) {
	recorder := newPublishRecorder(laneDeviceA)
	publisher, rig := newConcurrentPublisher(t, recorder.publish)
	rig.stage(laneDeviceA)
	ctx, cancel := context.WithCancel(context.Background())
	returned := make(chan struct{})
	go func() { _ = publisher.Run(ctx); close(returned) }()
	if got := recorder.await(t); got != laneDeviceA {
		t.Fatalf("publication started for %s", got)
	}
	cancel()
	rig.stage(laneDeviceB)
	publisher.Notify()
	select {
	case <-returned:
		t.Fatal("Run returned while a publication was outstanding")
	case <-time.After(100 * time.Millisecond):
	}
	close(recorder.gate[laneDeviceA])
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after the outstanding publication ended")
	}
	if recorder.count(laneDeviceB) != 0 {
		t.Fatal("a publication was started after the stop")
	}
}
