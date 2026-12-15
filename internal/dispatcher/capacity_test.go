// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package dispatcher

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/providercap"
)

// gateProvider holds every call until release is closed, counting the calls
// in flight and the most it saw at once.
type gateProvider struct {
	release  chan struct{}
	inFlight atomic.Int64
	peak     atomic.Int64
	calls    atomic.Int64
	started  chan struct{}
	panics   atomic.Bool
	fail     atomic.Bool
	mu       sync.Mutex
	deadline time.Time
}

func newGateProvider() *gateProvider {
	return &gateProvider{release: make(chan struct{}), started: make(chan struct{}, 1024)}
}

func (p *gateProvider) Name() string { return "gate" }

func (p *gateProvider) Reason(ctx context.Context, req contracts.ReasoningRequest) (contracts.ReasoningResponse, error) {
	now := p.inFlight.Add(1)
	defer p.inFlight.Add(-1)
	for {
		peak := p.peak.Load()
		if now <= peak || p.peak.CompareAndSwap(peak, now) {
			break
		}
	}
	p.calls.Add(1)
	p.mu.Lock()
	p.deadline, _ = ctx.Deadline()
	p.mu.Unlock()
	p.started <- struct{}{}
	if p.panics.Load() {
		panic("provider blew up")
	}
	if p.fail.Load() {
		return contracts.ReasoningResponse{}, fmt.Errorf("provider failed")
	}
	select {
	case <-p.release:
	case <-ctx.Done():
		return contracts.ReasoningResponse{}, ctx.Err()
	}
	return contracts.ReasoningResponse{
		RequestID: req.RequestID, Text: "ok", Model: "gate", Confidence: 0.5, ActionTier: req.ActionTierHint,
	}, nil
}

func (p *gateProvider) providerDeadline() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.deadline
}

// replies collects the responses a dispatcher published, by device.
type replies struct {
	pub *fakePublisher
}

func (r replies) all(t *testing.T) map[string]contracts.ReasoningResponse {
	t.Helper()
	r.pub.mu.Lock()
	defer r.pub.mu.Unlock()
	out := map[string]contracts.ReasoningResponse{}
	for _, msg := range r.pub.messages {
		var resp contracts.ReasoningResponse
		if err := json.Unmarshal(msg.payload, &resp); err != nil {
			t.Fatal(err)
		}
		out[resp.DeviceID] = resp
	}
	return out
}

func capacityDispatcher(t *testing.T, prov *gateProvider, active, waiting int) (*Dispatcher, *fakePublisher) {
	t.Helper()
	pub := &fakePublisher{}
	d := newTestDispatcher(t, pub, prov, Options{ProviderTimeoutMS: 10000})
	d.limiter = providercap.New(contracts.FamilyReasoningRequest, active, waiting, nil)
	return d, pub
}

func handleFor(d *Dispatcher, ctx context.Context, device string, timeoutMS int) error {
	req := contracts.ReasoningRequest{
		RequestID: "req-" + device, DeviceID: device, SensorType: "current_clamp", TriggerName: "overcurrent",
		Prompt: "Explain.", ActionTierHint: contracts.ActionTierC, TimeoutMS: timeoutMS,
	}
	payload, err := signJSONErr(currentSecret, req, req.DeviceID, req.RequestID)
	if err != nil {
		return err
	}
	return d.HandleRequest(ctx, "ori/"+device+"/reasoning/request", payload)
}

func waitStarted(t *testing.T, prov *gateProvider, n int) {
	t.Helper()
	for i := range n {
		select {
		case <-prov.started:
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d of %d provider calls started", i, n)
		}
	}
}

func TestABurstAcrossDevicesNeverExceedsTheProviderCap(t *testing.T) {
	prov := newGateProvider()
	d, pub := capacityDispatcher(t, prov, 3, 20)
	const devices = 12
	var wg sync.WaitGroup
	for i := range devices {
		wg.Go(func() {
			if err := handleFor(d, context.Background(), fmt.Sprintf("dev-%d", i), 20000); err != nil {
				t.Error(err)
			}
		})
	}
	waitStarted(t, prov, 3)
	time.Sleep(50 * time.Millisecond)
	if got := prov.inFlight.Load(); got != 3 {
		t.Fatalf("in flight = %d, want exactly the cap, 3", got)
	}
	close(prov.release)
	wg.Wait()
	if peak := prov.peak.Load(); peak > 3 {
		t.Fatalf("peak in flight = %d, over the cap 3", peak)
	}
	if got := prov.calls.Load(); got != devices {
		t.Fatalf("provider calls = %d, want %d: waiting requests are served, not dropped", got, devices)
	}
	if got := len((replies{pub}).all(t)); got != devices {
		t.Fatalf("replies = %d, want %d", got, devices)
	}
}

func TestARequestWaitingOnTheCapIsAnsweredWithTheCorrelatedErrorInItsBudget(t *testing.T) {
	prov := newGateProvider()
	d, pub := capacityDispatcher(t, prov, 1, 4)
	holder := make(chan error, 1)
	go func() { holder <- handleFor(d, context.Background(), "holder", 20000) }()
	waitStarted(t, prov, 1)

	start := time.Now()
	if err := handleFor(d, context.Background(), "waiter", 150); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	if elapsed < 140*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("waiter answered after %v, want about its 150ms budget", elapsed)
	}
	resp := (replies{pub}).all(t)["waiter"]
	if resp.RequestID != "req-waiter" || resp.DeviceID != "waiter" || resp.Error == nil || *resp.Error != "provider timeout" {
		t.Fatalf("waiter response = %#v, want the correlated provider timeout", resp)
	}
	if got := prov.calls.Load(); got != 1 {
		t.Fatalf("provider calls = %d: the request that timed out waiting must not reach the provider", got)
	}
	close(prov.release)
	if err := <-holder; err != nil {
		t.Fatal(err)
	}
}

func TestTheBudgetIncludesTheWaitForASlot(t *testing.T) {
	prov := newGateProvider()
	d, _ := capacityDispatcher(t, prov, 1, 4)
	holder := make(chan error, 1)
	go func() { holder <- handleFor(d, context.Background(), "holder", 20000) }()
	waitStarted(t, prov, 1)

	done := make(chan error, 1)
	go func() { done <- handleFor(d, context.Background(), "waiter", 1000) }()
	// Released only once the waiter waits, with a reading taken then: its
	// budget began before that reading, and a budget restarted at the slot
	// would begin after it, whatever the machine's load made of the time.
	for deadline := time.Now().Add(5 * time.Second); d.limiter.Waiting() != 1; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the waiter never waited for a slot")
		}
	}
	time.Sleep(400 * time.Millisecond)
	released := time.Now().Round(0)
	close(prov.release)
	if err := <-holder; err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	waitStarted(t, prov, 1)
	// The waiter's provider call carries the deadline set when its request
	// began to wait, not one restarted at the slot.
	deadline := prov.providerDeadline()
	if limit := released.Add(1000 * time.Millisecond); !deadline.Before(limit) {
		t.Fatalf("provider deadline %v is not before %v, a second after the slot was released: the budget restarted at the slot", deadline, limit)
	}
	if remaining := time.Until(deadline); remaining > 700*time.Millisecond {
		t.Fatalf("remaining budget after the wait = %v, want the remainder of 1s", remaining)
	}
}

func TestTheWaitingBoundHoldsAndAnOverBoundRequestIsAnsweredAtOnce(t *testing.T) {
	prov := newGateProvider()
	d, pub := capacityDispatcher(t, prov, 1, 2)
	var wg sync.WaitGroup
	wg.Go(func() { ; _ = handleFor(d, context.Background(), "holder", 20000) })
	waitStarted(t, prov, 1)
	for i := range 2 {
		wg.Go(func() { ; _ = handleFor(d, context.Background(), fmt.Sprintf("wait-%d", i), 20000) })
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if d.limiter.Waiting() == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("waiters never queued")
		}
		time.Sleep(5 * time.Millisecond)
	}

	start := time.Now()
	if err := handleFor(d, context.Background(), "over", 20000); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("an over-bound request waited %v, want an answer at once", time.Since(start))
	}
	resp := (replies{pub}).all(t)["over"]
	if resp.RequestID != "req-over" || resp.DeviceID != "over" || resp.Error == nil || *resp.Error != "provider error" {
		t.Fatalf("over-bound response = %#v, want the correlated provider error", resp)
	}
	if got := prov.calls.Load(); got != 1 {
		t.Fatalf("provider calls = %d, want only the holder's", got)
	}
	close(prov.release)
	wg.Wait()
	if peak := prov.peak.Load(); peak != 1 {
		t.Fatalf("peak = %d, want 1", peak)
	}
}

func TestAStopReleasesWaitersPromptly(t *testing.T) {
	prov := newGateProvider()
	d, pub := capacityDispatcher(t, prov, 1, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	wg.Go(func() { ; _ = handleFor(d, ctx, "holder", 20000) })
	waitStarted(t, prov, 1)
	for i := range 3 {
		wg.Go(func() { ; _ = handleFor(d, ctx, fmt.Sprintf("wait-%d", i), 20000) })
	}
	for d.limiter.Waiting() != 3 {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a stop did not release the waiters and the call")
	}
	for device, resp := range (replies{pub}).all(t) {
		if resp.Error == nil || *resp.Error != "provider canceled" {
			t.Fatalf("%s response = %#v, want the correlated provider canceled", device, resp)
		}
	}
	if got := prov.calls.Load(); got != 1 {
		t.Fatalf("provider calls = %d: a stopped waiter must not call the provider", got)
	}
}

func TestASlotIsReleasedOnPanicAndOnError(t *testing.T) {
	prov := newGateProvider()
	d, pub := capacityDispatcher(t, prov, 1, 1)
	prov.panics.Store(true)
	if err := handleFor(d, context.Background(), "panics", 20000); err != nil {
		t.Fatal(err)
	}
	prov.panics.Store(false)
	prov.fail.Store(true)
	if err := handleFor(d, context.Background(), "fails", 20000); err != nil {
		t.Fatal(err)
	}
	prov.fail.Store(false)
	close(prov.release)
	// With one slot and no waiter room, a leaked slot would refuse this call.
	if err := handleFor(d, context.Background(), "after", 20000); err != nil {
		t.Fatal(err)
	}
	got := (replies{pub}).all(t)
	if e := got["panics"].Error; e == nil || *e != "provider panic" {
		t.Fatalf("panics = %#v", got["panics"])
	}
	if e := got["fails"].Error; e == nil || *e != "provider error" {
		t.Fatalf("fails = %#v", got["fails"])
	}
	if got["after"].Error != nil || got["after"].Text != "ok" {
		t.Fatalf("after = %#v, want a served reply: a slot leaked", got["after"])
	}
}
