// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package enrichment

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/providercap"
)

// gateEnrichment holds every call until release is closed or its context ends.
type gateEnrichment struct {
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

func (p *gateEnrichment) lastDeadline() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.deadline
}

func newGateEnrichment() *gateEnrichment {
	return &gateEnrichment{release: make(chan struct{}), started: make(chan struct{}, 1024)}
}

func (p *gateEnrichment) EnrichTierC(ctx context.Context, req contracts.TierCEnrichmentRequest) (contracts.TierCEnrichmentResponse, error) {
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
		panic("boom")
	}
	if p.fail.Load() {
		return contracts.TierCEnrichmentResponse{}, errors.New("provider failed")
	}
	select {
	case <-p.release:
	case <-ctx.Done():
		return contracts.TierCEnrichmentResponse{}, ctx.Err()
	}
	return contracts.TierCEnrichmentResponse{
		Explanation: "advisory", EstimatedImpact: "none", RecommendedOperatorContext: "check", Provider: "gate", Model: "m",
	}, nil
}

func capacityHandler(t *testing.T, prov *gateEnrichment, active, waiting int) (*Handler, *fakePublisher) {
	t.Helper()
	pub := &fakePublisher{}
	h, err := NewHandler(pub, prov, Options{})
	if err != nil {
		t.Fatal(err)
	}
	h.limiter = providercap.New(contracts.FamilyEnrichmentRequest, active, waiting, nil)
	return h, pub
}

func handleDevice(h *Handler, ctx context.Context, t *testing.T, device string, timeoutMS int) error {
	req := validRequest()
	req.DeviceID = device
	req.RequestID = "req-" + device
	req.ProposalID = "proposal-" + device
	req.TimeoutMS = timeoutMS
	payload, err := json.Marshal(req)
	if err != nil {
		t.Error(err)
	}
	return h.HandleRequest(ctx, "ori/"+device+"/tier_c/enrichment/request", payload)
}

func responses(t *testing.T, pub *fakePublisher) map[string]contracts.TierCEnrichmentResponse {
	t.Helper()
	pub.mu.Lock()
	defer pub.mu.Unlock()
	out := map[string]contracts.TierCEnrichmentResponse{}
	for _, msg := range pub.published {
		var resp contracts.TierCEnrichmentResponse
		if err := json.Unmarshal(msg.payload, &resp); err != nil {
			t.Fatal(err)
		}
		out[resp.DeviceID] = resp
	}
	return out
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestEnrichmentCallsAreBoundedSiteWide(t *testing.T) {
	prov := newGateEnrichment()
	h, pub := capacityHandler(t, prov, 2, 20)
	const devices = 8
	var wg sync.WaitGroup
	for i := range devices {
		wg.Go(func() {
			if err := handleDevice(h, context.Background(), t, fmt.Sprintf("dev-%d", i), 20000); err != nil {
				t.Error(err)
			}
		})
	}
	waitFor(t, "the cap to be full", func() bool { return prov.inFlight.Load() == 2 })
	time.Sleep(50 * time.Millisecond)
	if got := prov.inFlight.Load(); got != 2 {
		t.Fatalf("in flight = %d, want the cap, 2", got)
	}
	close(prov.release)
	wg.Wait()
	if peak := prov.peak.Load(); peak > 2 {
		t.Fatalf("peak = %d, over the cap 2", peak)
	}
	if got := len(responses(t, pub)); got != devices {
		t.Fatalf("responses = %d, want %d", got, devices)
	}
}

func TestAnEnrichmentRequestWaitingOnTheCapIsAnsweredWithinItsBudget(t *testing.T) {
	prov := newGateEnrichment()
	h, pub := capacityHandler(t, prov, 1, 2)
	done := make(chan error, 1)
	go func() { done <- handleDevice(h, context.Background(), t, "holder", 20000) }()
	<-prov.started

	start := time.Now()
	if err := handleDevice(h, context.Background(), t, "waiter", 150); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed < 140*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("waiter answered after %v, want about its 150ms budget", elapsed)
	}
	resp := responses(t, pub)["waiter"]
	if resp.RequestID != "req-waiter" || resp.ProposalID != "proposal-waiter" || resp.DeviceID != "waiter" ||
		resp.Error == nil || *resp.Error != "provider timeout" {
		t.Fatalf("waiter response = %#v, want the correlated provider timeout", resp)
	}
	if got := prov.calls.Load(); got != 1 {
		t.Fatalf("provider calls = %d, want only the holder's", got)
	}
	close(prov.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestTheEnrichmentBudgetIncludesTheWaitForASlot(t *testing.T) {
	prov := newGateEnrichment()
	h, _ := capacityHandler(t, prov, 1, 2)
	holder := make(chan error, 1)
	go func() { holder <- handleDevice(h, context.Background(), t, "holder", 20000) }()
	<-prov.started

	waiter := make(chan error, 1)
	go func() { waiter <- handleDevice(h, context.Background(), t, "waiter", 1000) }()
	// Released only once the waiter waits, with a reading taken then: its
	// budget began before that reading, and a budget restarted at the slot
	// would begin after it, whatever the machine's load made of the time.
	for deadline := time.Now().Add(5 * time.Second); h.limiter.Waiting() != 1; time.Sleep(time.Millisecond) {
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
	if err := <-waiter; err != nil {
		t.Fatal(err)
	}
	// The waiter's provider call carries the deadline set when its request
	// began to wait, not one restarted at the slot.
	deadline := prov.lastDeadline()
	if limit := released.Add(1000 * time.Millisecond); !deadline.Before(limit) {
		t.Fatalf("provider deadline %v is not before %v, a second after the slot was released: the budget restarted at the slot", deadline, limit)
	}
	if remaining := time.Until(deadline); remaining > 700*time.Millisecond {
		t.Fatalf("remaining budget after the wait = %v, want the remainder of 1s", remaining)
	}
}

func TestTheEnrichmentWaitingBoundHoldsAndAnOverBoundRequestIsAnsweredAtOnce(t *testing.T) {
	prov := newGateEnrichment()
	h, pub := capacityHandler(t, prov, 1, 1)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _ = handleDevice(h, context.Background(), t, "holder", 20000) }()
	<-prov.started
	go func() { defer wg.Done(); _ = handleDevice(h, context.Background(), t, "waiter", 20000) }()
	waitFor(t, "the waiter to queue", func() bool { return h.limiter.Waiting() == 1 })

	start := time.Now()
	if err := handleDevice(h, context.Background(), t, "over", 20000); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("an over-bound request waited %v, want an answer at once", time.Since(start))
	}
	over := responses(t, pub)["over"]
	if over.RequestID != "req-over" || over.ProposalID != "proposal-over" || over.Error == nil || *over.Error != "provider error" {
		t.Fatalf("over-bound response = %#v, want the correlated provider error", over)
	}
	close(prov.release)
	wg.Wait()
	if prov.peak.Load() != 1 || prov.calls.Load() != 2 {
		t.Fatalf("peak %d, calls %d: want the holder and the waiter served one at a time", prov.peak.Load(), prov.calls.Load())
	}
}

func TestAnEnrichmentSlotIsReleasedOnPanicErrorAndStop(t *testing.T) {
	prov := newGateEnrichment()
	h, pub := capacityHandler(t, prov, 1, 1)
	prov.panics.Store(true)
	if err := handleDevice(h, context.Background(), t, "panics", 20000); err != nil {
		t.Fatal(err)
	}
	prov.panics.Store(false)
	prov.fail.Store(true)
	if err := handleDevice(h, context.Background(), t, "fails", 20000); err != nil {
		t.Fatal(err)
	}
	prov.fail.Store(false)
	close(prov.release)
	if err := handleDevice(h, context.Background(), t, "after", 20000); err != nil {
		t.Fatal(err)
	}
	got := responses(t, pub)
	if e := got["panics"].Error; e == nil || *e != "provider panic" {
		t.Fatalf("panics = %#v", got["panics"])
	}
	if e := got["fails"].Error; e == nil || *e != "provider error" {
		t.Fatalf("fails = %#v", got["fails"])
	}
	if got["after"].Error != nil {
		t.Fatalf("after = %#v: a slot leaked", got["after"])
	}
}

func TestAStopReleasesWaitingEnrichmentRequests(t *testing.T) {
	prov := newGateEnrichment()
	h, pub := capacityHandler(t, prov, 1, 3)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	wg.Go(func() { ; _ = handleDevice(h, ctx, t, "holder", 20000) })
	<-prov.started
	for i := range 3 {
		wg.Go(func() { ; _ = handleDevice(h, ctx, t, fmt.Sprintf("wait-%d", i), 20000) })
	}
	waitFor(t, "the waiters to queue", func() bool { return h.limiter.Waiting() == 3 })
	cancel()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a stop did not release the waiters")
	}
	if got := prov.calls.Load(); got != 1 {
		t.Fatalf("provider calls = %d, want only the holder's", got)
	}
	for device, resp := range responses(t, pub) {
		if resp.Error == nil || *resp.Error != "provider canceled" {
			t.Fatalf("%s = %#v, want the correlated provider canceled", device, resp)
		}
	}
}
