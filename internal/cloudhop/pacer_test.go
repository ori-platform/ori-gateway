// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package cloudhop

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

// poke wakes the pacer's waiters as a waiter of another kind leaving would,
// so they read a test clock moved on without waiting a real window.
func (p *pacer) poke() {
	p.mu.Lock()
	close(p.changed)
	p.changed = make(chan struct{})
	p.mu.Unlock()
}

// refused reports whether acquire takes no place within a short wait.
func refused(p *pacer, kind Kind) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	return !p.acquire(ctx, kind)
}

// acquireAsync starts acquire for kind and returns a channel closed when it
// takes a place.
func acquireAsync(ctx context.Context, p *pacer, kind Kind) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		if p.acquire(ctx, kind) {
			close(done)
		}
	}()
	return done
}

func closedWithin(ch <-chan struct{}, d time.Duration) bool {
	select {
	case <-ch:
		return true
	case <-time.After(d):
		return false
	}
}

// TestPacerStartsAtMostRInAnyWindow: R places are taken at once, the next
// waits until the oldest leaves the window, and every attempt counts.
func TestPacerStartsAtMostRInAnyWindow(t *testing.T) {
	clock := newTestClock()
	p := newPacer(clock.now, 0)
	for i := range RequestRate {
		if refused(p, KindSiteHealth) {
			t.Fatalf("place %d refused under R", i+1)
		}
		clock.advance(time.Millisecond)
	}
	if !refused(p, KindNodeState) {
		t.Fatal("a place past R was taken")
	}
	// The oldest start leaves the window 60 s after it was taken, not before.
	clock.advance(RequestRateWindow - RequestRate*time.Millisecond - time.Millisecond)
	if !refused(p, KindNodeState) {
		t.Fatal("a place was taken before the oldest left the window")
	}
	clock.advance(time.Millisecond)
	if refused(p, KindNodeState) {
		t.Fatal("no place once the oldest left the window")
	}
	if !refused(p, KindNodeState) {
		t.Fatal("two places came free for one that left")
	}
}

// TestPacerTierCYieldsToAWaitingKind ("yields to the relay"): a place that comes free goes to a
// waiting request of another kind before tier_c_decisions, which takes the
// next.
func TestPacerTierCYieldsToAWaitingKind(t *testing.T) {
	clock := newTestClock()
	p := newPacer(clock.now, 0)
	for range RequestRate {
		p.acquire(context.Background(), KindRecordRelay)
		clock.advance(time.Millisecond)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	relay := acquireAsync(ctx, p, KindRecordRelay)
	if closedWithin(relay, 50*time.Millisecond) {
		t.Fatal("a place was taken in a full window")
	}
	// One place comes free while the relay request sleeps until the oldest
	// start would leave by real time: tier_c_decisions, asking now, yields
	// it.
	clock.advance(RequestRateWindow - RequestRate*time.Millisecond)
	if !refused(p, KindTierCDecisions) {
		t.Fatal("tier_c_decisions took a place another kind was waiting for")
	}
	p.poke()
	if !closedWithin(relay, 5*time.Second) {
		t.Fatal("the relay did not take the free place")
	}
	clock.advance(time.Millisecond)
	if refused(p, KindTierCDecisions) {
		t.Fatal("tier_c_decisions got no place once no other kind waited")
	}
}

// TestPacerTierCLeavesTheOtherKindsTheirShare ("the other kinds keep their
// share"): tier_c_decisions holds at
// most R less the other kinds' most in any window, and they still take
// their whole share in it.
func TestPacerTierCLeavesTheOtherKindsTheirShare(t *testing.T) {
	clock := newTestClock()
	reserve := 184
	p := newPacer(clock.now, reserve)
	for i := range RequestRate - reserve {
		if refused(p, KindTierCDecisions) {
			t.Fatalf("tier_c_decisions place %d refused under its share", i+1)
		}
	}
	if !refused(p, KindTierCDecisions) {
		t.Fatal("tier_c_decisions took a place of the other kinds' share")
	}
	for i := range reserve {
		if refused(p, KindNodeState) {
			t.Fatalf("place %d of the other kinds' share refused", i+1)
		}
	}
	clock.advance(RequestRateWindow)
	if refused(p, KindTierCDecisions) {
		t.Fatal("tier_c_decisions got no place in a new window")
	}
	// A reserve of R or more still leaves tier_c_decisions one place.
	if newPacer(clock.now, RequestRate+10).tierCMax != 1 {
		t.Fatal("a reserve over R left tier_c_decisions no place")
	}
}

// TestPacerReserveIsTheOtherKindsSchedules: the reserve is the most the
// enabled kinds other than tier_c_decisions start in a window, 184 at 8
// runtimes with every kind on.
func TestPacerReserveIsTheOtherKindsSchedules(t *testing.T) {
	devices := []string{"a", "b", "c", "d", "e", "f", "g", "h"}
	answer := func(context.Context, string, []byte) {}
	all := Options{
		SiteHealth: func() ([]byte, error) { return nil, nil }, NodeState: true,
		Binding: &Binding{}, RelayDevices: devices, RelayAnswer: answer, Devices: devices,
	}
	if got := reserveFor(all); got != 184 {
		t.Fatalf("reserve %d at 8 runtimes, want 184", got)
	}
	if got := reserveFor(Options{Devices: devices}); got != 0 {
		t.Fatalf("reserve %d with only tier_c_decisions on, want 0", got)
	}
	if got := reserveFor(Options{NodeState: true, RelayDevices: devices[:2], RelayAnswer: answer}); got != 2*6+2*RelayRatePerDevice {
		t.Fatalf("reserve %d at 2 runtimes with node_state and the relay, want 44", got)
	}
}

// TestTierCWindowOverRIsPacedAndTheOtherKindsStillSent: a Tier C window of
// more than R pages starts at most R requests in a window, its own at most
// its share, and site_health is still sent in it.
func TestTierCWindowOverRIsPacedAndTheOtherKindsStillSent(t *testing.T) {
	rc := newReceiver(t, storedAnswer)
	go func() {
		for range rc.reqs {
		}
	}()
	clock := newTestClock()
	// Export pages are served until the reader stops, each of rows filling
	// part of a hop page, so the window holds far more than R hop pages.
	at := clock.now().UnixMilli()
	paged := func(ctx context.Context, _ string, _ int64, visit func([]map[string]any, bool) bool) error {
		for i := 0; ctx.Err() == nil; i++ {
			if !visit(tierCPage("p"+strconv.Itoa(i)+"-", 100, at-int64(i)*100), false) {
				return nil
			}
		}
		return nil
	}
	s := newTestSender(t, rc, Options{
		Devices: []string{"d"}, TierC: paged, Now: clock.now,
		SiteHealth: func() ([]byte, error) { return []byte(`{"v":1}`), nil },
	})
	runSender(t, s)
	count := func() (tierC, siteHealth int) {
		rc.mu.Lock()
		defer rc.mu.Unlock()
		for _, r := range rc.got {
			switch r.path {
			case KindTierCDecisions.Path():
				tierC++
			case KindSiteHealth.Path():
				siteHealth++
			}
		}
		return
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		tc, sh := count()
		if tc+sh > RequestRate {
			t.Fatalf("%d requests in one window, over R", tc+sh)
		}
		if tc >= RequestRate-1 && sh >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d tier_c_decisions and %d site_health requests sent", tc, sh)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// The window is full: nothing more starts until it moves on.
	time.Sleep(200 * time.Millisecond)
	if tc, sh := count(); tc != RequestRate-1 || sh != 1 {
		t.Fatalf("%d tier_c_decisions and %d site_health in one window, want %d and 1", tc, sh, RequestRate-1)
	}
}

// TestRelayWaitsForAPlaceUnderR: a relay batch is not sent while the hop's
// window is full, and is sent once a place comes free.
func TestRelayWaitsForAPlaceUnderR(t *testing.T) {
	clock := newTestClock()
	rc := newReceiver(t, relayStored)
	a := newAnswers()
	s := relaySender(t, rc, []string{"a"}, a, clock.now)
	for range RequestRate {
		s.pace.acquire(context.Background(), KindSiteHealth)
	}
	runSender(t, s)
	if !s.SubmitRelayBatch("a", []byte(`{"a":0}`)) {
		t.Fatal("the batch was not held")
	}
	noRequestWithin(t, rc, 300*time.Millisecond, "a relay request in a full window")
	clock.advance(RequestRateWindow)
	s.pace.poke()
	if r := rc.next(t); string(r.body) != `{"a":0}` {
		t.Fatalf("sent %q once a place came free", r.body)
	}
	a.wait(t)
}

// TestARequestThePacerHoldsBackHoldsNoSlot: tier_c_decisions waiting at its
// share holds none of the MaxRequests slots, so the other kinds keep both.
func TestARequestThePacerHoldsBackHoldsNoSlot(t *testing.T) {
	clock := newTestClock()
	rc := newReceiver(t, storedAnswer)
	s := newTestSender(t, rc, Options{Now: clock.now, SiteHealth: func() ([]byte, error) { return nil, nil }})
	for range s.pace.tierCMax {
		s.pace.acquire(context.Background(), KindTierCDecisions)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		s.send(ctx, KindTierCDecisions, []byte(`{}`))
		close(done)
	}()
	time.Sleep(100 * time.Millisecond)
	if n := len(s.slots); n != 0 {
		t.Fatalf("%d slots held by a request the pacer holds back", n)
	}
	cancel()
	<-done
	noRequestWithin(t, rc, 50*time.Millisecond, "a request sent past its share")
}

// TestNoRelayRequestStartsWithoutAPlace: a relay batch that becomes
// sendable while the relay loop runs, here its back-off passing between two
// reads of a clock that moves on at every read, still waits for a place
// under R in a full window.
func TestNoRelayRequestStartsWithoutAPlace(t *testing.T) {
	clock := newTestClock()
	moving := func() time.Time {
		clock.advance(time.Millisecond)
		return clock.now()
	}
	rc := newReceiver(t, relayStored)
	s := relaySender(t, rc, []string{"a"}, newAnswers(), moving)
	for range RequestRate {
		s.pace.acquire(context.Background(), KindSiteHealth)
	}
	// The relay's first read is before the back-off ends and its next at
	// its end.
	s.relay.notBefore = clock.now().Add(2 * time.Millisecond)
	s.SubmitRelayBatch("a", []byte(`{"a":0}`))
	runSender(t, s)
	noRequestWithin(t, rc, 300*time.Millisecond, "a relay request without a place under R")
}

// TestAnAttemptWithNoResponseCounts: a send the receiver never answers
// still takes its place under R, as every retry does.
func TestAnAttemptWithNoResponseCounts(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}))
	t.Cleanup(server.Close)
	s, err := NewSender(Options{
		Endpoint: server.URL, ClientID: testClientID, Secret: testSecret, HTTPClient: server.Client(),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if _, sent := s.send(context.Background(), KindSiteHealth, []byte(`{}`)); sent {
			t.Fatal("a dropped connection was answered")
		}
		if n := len(s.pace.starts); n != i+1 {
			t.Fatalf("%d places taken after %d attempts with no response", n, i+1)
		}
	}
}
