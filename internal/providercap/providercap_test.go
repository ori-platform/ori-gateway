// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package providercap

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestTheWaitingBoundRefusesAtOnceAndFreesOnExit(t *testing.T) {
	l := New("reasoning_request", 1, 1, slog.New(slog.DiscardHandler))
	release, err := l.Acquire(context.Background(), context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	waiting := make(chan error, 1)
	go func() { _, err := l.Acquire(ctx, ctx); waiting <- err }()
	for l.Waiting() != 1 {
		time.Sleep(time.Millisecond)
	}
	if _, err := l.Acquire(context.Background(), context.Background()); !errors.Is(err, ErrOverBound) {
		t.Fatalf("over the waiting bound: %v, want ErrOverBound", err)
	}
	cancel()
	if err := <-waiting; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled waiter: %v", err)
	}
	if l.Waiting() != 0 {
		t.Fatalf("waiting = %d after the waiter left", l.Waiting())
	}
	release()
	if release2, err := l.Acquire(context.Background(), context.Background()); err != nil {
		t.Fatalf("slot not freed: %v", err)
	} else {
		release2()
	}
}

func TestWaitsAreLoggedPacedByFamilyOnly(t *testing.T) {
	logs := &syncBuffer{}
	l := New("enrichment_request", 1, 1, slog.New(slog.NewTextHandler(logs, nil)))
	now := time.Unix(1000, 0)
	var mu sync.Mutex
	l.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	release, err := l.Acquire(context.Background(), context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	// Many refusals inside one interval log once, then once more when the
	// interval ends, with the counts.
	for range 50 {
		ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
		_, _ = l.Acquire(ctx, ctx)
		cancel()
	}
	if got := strings.Count(logs.String(), "provider capacity"); got > 2 {
		t.Fatalf("%d log lines for one burst, want it paced:\n%s", got, logs.String())
	}
	out := logs.String()
	if !strings.Contains(out, "family=enrichment_request") {
		t.Fatalf("log names no family:\n%s", out)
	}
	for _, forbidden := range []string{"device", "request_id", "proposal", "topic"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("log carries %q:\n%s", forbidden, out)
		}
	}
}

// TestASlotIsNeverUsedOnceTheRequestHasEnded: cancelling a request cancels
// the budgets derived from it one at a time, so a waiter can be handed a slot
// while its own budget is still live. The waiter whose request has ended
// frees that slot and gets the request's error; the slot goes to no provider
// call.
func TestASlotIsNeverUsedOnceTheRequestHasEnded(t *testing.T) {
	l := New("reasoning_request", 1, 1, slog.New(slog.DiscardHandler))
	holder, err := l.Acquire(context.Background(), context.Background())
	if err != nil {
		t.Fatal(err)
	}
	request, stop := context.WithCancel(context.Background())
	// A budget the stop has not reached yet.
	budget := context.Background()
	got := make(chan error, 1)
	go func() {
		release, err := l.Acquire(request, budget)
		if release != nil {
			release()
		}
		got <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for l.Waiting() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("the request never waited")
		}
		time.Sleep(time.Millisecond)
	}
	stop()
	holder()
	if err := <-got; !errors.Is(err, context.Canceled) {
		t.Fatalf("Acquire after the request ended = %v, want context.Canceled", err)
	}
	// The slot was freed: another request takes it at once.
	release, err := l.Acquire(context.Background(), context.Background())
	if err != nil {
		t.Fatalf("the slot was not freed: %v", err)
	}
	release()
	// A request that has already ended never waits.
	if _, err := l.Acquire(request, budget); !errors.Is(err, context.Canceled) {
		t.Fatalf("Acquire for an ended request = %v, want context.Canceled", err)
	}
}
