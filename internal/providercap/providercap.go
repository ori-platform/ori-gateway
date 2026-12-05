// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package providercap bounds the provider calls one family makes at once,
// site-wide, and the requests waiting to make one. It is a counting semaphore
// and a count of waiters: nothing a runtime sends, and no configuration,
// raises either bound.
package providercap

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"
)

// ErrOverBound refuses a request that finds every slot taken and the waiting
// bound reached. The caller answers it at once through the family's existing
// correlated error response; it never waits.
var ErrOverBound = errors.New("providercap: waiting bound reached")

// logInterval paces the log: one line per family at most every second, as the
// ingress refusals are.
const logInterval = time.Second

// Limiter bounds one family's provider calls.
type Limiter struct {
	family string
	slots  chan struct{}
	logger *slog.Logger
	now    func() time.Time

	mu         sync.Mutex
	waiting    int
	maxWaiting int
	pending    counts
	loggedAt   time.Time
	flushing   bool
}

type counts struct {
	waited, timedOut, overBound uint64
}

// New returns a Limiter for family that admits active calls at once and at
// most waiting requests waiting for one. Both must be positive. Waits and
// refusals are logged by family only, through logger.
func New(family string, active, waiting int, logger *slog.Logger) *Limiter {
	if active < 1 || waiting < 1 {
		panic("providercap: bounds must be positive")
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Limiter{
		family:     family,
		slots:      make(chan struct{}, active),
		maxWaiting: waiting,
		logger:     logger,
		now:        time.Now,
	}
}

// Acquire takes a slot, waiting for one until budget ends, and returns the
// function that frees it, which the caller must call exactly once on every
// exit. budget is the request's own deadline, created before the call from
// request, so the wait and the provider call spend one deadline: taking a slot
// never restarts it. A request over the waiting bound gets ErrOverBound at
// once; one whose budget ends first gets budget's error.
//
// request is the context the budget derives from. Cancelling it cancels the
// budgets derived from it one at a time, so a slot freed by one cancelled call
// can reach a waiter whose budget is not cancelled yet: a slot is therefore
// never used once request has ended, and that waiter gets request's error.
func (l *Limiter) Acquire(request, budget context.Context) (release func(), err error) {
	ctx := budget
	if err := ended(request, budget); err != nil {
		return nil, err
	}
	free := func() { <-l.slots }
	select {
	case l.slots <- struct{}{}:
		return free, nil
	default:
	}
	l.mu.Lock()
	if l.waiting >= l.maxWaiting {
		l.mu.Unlock()
		l.record(func(c *counts) { c.overBound++ })
		return nil, ErrOverBound
	}
	l.waiting++
	l.mu.Unlock()
	l.record(func(c *counts) { c.waited++ })
	defer func() {
		l.mu.Lock()
		l.waiting--
		l.mu.Unlock()
	}()
	select {
	case l.slots <- struct{}{}:
		// A slot and the end of the budget, or the stop, can be ready
		// together; select picks either. The slot is never used then.
		if err := ended(request, budget); err != nil {
			free()
			if errors.Is(err, context.DeadlineExceeded) {
				l.record(func(c *counts) { c.timedOut++ })
			}
			return nil, err
		}
		return free, nil
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			l.record(func(c *counts) { c.timedOut++ })
		}
		return nil, ctx.Err()
	}
}

// ended is the error of request or budget, whichever has ended. request's
// error is set before any budget derived from it is cancelled, so it is the
// one a slot freed by the stop can find already set.
func ended(request, budget context.Context) error {
	if err := request.Err(); err != nil {
		return err
	}
	return budget.Err()
}

// Waiting reports how many requests are waiting for a slot.
func (l *Limiter) Waiting() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.waiting
}

func (l *Limiter) record(add func(*counts)) {
	l.mu.Lock()
	add(&l.pending)
	if l.flushing {
		l.mu.Unlock()
		return
	}
	if wait := l.loggedAt.Add(logInterval).Sub(l.now()); wait > 0 {
		l.flushing = true
		l.mu.Unlock()
		time.AfterFunc(wait, l.flush)
		return
	}
	line := l.takeLocked()
	l.mu.Unlock()
	l.write(line)
}

func (l *Limiter) flush() {
	l.mu.Lock()
	l.flushing = false
	line := l.takeLocked()
	l.mu.Unlock()
	l.write(line)
}

func (l *Limiter) takeLocked() counts {
	line := l.pending
	l.pending = counts{}
	l.loggedAt = l.now()
	return line
}

func (l *Limiter) write(line counts) {
	if line == (counts{}) {
		return
	}
	l.logger.Warn("provider capacity reached; requests waited for a provider slot",
		"family", l.family, "waited", line.waited,
		"answered_timeout", line.timedOut, "answered_over_bound", line.overBound)
}
