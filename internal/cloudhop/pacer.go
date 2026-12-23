// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package cloudhop

import (
	"context"
	"sync"
	"time"
)

// The hop's request rate, gateway-cloud-hop/v2 Bounds, Request rate, R. Each is
// a constant of the release; no setting changes one.
const (
	// RequestRate is R: the most requests the gateway starts on the hop, over
	// every kind, in any RequestRateWindow of its send time.
	RequestRate       = 192
	RequestRateWindow = 60 * time.Second
)

// pacer holds the hop to RequestRate. Every attempt takes a place the moment
// it starts, whatever its answer. tier_c_decisions is best effort: it takes a
// place only while no other kind waits for one, and only while its own
// places in the window leave the other kinds' share, reserve, free.
type pacer struct {
	now func() time.Time
	// tierCMax is the most places tier_c_decisions holds in the window:
	// RequestRate less the other enabled kinds' most, never below one.
	tierCMax int

	mu sync.Mutex
	// starts are the window's start times, oldest first, and tierC those of
	// tier_c_decisions; each holds at most RequestRate.
	starts []time.Time
	tierC  []time.Time
	// waiting counts the requests of other kinds waiting for a place.
	waiting int
	// changed is closed, and replaced, when a waiter of another kind leaves.
	changed chan struct{}
}

func newPacer(now func() time.Time, reserve int) *pacer {
	return &pacer{now: now, tierCMax: max(RequestRate-reserve, 1), changed: make(chan struct{})}
}

// reserveFor is the most requests the kinds other than tier_c_decisions start
// in any RequestRateWindow, from their own schedules: site_health once every
// 60 s, node_state 6 a device, site_binding once and time_assertion 6 times,
// and record_relay RelayRatePerDevice a runtime. A retry waits at least its
// kind's schedule, so none adds to it.
func reserveFor(opts Options) int {
	window := int(RequestRateWindow / time.Second)
	n := 0
	if opts.SiteHealth != nil {
		n += window / int(SiteHealthInterval/time.Second)
	}
	if opts.NodeState {
		n += len(runtimes(opts)) * (window / int(NodeStateInterval/time.Second))
	}
	if opts.Binding != nil {
		n += window/int(BindingInterval/time.Second) + window/int(TimeAssertionInterval/time.Second)
	}
	if len(opts.RelayDevices) > 0 && opts.RelayAnswer != nil {
		n += len(opts.RelayDevices) * RelayRatePerDevice
	}
	return n
}

// runtimes are the runtime devices the options name, each once:
// gateway.device_ids, which the hop holds as RelayDevices and Devices.
func runtimes(opts Options) map[string]struct{} {
	set := map[string]struct{}{}
	for _, d := range append(append([]string(nil), opts.RelayDevices...), opts.Devices...) {
		set[d] = struct{}{}
	}
	return set
}

// prune drops the starts that have left the window at now.
func prune(times []time.Time, now time.Time) []time.Time {
	i := 0
	for i < len(times) && now.Sub(times[i]) >= RequestRateWindow {
		i++
	}
	return times[i:]
}

// acquire waits for a place for one attempt of kind and takes it. It reports
// false, taking none, when ctx ends first.
func (p *pacer) acquire(ctx context.Context, kind Kind) bool {
	for {
		if !p.wait(ctx, kind) {
			return false
		}
		if p.take(kind) {
			return true
		}
	}
}

// free reports, under mu, whether kind may take a place at now, and if not,
// how long until time alone may free one, or -1 when only another kind's
// waiter leaving can.
func (p *pacer) free(kind Kind, now time.Time) (bool, time.Duration) {
	p.starts = prune(p.starts, now)
	p.tierC = prune(p.tierC, now)
	best := kind == KindTierCDecisions
	if len(p.starts) < RequestRate && (!best || p.waiting == 0 && len(p.tierC) < p.tierCMax) {
		return true, 0
	}
	wake := time.Duration(-1)
	if len(p.starts) >= RequestRate {
		wake = RequestRateWindow - now.Sub(p.starts[0])
	}
	if best && len(p.tierC) >= p.tierCMax {
		if w := RequestRateWindow - now.Sub(p.tierC[0]); wake < 0 || w < wake {
			wake = w
		}
	}
	return false, wake
}

// take takes a place for one attempt of kind if one is free now, and
// reports whether it did.
func (p *pacer) take(kind Kind) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	ok, _ := p.free(kind, now)
	if ok {
		p.starts = append(p.starts, now)
		if kind == KindTierCDecisions {
			p.tierC = append(p.tierC, now)
		}
	}
	return ok
}

// wait waits until a place is free for kind, taking none, so a request
// waits for its place before it holds a request slot. It reports false when
// ctx ends first. A request of another kind than tier_c_decisions counts as
// waiting meanwhile, and tier_c_decisions yields to it.
func (p *pacer) wait(ctx context.Context, kind Kind) bool {
	if kind != KindTierCDecisions {
		p.mu.Lock()
		p.waiting++
		p.mu.Unlock()
		defer func() {
			p.mu.Lock()
			p.waiting--
			close(p.changed)
			p.changed = make(chan struct{})
			p.mu.Unlock()
		}()
	}
	for {
		p.mu.Lock()
		ok, wake := p.free(kind, p.now())
		changed := p.changed
		p.mu.Unlock()
		if ok {
			return true
		}
		var (
			t     *time.Timer
			timer <-chan time.Time
		)
		if wake >= 0 {
			t = time.NewTimer(wake)
			timer = t.C
		}
		select {
		case <-ctx.Done():
		case <-changed:
		case <-timer:
		}
		if t != nil {
			t.Stop()
		}
		if ctx.Err() != nil {
			return false
		}
	}
}
