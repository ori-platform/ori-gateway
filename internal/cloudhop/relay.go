// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package cloudhop

import (
	"context"
	"sync"
	"time"
)

// The record relay's bounds, gateway-cloud-hop/v2 Relay bounds. Each is a
// constant of the release; no setting changes one.
const (
	// MaxRelayRequests is the most record_relay requests in flight, a pool
	// apart from MaxRequests: neither borrows a place from the other.
	MaxRelayRequests = 2
	// MaxRelayHeldPerDevice is the most batches the gateway holds for one
	// runtime, waiting or in flight: the runtime's window.
	MaxRelayHeldPerDevice = 4
	// MaxRelayDevices is the most runtimes of a site that relay, and
	// MaxRelayHeld the most batches the gateway holds in all, so its memory
	// for the relay is at most MaxRelayHeld × MaxBodyBytes.
	MaxRelayDevices = 8
	MaxRelayHeld    = MaxRelayDevices * MaxRelayHeldPerDevice
	// RelayRatePerDevice is the most record_relay requests for one runtime
	// in any RelayRateWindow of the gateway's send time.
	RelayRatePerDevice = 16
	RelayRateWindow    = 60 * time.Second
)

// RelayAnswer receives a stored record_relay answer for device: the exact
// bytes of the whole 200 body, to carry to the runtime unchanged.
type RelayAnswer func(ctx context.Context, device string, answer []byte)

// relayState holds each runtime's waiting batches, in memory only, while
// they are in flight: nothing of a batch is written or kept past its
// exchange, under No custody.
type relayState struct {
	devices []string
	answer  RelayAnswer
	slots   chan struct{}

	mu sync.Mutex
	// waiting holds each device's batches not yet sent, in arrival order,
	// and held counts each device's batches waiting or in flight.
	waiting map[string][][]byte
	held    map[string]int
	total   int
	// sends are each device's send times within the rate window, oldest
	// first.
	sends map[string][]time.Time
	// next is the device the next turn starts from.
	next int
	// notBefore is the relay kind's back-off: no relay send starts before
	// it.
	notBefore time.Time
	backoff   retry
	signal    chan struct{}
}

func newRelayState(devices []string, answer RelayAnswer) *relayState {
	return &relayState{
		devices: append([]string(nil), devices...),
		answer:  answer,
		slots:   make(chan struct{}, MaxRelayRequests),
		waiting: map[string][][]byte{},
		held:    map[string]int{},
		sends:   map[string][]time.Time{},
		signal:  make(chan struct{}, 1),
	}
}

// SubmitRelayBatch takes batch, one relay batch's exact bytes that the
// gateway admitted from device's batch topic, to send as one record_relay
// request. It never blocks. It reports false, holding nothing, when the
// relay is off, device does not relay, the batch is over the body bound,
// or the runtime's window or the gateway's held bound is full: the runtime
// sends the records again under their identity.
func (s *Sender) SubmitRelayBatch(device string, batch []byte) bool {
	if s == nil || s.relay == nil || len(batch) > MaxBodyBytes {
		return false
	}
	r := s.relay
	r.mu.Lock()
	_, relays := r.held[device]
	if !relays || r.held[device] >= MaxRelayHeldPerDevice || r.total >= MaxRelayHeld {
		r.mu.Unlock()
		return false
	}
	r.waiting[device] = append(r.waiting[device], append([]byte(nil), batch...))
	r.held[device]++
	r.total++
	r.mu.Unlock()
	r.wake()
	return true
}

func (r *relayState) wake() {
	select {
	case r.signal <- struct{}{}:
	default:
	}
}

// release ends one of device's batches, sent or not.
func (r *relayState) release(device string) {
	r.mu.Lock()
	r.held[device]--
	r.total--
	r.mu.Unlock()
	r.wake()
}

// ready reports whether take would return a batch at now.
func (r *relayState) ready(now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now.Before(r.notBefore) {
		return false
	}
	for _, device := range r.devices {
		if len(r.waiting[device]) == 0 {
			continue
		}
		n := 0
		for _, at := range r.sends[device] {
			if now.Sub(at) < RelayRateWindow {
				n++
			}
		}
		if n < RelayRatePerDevice {
			return true
		}
	}
	return false
}

// take returns the next batch to send and its device: the runtimes with a
// batch waiting are served in turn, one batch each, skipping one that has
// sent RelayRatePerDevice requests in the last RelayRateWindow. When none
// may go it returns how long until one may, or -1 for none waiting.
func (r *relayState) take(now time.Time) (string, []byte, time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now.Before(r.notBefore) {
		for _, d := range r.devices {
			if len(r.waiting[d]) > 0 {
				return "", nil, r.notBefore.Sub(now)
			}
		}
		return "", nil, -1
	}
	wake := time.Duration(-1)
	for i := range r.devices {
		device := r.devices[(r.next+i)%len(r.devices)]
		if len(r.waiting[device]) == 0 {
			continue
		}
		sends := r.sends[device]
		for len(sends) > 0 && now.Sub(sends[0]) >= RelayRateWindow {
			sends = sends[1:]
		}
		r.sends[device] = sends
		if len(sends) >= RelayRatePerDevice {
			if w := RelayRateWindow - now.Sub(sends[0]); wake < 0 || w < wake {
				wake = w
			}
			continue
		}
		// The queue keeps no reference to a batch it hands on, and an
		// empty queue none to its array, so a sent batch is held only by
		// its exchange.
		queue := r.waiting[device]
		batch := queue[0]
		queue[0] = nil
		if len(queue) == 1 {
			delete(r.waiting, device)
		} else {
			r.waiting[device] = queue[1:]
		}
		r.sends[device] = append(sends, now)
		r.next = (r.next + i + 1) % len(r.devices)
		return device, batch, 0
	}
	return "", nil, wake
}

// settle applies a relay answer to the kind's back-off: a stored answer
// resets the doubling, and any other, or none, delays the next relay send by
// the doubling back-off or an honoured Retry-After. No answer shortens a
// wait already set: two exchanges settle in either order.
func (r *relayState) settle(now time.Time, v Verdict, sent bool) {
	r.mu.Lock()
	if at := now.Add(r.backoff.after(v, sent, 0)); at.After(r.notBefore) {
		r.notBefore = at
	}
	r.mu.Unlock()
}

// runRelay sends the waiting batches, at most MaxRelayRequests at once, and
// hands each stored answer on. A batch not stored is dropped, never sent
// again by the gateway. It returns once ctx ends and every exchange it
// started has ended.
func (s *Sender) runRelay(ctx context.Context) {
	r := s.relay
	var wg sync.WaitGroup
	defer wg.Wait()
	for ctx.Err() == nil {
		select {
		case r.slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		// A batch that may go waits for its place under R before it is
		// taken, so its runtime's rate counts the time it starts. A place
		// taken when none is left to send by then stays counted.
		if r.ready(s.now()) && !s.pace.acquire(ctx, KindRecordRelay) {
			<-r.slots
			return
		}
		device, batch, wait := r.take(s.now())
		if batch == nil {
			<-r.slots
			var (
				t     *time.Timer
				timer <-chan time.Time
			)
			if wait >= 0 {
				t = time.NewTimer(wait)
				timer = t.C
			}
			select {
			case <-ctx.Done():
			case <-r.signal:
			case <-timer:
			}
			if t != nil {
				t.Stop()
			}
			continue
		}
		wg.Go(func() {
			defer func() { <-r.slots }()
			defer r.release(device)
			v, sent := s.exchangeAndClass(ctx, KindRecordRelay, batch)
			r.settle(s.now(), v, sent)
			if sent && v.Stored && ctx.Err() == nil {
				r.answer(ctx, device, v.Answer)
			}
		})
	}
}
