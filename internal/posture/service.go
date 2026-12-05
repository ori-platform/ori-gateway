// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package posture

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// StoreBound is how long a write may be outstanding before the store is
// unwritten, and the least time between the starts of two write retries or
// two read retries.
const StoreBound = time.Second

// Store is the posture store file: gatewaystate.PostureStore.
type Store interface {
	Read() ([]byte, error)
	Write([]byte) error
}

// ServiceOptions configure a Service.
type ServiceOptions struct {
	Pins   Pins
	Store  Store
	Logger *slog.Logger
	// Drop is told of a message dropped because the gateway's own queue for
	// the posture topic is full: a Payload Volume drop, counted with the
	// family's others.
	Drop func(length int)
	// Now reads the gateway's clocks; time.Now when nil.
	Now func() time.Time
}

type message struct {
	device  string
	payload []byte
	wallMS  int64
	mono    time.Duration
}

type writeResult struct {
	generation uint64
	err        error
}

// Service receives posture records for one run. A broker callback hands it
// each message with Handle, which takes the receipt's clock readings and
// queues it; one goroutine, Run, judges the messages in arrival order and
// performs the store's reads and writes, at most one at a time, off the
// receive path. States and Unavailable may be called from any goroutine.
type Service struct {
	opts  ServiceOptions
	base  time.Time
	inbox chan message

	mu       sync.Mutex
	receiver *Receiver
	stopping bool
	running  bool
	// readAt is when the start's read of the store began.
	readAt time.Time

	idle     chan struct{}
	idleOnce sync.Once
	// wake tells Run that Stop was called, so an idle loop notices it.
	wake chan struct{}
}

// queuePerDevice bounds the messages waiting per configured device: the
// posture topic's volume bucket holds 5, so a full bucket fits with room.
const queuePerDevice = 8

// NewService reads the store once, synchronously, under the run's lock. A
// store that cannot be read or does not parse leaves every pinned device
// unknown(store_unavailable) and is retried by Run; the gateway still starts.
func NewService(opts ServiceOptions) (*Service, error) {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Drop == nil {
		opts.Drop = func(int) {}
	}
	receiver, err := NewReceiver(opts.Pins)
	if err != nil {
		return nil, err
	}
	s := &Service{
		opts:     opts,
		base:     opts.Now(),
		inbox:    make(chan message, queuePerDevice*(len(opts.Pins.Devices)+1)),
		receiver: receiver,
		idle:     make(chan struct{}),
		wake:     make(chan struct{}, 1),
	}
	s.readAt = opts.Now()
	if opts.Store == nil {
		// No key is pinned: no record reaches ordering, so nothing is held,
		// read or written.
		if len(opts.Pins.Keys) > 0 {
			return nil, fmt.Errorf("posture keys are pinned but no posture store is given")
		}
		_ = receiver.Load(nil, nil)
		return s, nil
	}
	data, readErr := opts.Store.Read()
	if err := receiver.Load(data, readErr); err != nil {
		opts.Logger.Warn("posture store unavailable: unreadable; every pinned device reads unknown until a read succeeds", "error", err)
	}
	return s, nil
}

// Handle queues one message from a posture topic, taking the receipt's wall
// and monotonic readings now, before it is queued. It never blocks: a full
// queue drops the message as a volume drop.
func (s *Service) Handle(topic string, payload []byte) {
	t := s.opts.Now()
	s.mu.Lock()
	stopping := s.stopping
	s.mu.Unlock()
	if stopping {
		return
	}
	msg := message{device: topicDevice(topic), payload: payload, wallMS: t.UnixMilli(), mono: t.Sub(s.base)}
	select {
	case s.inbox <- msg:
	default:
		s.opts.Drop(len(payload))
	}
}

func topicDevice(topic string) string {
	parts := strings.Split(topic, "/")
	if len(parts) == 4 && parts[0] == "ori" && parts[2] == "runtime" && parts[3] == "posture" {
		return parts[1]
	}
	return ""
}

// Unavailable reports whether the store is unavailable, so the gateway
// reports degraded.
func (s *Service) Unavailable() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.receiver.Unavailable()
}

// States judges every configured device's posture now.
func (s *Service) States() map[string]View {
	t := s.opts.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.receiver.States(t.UnixMilli(), t.Sub(s.base))
}

// Stop stops admitting messages and starting reads or writes. The returned
// channel closes once no write or read of the store is outstanding.
func (s *Service) Stop() <-chan struct{} {
	s.mu.Lock()
	s.stopping = true
	if !s.running {
		// Run never started, so nothing can be outstanding.
		s.idleOnce.Do(func() { close(s.idle) })
	}
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return s.idle
}

// Run judges queued messages and drives the store until ctx is done. Once
// Stop is called and nothing is outstanding it is idle, and returns when ctx
// ends, so a supervisor never sees it stop before the run is cancelled.
func (s *Service) Run(ctx context.Context) error {
	var (
		waiting    []*Candidate
		writeDone  = make(chan writeResult, 1)
		readDone   = make(chan readResult, 1)
		bound      *time.Timer
		boundC     <-chan time.Time
		retry      *time.Timer
		retryC     <-chan time.Time
		lastStart  = s.readAt
		writeGen   uint64
		writing    bool
		reading    bool
		logCounts  = time.NewTicker(time.Minute)
		lastCounts map[string]uint64
	)
	defer logCounts.Stop()
	markIdle := func() {
		s.mu.Lock()
		s.stopping = true
		s.idleOnce.Do(func() { close(s.idle) })
		s.mu.Unlock()
	}
	defer markIdle()
	idleUntilDone := func() error {
		markIdle()
		<-ctx.Done()
		return ctx.Err()
	}
	stopTimer := func(t *time.Timer) {
		if t != nil {
			t.Stop()
		}
	}
	defer func() { stopTimer(bound); stopTimer(retry) }()

	// next starts the store operation due, if any, under s.mu: a write of
	// changes the state in memory carries, a paced retry of an unwritten
	// store, or a paced read of an unreadable one.
	var next func()
	startWrite := func() {
		data, gen, err := s.receiver.StartWrite()
		lastStart = s.opts.Now()
		if err != nil {
			s.opts.Logger.Warn("posture store unavailable: a write could not be made", "error", err)
			next()
			return
		}
		writing, writeGen = true, gen
		bound = time.NewTimer(StoreBound)
		boundC = bound.C
		go func() { writeDone <- writeResult{generation: gen, err: s.opts.Store.Write(data)} }()
	}
	next = func() {
		if writing || reading || s.stopping || s.opts.Store == nil {
			return
		}
		stopTimer(retry)
		retryC = nil
		r := s.receiver
		switch {
		case r.Unreadable():
		case r.condition == storeUnwritten:
		case r.WriteDue():
			startWrite()
			return
		default:
			return
		}
		wait := StoreBound - s.opts.Now().Sub(lastStart)
		if lastStart.IsZero() || wait < 0 {
			wait = 0
		}
		retry = time.NewTimer(wait)
		retryC = retry.C
	}
	// judge orders the waiting candidates, in arrival order, against the
	// state in memory, then starts the write their changes need.
	judge := func() {
		for _, c := range waiting {
			s.receiver.Order(c)
		}
		waiting = nil
		next()
	}

	s.mu.Lock()
	if s.stopping {
		s.mu.Unlock()
		return idleUntilDone()
	}
	s.running = true
	next()
	s.mu.Unlock()
	// done is the run's cancellation, taken once: after it fires with a
	// store operation outstanding the loop stops selecting on it, so a closed
	// channel never keeps the loop spinning while the operation finishes.
	done := ctx.Done()
	for {
		s.mu.Lock()
		stopping := s.stopping
		s.mu.Unlock()
		if stopping && !writing && !reading {
			return idleUntilDone()
		}
		select {
		case <-s.wake:
			// The loop's head sees the stop and goes idle once nothing is
			// outstanding.
		case <-done:
			if !writing && !reading {
				return ctx.Err()
			}
			done = nil
			s.mu.Lock()
			s.stopping = true
			s.mu.Unlock()
		case msg := <-s.inbox:
			s.mu.Lock()
			if s.stopping {
				s.mu.Unlock()
				continue
			}
			c, _ := s.receiver.Check(msg.device, msg.payload, msg.wallMS, msg.mono)
			if c != nil {
				if writing && s.receiver.condition == storeAvailable {
					// It waits for the outstanding write, and is judged
					// when that write completes or reaches its bound.
					waiting = append(waiting, c)
				} else {
					waiting = append(waiting, c)
					judge()
				}
			}
			s.mu.Unlock()
		case res := <-writeDone:
			s.mu.Lock()
			writing = false
			stopTimer(bound)
			boundC = nil
			wasUnwritten := s.receiver.condition == storeUnwritten
			s.receiver.WriteDone(res.generation, res.err == nil)
			switch {
			case res.err != nil:
				s.opts.Logger.Warn("posture store unavailable: a write failed; every pinned device reads unknown until a write of the state in memory completes", "error", res.err)
			case wasUnwritten && !s.receiver.Unavailable():
				s.opts.Logger.Info("posture store available again")
			}
			judge()
			s.mu.Unlock()
		case <-boundC:
			s.mu.Lock()
			boundC = nil
			s.receiver.WriteBoundPassed(writeGen)
			s.opts.Logger.Warn("posture store unavailable: a write is still outstanding at its bound")
			judge()
			s.mu.Unlock()
		case <-retryC:
			s.mu.Lock()
			retryC = nil
			switch {
			case s.stopping || writing || reading:
			case s.receiver.Unreadable():
				reading = true
				lastStart = s.opts.Now()
				go func() {
					data, err := s.opts.Store.Read()
					readDone <- readResult{data: data, err: err}
				}()
			case s.receiver.condition == storeUnwritten:
				startWrite()
			}
			s.mu.Unlock()
		case res := <-readDone:
			s.mu.Lock()
			reading = false
			if err := s.receiver.Load(res.data, res.err); err == nil {
				s.opts.Logger.Info("posture store available again")
			}
			next()
			s.mu.Unlock()
		case <-logCounts.C:
			s.mu.Lock()
			counts := s.receiver.Counts()
			s.mu.Unlock()
			if !sameCounts(counts, lastCounts) {
				args := make([]any, 0, 2*len(counts))
				for reason, n := range counts {
					args = append(args, reason, n)
				}
				s.opts.Logger.Info("posture record counts since start", args...)
				lastCounts = counts
			}
		}
	}
}

type readResult struct {
	data []byte
	err  error
}

func sameCounts(a, b map[string]uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}
