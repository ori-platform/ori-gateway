// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package site

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"sync"
	"time"
)

// RetainedStoreBound is how long a write of the retained-critical store may
// be outstanding before the store is unwritten, and the least time between
// the starts of two write retries or two read retries: the posture store's
// write bound and retry cadence (gateway-config/v2 The retained-critical
// store).
const RetainedStoreBound = time.Second

// retainedStoreMaxBytes is the longest store, the posture store's bound.
const retainedStoreMaxBytes = 16777216

// RetainedStore is the retained-critical store file:
// gatewaystate.RetainedCriticalStore. Read returns nil for a store that does
// not exist.
type RetainedStore interface {
	Read() ([]byte, error)
	Write([]byte) error
}

// RetainedCriticalOptions configure a RetainedCritical.
type RetainedCriticalOptions struct {
	Registry *Registry
	Store    RetainedStore
	// Devices are gateway.device_ids: every write carries each one's sources,
	// and an entry read for any other device is discarded.
	Devices []string
	Logger  *slog.Logger
	// Now reads the clock the retry cadence is paced on; time.Now when nil.
	Now func() time.Time
}

// RetainedCritical carries each configured device's retained-critical
// sources across a gateway restart (gateway-config/v2 The retained-critical
// store). The registry projects every source the moment it accepts it, and
// never waits on the store; this writes the registry's state after each
// change, and restores what the store holds at the start. One goroutine, Run,
// performs the store's reads and writes, at most one at a time.
type RetainedCritical struct {
	opts       RetainedCriticalOptions
	configured map[string]struct{}

	mu sync.Mutex
	// unreadable holds while the store cannot be read; no write starts
	// meanwhile.
	unreadable bool
	// unwritten holds from a write that failed or passed its bound until a
	// write completes that carries the state held when it completes.
	unwritten bool
	// carried is the registry's generation the last write started with, or
	// that the last successful read found: a later generation is a change
	// no write has begun to carry.
	carried uint64
	// writeDue is a write the storage rules owe regardless of changes, after
	// a read that ends the store's unreadability.
	writeDue bool
	stopping bool
	running  bool
	readAt   time.Time

	idle     chan struct{}
	idleOnce sync.Once
	// wake tells Run of a change of the registry's sources or of Stop.
	wake chan struct{}
}

// NewRetainedCritical reads the store once, synchronously, under the run's
// lock, and restores what it holds into the registry. A store that cannot be
// read or does not parse is unreadable: the gateway still starts, reports
// degraded, and Run retries the read.
func NewRetainedCritical(opts RetainedCriticalOptions) (*RetainedCritical, error) {
	if opts.Registry == nil || opts.Store == nil {
		return nil, fmt.Errorf("retained-critical store needs a registry and a store")
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	r := &RetainedCritical{
		opts:       opts,
		configured: make(map[string]struct{}, len(opts.Devices)),
		idle:       make(chan struct{}),
		wake:       make(chan struct{}, 1),
	}
	for _, deviceID := range opts.Devices {
		r.configured[deviceID] = struct{}{}
	}
	opts.Registry.SetRetainedChanged(r.notify)
	r.readAt = opts.Now()
	data, err := opts.Store.Read()
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.loadLocked(data, err); err != nil {
		r.unreadable = true
		opts.Logger.Warn("retained-critical store unavailable: unreadable; no write starts until a read succeeds", "error", err)
	}
	return r, nil
}

// notify tells Run of a change. It never blocks.
func (r *RetainedCritical) notify() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// loadLocked decodes a store read and restores its entries, with r.mu held.
// A read that succeeds records the registry's generation as carried, since
// the store then holds what was restored from it.
func (r *RetainedCritical) loadLocked(data []byte, readErr error) error {
	if readErr != nil {
		return readErr
	}
	entries, err := decodeRetained(data)
	if err != nil {
		return err
	}
	var discarded []string
	for deviceID := range entries {
		if _, ok := r.configured[deviceID]; !ok {
			discarded = append(discarded, deviceID)
			delete(entries, deviceID)
		}
	}
	if len(discarded) > 0 {
		sort.Strings(discarded)
		r.opts.Logger.Warn("retained-critical store entries for devices not in gateway.device_ids discarded", "devices", discarded)
	}
	r.opts.Registry.RestoreRetainedCritical(entries)
	r.carried = r.opts.Registry.RetainedGeneration()
	return nil
}

// Unavailable reports whether the store is unreadable or unwritten, so the
// gateway reports degraded.
func (r *RetainedCritical) Unavailable() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.unreadable || r.unwritten
}

// Unreadable reports whether the store has not yet been read: until it is,
// the registry may lack a device's retained-critical sources.
func (r *RetainedCritical) Unreadable() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.unreadable
}

// Stop stops starting reads and writes. The returned channel closes once no
// read or write of the store is outstanding.
func (r *RetainedCritical) Stop() <-chan struct{} {
	r.mu.Lock()
	r.stopping = true
	if !r.running {
		// Run never started, so nothing can be outstanding.
		r.idleOnce.Do(func() { close(r.idle) })
	}
	r.mu.Unlock()
	r.notify()
	return r.idle
}

type retainedWrite struct {
	generation uint64
	err        error
}

type retainedRead struct {
	data []byte
	err  error
}

// Run drives the store until ctx is done. Once Stop is called and nothing is
// outstanding it is idle, and returns when ctx ends, so a supervisor never
// sees it stop before the run is cancelled.
func (r *RetainedCritical) Run(ctx context.Context) error {
	var (
		writeDone = make(chan retainedWrite, 1)
		readDone  = make(chan retainedRead, 1)
		bound     *time.Timer
		boundC    <-chan time.Time
		retry     *time.Timer
		retryC    <-chan time.Time
		lastStart = r.readAt
		writing   bool
		reading   bool
	)
	markIdle := func() {
		r.mu.Lock()
		r.stopping = true
		r.idleOnce.Do(func() { close(r.idle) })
		r.mu.Unlock()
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

	// startWrite writes every configured device's sources as the registry
	// holds them now, with r.mu held.
	startWrite := func() {
		entries, generation := r.opts.Registry.RetainedCritical(r.opts.Devices)
		r.carried, r.writeDue = generation, false
		lastStart = r.opts.Now()
		writing = true
		bound = time.NewTimer(RetainedStoreBound)
		boundC = bound.C
		data, err := encodeRetained(entries)
		go func() {
			if err == nil {
				err = r.opts.Store.Write(data)
			}
			writeDone <- retainedWrite{generation: generation, err: err}
		}()
	}
	// next starts the store operation due, if any, with r.mu held: a write
	// after a change, at once, or a paced retry of an unwritten store or a
	// paced read of an unreadable one.
	next := func() {
		if writing || reading || r.stopping {
			return
		}
		stopTimer(retry)
		retryC = nil
		switch {
		case r.unreadable, r.unwritten:
		case r.writeDue || r.opts.Registry.RetainedGeneration() != r.carried:
			startWrite()
			return
		default:
			return
		}
		wait := max(RetainedStoreBound-r.opts.Now().Sub(lastStart), 0)
		retry = time.NewTimer(wait)
		retryC = retry.C
	}

	r.mu.Lock()
	if r.stopping {
		r.mu.Unlock()
		return idleUntilDone()
	}
	r.running = true
	next()
	r.mu.Unlock()
	// done is the run's cancellation, taken once: after it fires with a
	// store operation outstanding the loop stops selecting on it, so a closed
	// channel never keeps the loop spinning while the operation finishes.
	done := ctx.Done()
	for {
		r.mu.Lock()
		stopping := r.stopping
		r.mu.Unlock()
		if stopping && !writing && !reading {
			return idleUntilDone()
		}
		select {
		case <-r.wake:
			r.mu.Lock()
			next()
			r.mu.Unlock()
		case <-done:
			if !writing && !reading {
				return ctx.Err()
			}
			done = nil
			r.mu.Lock()
			r.stopping = true
			r.mu.Unlock()
		case res := <-writeDone:
			r.mu.Lock()
			writing = false
			stopTimer(bound)
			boundC = nil
			switch {
			case res.err != nil:
				if !r.unwritten {
					r.opts.Logger.Warn("retained-critical store unavailable: a write failed; it is retried until a write of the state held completes", "error", res.err)
				}
				r.unwritten = true
			case r.unwritten && res.generation == r.opts.Registry.RetainedGeneration():
				r.unwritten = false
				r.opts.Logger.Info("retained-critical store available again")
			}
			next()
			r.mu.Unlock()
		case <-boundC:
			r.mu.Lock()
			boundC = nil
			if !r.unwritten {
				r.opts.Logger.Warn("retained-critical store unavailable: a write is still outstanding at its bound")
			}
			r.unwritten = true
			r.mu.Unlock()
		case <-retryC:
			r.mu.Lock()
			retryC = nil
			switch {
			case r.stopping || writing || reading:
			case r.unreadable:
				reading = true
				lastStart = r.opts.Now()
				go func() {
					data, err := r.opts.Store.Read()
					readDone <- retainedRead{data: data, err: err}
				}()
			case r.unwritten:
				startWrite()
			}
			r.mu.Unlock()
		case res := <-readDone:
			r.mu.Lock()
			reading = false
			if err := r.loadLocked(res.data, res.err); err == nil {
				// The write carries every source changed while the store
				// was unreadable.
				r.unreadable, r.writeDue = false, true
				r.opts.Logger.Info("retained-critical store readable again")
			}
			next()
			r.mu.Unlock()
		}
	}
}

// retainedFile is the store's encoding, the gateway's own: for each
// configured device with a source in force, which sources, and nothing else.
type retainedFile struct {
	V       int             `json:"v"`
	Devices []retainedEntry `json:"devices"`
}

type retainedEntry struct {
	DeviceID  string `json:"device_id"`
	Heartbeat bool   `json:"heartbeat,omitempty"`
	Export    bool   `json:"export,omitempty"`
}

const retainedVersion = 1

var errRetainedCorrupt = errors.New("retained-critical store does not parse")

func encodeRetained(entries map[string]RetainedSources) ([]byte, error) {
	file := retainedFile{V: retainedVersion, Devices: make([]retainedEntry, 0, len(entries))}
	for deviceID, sources := range entries {
		file.Devices = append(file.Devices, retainedEntry{DeviceID: deviceID, Heartbeat: sources.Heartbeat, Export: sources.Export})
	}
	sort.Slice(file.Devices, func(i, j int) bool { return file.Devices[i].DeviceID < file.Devices[j].DeviceID })
	data, err := json.Marshal(file)
	if err != nil {
		return nil, err
	}
	if len(data) > retainedStoreMaxBytes {
		return nil, fmt.Errorf("retained-critical store would be %d bytes, over %d", len(data), retainedStoreMaxBytes)
	}
	return data, nil
}

// decodeRetained reads a store; nil is a store that does not exist, which
// holds nothing. Anything that does not parse to a consistent state is
// corrupt, so the store is unreadable rather than read as partly empty.
func decodeRetained(data []byte) (map[string]RetainedSources, error) {
	entries := map[string]RetainedSources{}
	if data == nil {
		return entries, nil
	}
	if len(data) > retainedStoreMaxBytes {
		return nil, errRetainedCorrupt
	}
	var file retainedFile
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil || !atEOF(decoder) || file.V != retainedVersion || file.Devices == nil {
		return nil, errRetainedCorrupt
	}
	for _, item := range file.Devices {
		sources := RetainedSources{Heartbeat: item.Heartbeat, Export: item.Export}
		if item.DeviceID == "" || !sources.Any() {
			// The store holds only devices with a source in force.
			return nil, errRetainedCorrupt
		}
		if _, dup := entries[item.DeviceID]; dup {
			return nil, errRetainedCorrupt
		}
		entries[item.DeviceID] = sources
	}
	return entries, nil
}

// atEOF reports whether nothing but whitespace follows the decoded value.
// decoder.More reads a trailing '}' or ']' as the end of a value, so it is
// not enough here.
func atEOF(decoder *json.Decoder) bool {
	_, err := decoder.Token()
	return err == io.EOF
}
