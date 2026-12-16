// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package nodestate

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ori-platform/ori-gateway/internal/posture"
)

// Options configure a Receiver.
type Options struct {
	// Pins are the configured devices and the keys posture.runtime_keys pins.
	Pins posture.Pins
	// Send takes each accepted record: its topic's device and its exact
	// bytes, which the callee must not change. It is called in the order
	// records are accepted and must not block.
	Send   func(device string, record []byte)
	Logger *slog.Logger
}

type entryKey struct {
	device string
	key    posture.Recognised
}

// held is the accepted record of one device and recognised key.
type held struct {
	bytes     []byte
	boot, seq uint64
}

// Receiver is node-state/v1's gateway receiver for one run: the checks, the
// held record of each device and recognised key, in memory only, and the
// counts by reason. Its methods are safe for concurrent use.
type Receiver struct {
	pins   posture.Pins
	send   func(string, []byte)
	logger *slog.Logger

	mu     sync.Mutex
	held   map[entryKey]held
	counts map[string]uint64
}

// New returns a receiver that holds no record. Every pinned key must be
// admitted under ed25519-key-admission/v1 and belong to a configured device.
func New(opts Options) (*Receiver, error) {
	for device, key := range opts.Pins.Keys {
		if clause := key.Admission(); clause != "" {
			return nil, fmt.Errorf("posture key for %q is not admitted: %s", device, clause)
		}
		if !slices.Contains(opts.Pins.Devices, device) {
			return nil, fmt.Errorf("posture key pinned for unconfigured device %q", device)
		}
	}
	if opts.Send == nil {
		return nil, fmt.Errorf("node-state receiver needs a sender")
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Receiver{
		pins: opts.Pins, send: opts.Send, logger: logger,
		held: map[entryKey]held{}, counts: map[string]uint64{},
	}, nil
}

// Handle judges one message from a node-state topic: a broker handler.
// Checks 1 and 2 ran in the broker wrapper.
func (r *Receiver) Handle(topic string, payload []byte) {
	r.Receive(topicDevice(topic), payload)
}

func topicDevice(topic string) string {
	parts := strings.Split(topic, "/")
	if len(parts) == 4 && parts[0] == "ori" && parts[2] == "runtime" && parts[3] == "node-state" {
		return parts[1]
	}
	return ""
}

// Receive applies checks 3 to 10 to a message on topicDevice's node-state
// topic and returns its refusal reason or verdict, which it counts. Only an
// accepted record replaces the held record, and only an accepted record is
// sent. Nothing is answered.
func (r *Receiver) Receive(topicDevice string, payload []byte) string {
	rec, key, reason := Judge(r.pins, topicDevice, payload)
	r.mu.Lock()
	defer r.mu.Unlock()
	if reason != "" {
		r.counts[reason]++
		return reason
	}
	k := entryKey{device: rec.DeviceID, key: key.Recognised()}
	verdict := VerdictAccepted
	if h, ok := r.held[k]; ok {
		switch {
		case rec.BootGeneration != h.boot:
			if rec.BootGeneration < h.boot {
				verdict = VerdictLowerTuple
			}
		case rec.NodeStateSeq < h.seq:
			verdict = VerdictLowerTuple
		case rec.NodeStateSeq == h.seq:
			if string(rec.Bytes) == string(h.bytes) {
				verdict = VerdictReplayed
			} else {
				verdict = VerdictConflict
			}
		}
	}
	r.counts[verdict]++
	if verdict == VerdictAccepted {
		record := append([]byte(nil), rec.Bytes...)
		r.held[k] = held{bytes: record, boot: rec.BootGeneration, seq: rec.NodeStateSeq}
		r.send(rec.DeviceID, record)
	}
	return verdict
}

// Counts returns the refusals and check 10 verdicts counted since the
// receiver started, by reason: no device and no part of a record.
func (r *Receiver) Counts() map[string]uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return maps.Clone(r.counts)
}

// countsInterval is how often changed counts are logged.
const countsInterval = time.Minute

// Run logs the counts once a minute when they changed, until ctx ends.
func (r *Receiver) Run(ctx context.Context) error {
	ticker := time.NewTicker(countsInterval)
	defer ticker.Stop()
	var last map[string]uint64
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			counts := r.Counts()
			if maps.Equal(counts, last) {
				continue
			}
			args := make([]any, 0, 2*len(counts))
			for _, reason := range slices.Sorted(maps.Keys(counts)) {
				args = append(args, reason, counts[reason])
			}
			r.logger.Info("node-state record counts since start", args...)
			last = counts
		}
	}
}
