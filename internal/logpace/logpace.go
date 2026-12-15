// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package logpace bounds how many lines a stream of outcomes writes: one line
// per message and key at most each interval. The first in an interval is
// written at once with its detail; the rest are counted and written as one
// line, with the count, when the interval ends. A backlog therefore costs a
// bounded number of lines, never one per outcome. Records go through
// asynclog, so a logger that blocks never holds the caller (GW-6).
package logpace

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/ori-platform/ori-gateway/internal/asynclog"
)

// Interval is how often a line of one message and key is written at most.
const Interval = 10 * time.Second

// Pacer paces one component's outcome lines. Every key attribute must come
// from a closed set (a configured device, an outcome, a reason, a status), so
// the keys it tracks stay bounded.
type Pacer struct {
	log      *slog.Logger
	logs     *asynclog.Queue
	now      func() time.Time
	after    func(time.Duration, func())
	interval time.Duration

	mu      sync.Mutex
	pending map[string]*pending
}

type pending struct {
	level    slog.Level
	msg      string
	key      []slog.Attr
	count    uint64
	loggedAt time.Time
	waiting  bool
}

// New returns a pacer writing through logger; nil logs to slog.Default.
func New(logger *slog.Logger, droppedMessage string) *Pacer {
	if logger == nil {
		logger = slog.Default()
	}
	queued, logs := asynclog.New(logger.Handler(), droppedMessage)
	return &Pacer{
		log: queued, logs: logs, now: time.Now, after: func(d time.Duration, f func()) { time.AfterFunc(d, f) },
		interval: Interval, pending: map[string]*pending{},
	}
}

// Log writes msg with key and detail now, unless a line of the same msg and
// key was written within the interval. Then it is counted, and the interval's
// end writes one line with key and the count, without detail.
func (p *Pacer) Log(level slog.Level, msg string, key []slog.Attr, detail ...slog.Attr) {
	if p == nil {
		return
	}
	id := identity(level, msg, key)
	p.mu.Lock()
	entry := p.pending[id]
	if entry == nil {
		entry = &pending{level: level, msg: msg, key: key}
		p.pending[id] = entry
	}
	now := p.now()
	if entry.waiting || (!entry.loggedAt.IsZero() && now.Sub(entry.loggedAt) < p.interval) {
		entry.count++
		if !entry.waiting {
			entry.waiting = true
			p.after(entry.loggedAt.Add(p.interval).Sub(now), func() { p.flush(id) })
		}
		p.mu.Unlock()
		return
	}
	entry.loggedAt = now
	p.mu.Unlock()
	p.log.LogAttrs(context.Background(), level, msg, append(append([]slog.Attr{}, key...), detail...)...)
}

// flush writes the count gathered since the last line of id.
func (p *Pacer) flush(id string) {
	p.mu.Lock()
	entry := p.pending[id]
	count := entry.count
	entry.count, entry.waiting, entry.loggedAt = 0, false, p.now()
	p.mu.Unlock()
	if count == 0 {
		return
	}
	attrs := append(append([]slog.Attr{}, entry.key...), slog.Uint64("count", count))
	p.log.LogAttrs(context.Background(), entry.level, entry.msg, attrs...)
}

func identity(level slog.Level, msg string, key []slog.Attr) string {
	var b strings.Builder
	b.WriteString(level.String())
	b.WriteByte(0)
	b.WriteString(msg)
	for _, a := range key {
		b.WriteByte(0)
		b.WriteString(a.Key)
		b.WriteByte('=')
		b.WriteString(a.Value.String())
	}
	return b.String()
}
