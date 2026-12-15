// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package logpace

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

type clock struct {
	mu     sync.Mutex
	now    time.Time
	timers []func()
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }

func (c *clock) After(_ time.Duration, f func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.timers = append(c.timers, f)
}

// fire advances the clock by d and runs every timer set so far.
func (c *clock) fire(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	timers := c.timers
	c.timers = nil
	c.mu.Unlock()
	for _, f := range timers {
		f()
	}
}

type buffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func newTestPacer(t *testing.T) (*Pacer, *clock, func() []map[string]any) {
	t.Helper()
	out := &buffer{}
	c := &clock{now: time.Unix(1_700_000_000, 0)}
	p := New(slog.New(slog.NewJSONHandler(out, nil)), "test lines dropped")
	p.now, p.after = c.Now, c.After
	lines := func() []map[string]any {
		if !p.logs.Flush(time.Second) {
			t.Fatal("the log queue did not drain")
		}
		out.mu.Lock()
		defer out.mu.Unlock()
		var got []map[string]any
		for line := range strings.SplitSeq(strings.TrimSpace(out.buf.String()), "\n") {
			if line == "" {
				continue
			}
			var m map[string]any
			if err := json.Unmarshal([]byte(line), &m); err != nil {
				t.Fatal(err)
			}
			got = append(got, m)
		}
		return got
	}
	return p, c, lines
}

// TestABurstWritesTheFirstLineThenOneCount: N outcomes of one key in an
// interval write the first at once, with its detail, and one line with the
// count of the rest when the interval ends.
func TestABurstWritesTheFirstLineThenOneCount(t *testing.T) {
	p, c, lines := newTestPacer(t)
	key := []slog.Attr{slog.String("device_id", "dev-01"), slog.String("outcome", "stored")}
	for i := range 100 {
		p.Log(slog.LevelInfo, "forward stored", key, slog.Int("n", i))
	}
	got := lines()
	if len(got) != 1 || got[0]["n"] != float64(0) || got[0]["device_id"] != "dev-01" {
		t.Fatalf("before the interval ends: %v", got)
	}
	c.fire(Interval)
	got = lines()
	if len(got) != 2 || got[1]["count"] != float64(99) || got[1]["n"] != nil || got[1]["outcome"] != "stored" {
		t.Fatalf("after the interval: %v", got)
	}
	// Nothing more is pending: a later fire writes nothing.
	c.fire(Interval)
	if got = lines(); len(got) != 2 {
		t.Fatalf("an empty interval wrote a line: %v", got)
	}
}

// TestAnOutcomeAfterTheIntervalIsWrittenAtOnce: once the interval has passed
// since the last line, the next outcome is written at once.
func TestAnOutcomeAfterTheIntervalIsWrittenAtOnce(t *testing.T) {
	p, c, lines := newTestPacer(t)
	key := []slog.Attr{slog.String("kind", "site_health")}
	p.Log(slog.LevelInfo, "stored", key)
	c.fire(Interval)
	p.Log(slog.LevelInfo, "stored", key, slog.String("detail", "second"))
	if got := lines(); len(got) != 2 || got[1]["detail"] != "second" {
		t.Fatalf("lines = %v", got)
	}
}

// TestKeysArePacedApart: a different key, message or level is its own line.
func TestKeysArePacedApart(t *testing.T) {
	p, _, lines := newTestPacer(t)
	a := []slog.Attr{slog.String("device_id", "dev-01")}
	b := []slog.Attr{slog.String("device_id", "dev-02")}
	p.Log(slog.LevelInfo, "m", a)
	p.Log(slog.LevelInfo, "m", b)
	p.Log(slog.LevelInfo, "other", a)
	p.Log(slog.LevelWarn, "m", a)
	p.Log(slog.LevelInfo, "m", a)
	if got := lines(); len(got) != 4 {
		t.Fatalf("lines = %d, want 4: %v", len(got), got)
	}
}

// TestANilPacerLogsNothing: a component built without a pacer never fails.
func TestANilPacerLogsNothing(t *testing.T) {
	var p *Pacer
	p.Log(slog.LevelInfo, "m", nil)
}

type blockingHandler struct{ release chan struct{} }

func (h blockingHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h blockingHandler) Handle(context.Context, slog.Record) error {
	<-h.release
	return nil
}
func (h blockingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h blockingHandler) WithGroup(string) slog.Handler      { return h }

// TestALoggerThatBlocksNeverHoldsTheCaller: Log and the interval's count line
// return while the destination accepts nothing (GW-6).
func TestALoggerThatBlocksNeverHoldsTheCaller(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	c := &clock{now: time.Unix(1_700_000_000, 0)}
	p := New(slog.New(blockingHandler{release: release}), "test lines dropped")
	p.now, p.after = c.Now, c.After
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 2000 {
			p.Log(slog.LevelInfo, "m", []slog.Attr{slog.Int("k", i%3)})
		}
		c.fire(Interval)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Log waited on a destination that blocks")
	}
}
