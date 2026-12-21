// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package alertdelivery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/asynclog"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
	"github.com/ori-platform/ori-gateway/internal/mqttauth/mqttauthtest"
)

type logSink struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	logs *asynclog.Queue
}

func (s *logSink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

// newLogSink returns a queued JSON logger whose queue the test can flush: a
// component given it shares its queue (asynclog).
func newLogSink() (*slog.Logger, *logSink) {
	sink := &logSink{}
	logger, logs := asynclog.New(slog.NewJSONHandler(sink, nil), "test log lines dropped")
	sink.logs = logs
	return logger, sink
}

func (s *logSink) lines(t *testing.T, msg string) []map[string]any {
	t.Helper()
	if !s.logs.Flush(time.Second) {
		t.Fatal("the log queue did not drain")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []map[string]any
	for line := range strings.SplitSeq(strings.TrimSpace(s.buf.String()), "\n") {
		var m map[string]any
		if line == "" || json.Unmarshal([]byte(line), &m) != nil {
			continue
		}
		if msg == "" || m["msg"] == msg {
			out = append(out, m)
		}
	}
	return out
}

func (s *logSink) text() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// withLogger rebuilds the harness's forwarder to log through logger.
func (h *forwardHarness) withLogger(t *testing.T, logger *slog.Logger) {
	t.Helper()
	fwd, err := NewForwarder(ForwarderOptions{
		Endpoint: h.server.URL, ClientID: "gateway-site-a", Secret: testForwardSecret,
		Store: h.store, HTTPClient: h.server.Client(), Now: h.clock.now, Logger: logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.fwd = fwd
}

// recordStrings is every string member of a record but device_id: what a log
// line must never carry.
func recordStrings(t *testing.T, record []byte) []string {
	t.Helper()
	var walk func(v any) []string
	walk = func(v any) []string {
		switch v := v.(type) {
		case string:
			return []string{v}
		case map[string]any:
			var out []string
			for k, member := range v {
				if k != "device_id" {
					out = append(out, walk(member)...)
				}
			}
			return out
		case []any:
			var out []string
			for _, member := range v {
				out = append(out, walk(member)...)
			}
			return out
		}
		return nil
	}
	var doc any
	if err := json.Unmarshal(record, &doc); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, s := range walk(doc) {
		if len(s) >= 6 {
			out = append(out, s)
		}
	}
	return out
}

// assertNoLeak holds that the log carries no endpoint, client identifier,
// secret, record body or record member.
func assertNoLeak(t *testing.T, text string, h *forwardHarness, records ...[]byte) {
	t.Helper()
	forbidden := []string{testForwardSecret, "gateway-site-a", strings.TrimPrefix(h.server.URL, "https://"), "https://"}
	for _, record := range records {
		forbidden = append(forbidden, string(record))
		forbidden = append(forbidden, recordStrings(t, record)...)
	}
	for _, f := range forbidden {
		if strings.Contains(text, f) {
			t.Fatalf("the log carries %q:\n%s", f, text)
		}
	}
}

// TestAForwardOutcomeWritesOneLine: a stored forward, a rejection, a back-off
// and a hold's end each write one line naming the device and the outcome, and
// none carries the endpoint, client identifier, secret or record.
func TestAForwardOutcomeWritesOneLine(t *testing.T) {
	records := testRecords(t)
	cases := []struct {
		name   string
		answer func(w http.ResponseWriter, digest string)
		msg    string
		want   map[string]any
	}{
		{"stored", func(w http.ResponseWriter, d string) { answerJSON(w, 200, "stored", "", d) },
			"alert delivery: forward stored", map[string]any{"level": "INFO", "outcome": "stored", "status": float64(200)}},
		{"rejected", func(w http.ResponseWriter, d string) { answerJSON(w, 422, "refused", "signature_invalid", d) },
			"alert delivery: forward rejected into the rejected store", map[string]any{"level": "WARN", "status": float64(422), "reason": "signature_invalid"}},
		{"backed off", func(w http.ResponseWriter, _ string) { w.WriteHeader(http.StatusServiceUnavailable) },
			"alert delivery: forward backed off", map[string]any{"level": "INFO", "cause": "unparsable", "status": float64(503)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newForwardHarness(t, 8, func(w http.ResponseWriter, _ *http.Request, digest string) { tc.answer(w, digest) })
			logger, sink := newLogSink()
			h.withLogger(t, logger)
			e := h.commit(t, "", records[0])
			h.fwd.forward(context.Background(), e)
			got := sink.lines(t, tc.msg)
			if len(got) != 1 || got[0]["device_id"] != e.Device || got[0]["record_digest"] != e.Digest {
				t.Fatalf("lines = %v", got)
			}
			for k, v := range tc.want {
				if got[0][k] != v {
					t.Fatalf("%s = %v, want %v in %v", k, got[0][k], v, got[0])
				}
			}
			assertNoLeak(t, sink.text(), h, records[0])
		})
	}
}

// TestAHoldThatEndsWritesOneLine: a record whose 7-day hold ends is rejected
// with one line naming its reason.
func TestAHoldThatEndsWritesOneLine(t *testing.T) {
	records := testRecords(t)
	h := newForwardHarness(t, 8, func(w http.ResponseWriter, _ *http.Request, digest string) {
		answerJSON(w, 202, "retry_later", "key_not_enrolled", digest)
	})
	logger, sink := newLogSink()
	h.withLogger(t, logger)
	start := h.clock.now()
	e := h.commit(t, "", records[0])
	h.fwd.forward(context.Background(), e)
	h.clock.set(start.Add(HoldBound))
	h.fwd.forward(context.Background(), e)
	got := sink.lines(t, "alert delivery: hold ended, record rejected")
	if len(got) != 1 || got[0]["level"] != "WARN" || got[0]["reason"] != "key_not_enrolled" || got[0]["device_id"] != e.Device {
		t.Fatalf("lines = %v", got)
	}
	assertNoLeak(t, sink.text(), h, records[0])
}

// TestAHoldThatEndsOnTheAnswerWritesOneLine: a hold that the receiver's
// answer itself carries past its bound is rejected with the same line.
func TestAHoldThatEndsOnTheAnswerWritesOneLine(t *testing.T) {
	records := testRecords(t)
	var h *forwardHarness
	var start time.Time
	var hits sync.Map
	h = newForwardHarness(t, 8, func(w http.ResponseWriter, _ *http.Request, digest string) {
		// The second answer arrives once the hold's bound has passed.
		if _, again := hits.LoadOrStore(digest, true); again {
			h.clock.set(start.Add(HoldBound))
		}
		answerJSON(w, 202, "retry_later", "key_not_enrolled", digest)
	})
	logger, sink := newLogSink()
	h.withLogger(t, logger)
	start = h.clock.now()
	e := h.commit(t, "", records[0])
	h.fwd.forward(context.Background(), e)
	h.fwd.forward(context.Background(), e)
	got := sink.lines(t, "alert delivery: hold ended, record rejected")
	if len(got) != 1 || got[0]["level"] != "WARN" || got[0]["reason"] != "key_not_enrolled" {
		t.Fatalf("lines = %v", got)
	}
	if len(h.store.Entries()) != 0 {
		t.Fatal("the record is still in custody")
	}
}

// TestALocalBackOffNamesItsCause: a failed exchange and an unreadable record
// each back off under their own cause, with no status.
func TestALocalBackOffNamesItsCause(t *testing.T) {
	records := testRecords(t)
	t.Run("exchange failed", func(t *testing.T) {
		h := newForwardHarness(t, 8, func(w http.ResponseWriter, _ *http.Request, digest string) {
			answerJSON(w, 200, "stored", "", digest)
		})
		logger, sink := newLogSink()
		h.withLogger(t, logger)
		e := h.commit(t, "", records[0])
		h.server.Close()
		h.fwd.forward(context.Background(), e)
		got := sink.lines(t, "alert delivery: forward backed off")
		if len(got) != 1 || got[0]["cause"] != "exchange_failed" || got[0]["status"] != nil {
			t.Fatalf("lines = %v", got)
		}
		assertNoLeak(t, sink.text(), h, records[0])
	})
	t.Run("store unavailable", func(t *testing.T) {
		h := newForwardHarness(t, 8, func(w http.ResponseWriter, _ *http.Request, digest string) {
			answerJSON(w, 200, "stored", "", digest)
		})
		logger, sink := newLogSink()
		h.withLogger(t, logger)
		e := h.commit(t, "", records[0])
		if err := os.Remove(filepath.Join(h.dir, e.Digest+recordSuffix)); err != nil {
			t.Fatal(err)
		}
		h.fwd.forward(context.Background(), e)
		got := sink.lines(t, "alert delivery: forward backed off")
		if len(got) != 1 || got[0]["cause"] != "store_unavailable" || got[0]["status"] != nil {
			t.Fatalf("lines = %v", got)
		}
	})
}

// TestAReceiverChosenStatusDoesNotUnpaceTheLog: back-offs answered with many
// distinct statuses are one key, so one line is written at once.
func TestAReceiverChosenStatusDoesNotUnpaceTheLog(t *testing.T) {
	records := testRecords(t)
	var next atomic.Int64
	next.Store(600)
	h := newForwardHarness(t, 8, func(w http.ResponseWriter, _ *http.Request, _ string) {
		w.WriteHeader(int(next.Add(1)))
	})
	logger, sink := newLogSink()
	h.withLogger(t, logger)
	e := h.commit(t, "", records[0])
	for range 20 {
		h.fwd.forward(context.Background(), e)
	}
	if got := sink.lines(t, "alert delivery: forward backed off"); len(got) != 1 {
		t.Fatalf("20 back-offs under distinct statuses wrote %d lines, want 1", len(got))
	}
}

// TestABacklogWritesABoundedNumberOfLines: a run of back-offs for one device
// writes one line at once, not one per outcome; the rest are counted.
func TestABacklogWritesABoundedNumberOfLines(t *testing.T) {
	records := testRecords(t)
	h := newForwardHarness(t, 8, func(w http.ResponseWriter, _ *http.Request, _ string) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	logger, sink := newLogSink()
	h.withLogger(t, logger)
	e := h.commit(t, "", records[0])
	for range 50 {
		h.fwd.forward(context.Background(), e)
	}
	if got := sink.lines(t, "alert delivery: forward backed off"); len(got) != 1 {
		t.Fatalf("50 back-offs wrote %d lines, want 1 before the interval ends", len(got))
	}
}

// TestAnAcknowledgementWritesOneLine: a queued record's acknowledgement
// writes one line with the device, outcome and digest, and nothing of the
// record.
func TestAnAcknowledgementWritesOneLine(t *testing.T) {
	c := loadCorpus(t)
	logger, sink := newLogSink()
	store := openStore(t, t.TempDir()+"/q", 4)
	rec := &recorder{}
	r, err := NewReceiver(store, []string{"site-a-edge-01"}, rec.publish, mqttauth.NewSigningClock(time.Now, nil), mqttauthtest.One(t, "site-a-edge-01", testSecret, ""), time.Now, logger)
	if err != nil {
		t.Fatal(err)
	}
	record := []byte(c.CarriageSequences[0].Events[0].Message)
	if err := r.Handle(context.Background(), topic, record); err != nil {
		t.Fatal(err)
	}
	got := sink.lines(t, "alert delivery: record acknowledged")
	if len(got) == 1 && got[0]["ack_published"] != true {
		t.Fatalf("ack_published = %v", got[0]["ack_published"])
	}
	want := c.CarriageSequences[0].Events[0].ExpectedAck
	if len(got) != 1 || got[0]["device_id"] != "site-a-edge-01" || got[0]["outcome"] != want.Outcome || got[0]["record_digest"] != want.RecordDigest {
		t.Fatalf("lines = %v, want outcome %s digest %s", got, want.Outcome, want.RecordDigest)
	}
	text := sink.text()
	for _, f := range append([]string{string(record)}, recordStrings(t, record)...) {
		if f != want.RecordDigest && strings.Contains(text, f) {
			t.Fatalf("the log carries %q", f)
		}
	}
}

// TestAnUnpublishedAcknowledgementIsStillLogged: a record whose answer cannot
// be published still writes its line, saying so.
func TestAnUnpublishedAcknowledgementIsStillLogged(t *testing.T) {
	c := loadCorpus(t)
	logger, sink := newLogSink()
	store := openStore(t, t.TempDir()+"/q", 4)
	rec := &recorder{err: errors.New("broker gone")}
	r, err := NewReceiver(store, []string{"site-a-edge-01"}, rec.publish, mqttauth.NewSigningClock(time.Now, nil), mqttauthtest.One(t, "site-a-edge-01", testSecret, ""), time.Now, logger)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Handle(context.Background(), topic, []byte(c.CarriageSequences[0].Events[0].Message)); err == nil {
		t.Fatal("a failed publish was not reported")
	}
	got := sink.lines(t, "alert delivery: record acknowledged")
	if len(got) != 1 || got[0]["ack_published"] != false || got[0]["outcome"] != "queued" {
		t.Fatalf("lines = %v", got)
	}
	if strings.Contains(sink.text(), "broker gone") {
		t.Fatal("the log carries the publish error")
	}
}
