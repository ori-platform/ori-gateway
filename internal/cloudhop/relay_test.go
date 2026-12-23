// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package cloudhop

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

type relayBatchCase struct {
	Name       string `json:"name"`
	Body       string `json:"body"`
	BodyDigest string `json:"body_digest"`
	Verdict    struct {
		Status  int    `json:"status"`
		Outcome string `json:"outcome"`
		Reason  string `json:"reason"`
		Answer  string `json:"answer"`
	} `json:"verdict"`
}

func loadRelayBatches(t *testing.T) []relayBatchCase {
	t.Helper()
	raw, err := specvectors.Read("gateway-cloud-hop/vectors/gateway-cloud-hop-relay-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Batches []relayBatchCase `json:"batches"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil || len(corpus.Batches) == 0 {
		t.Fatalf("relay corpus: %v", err)
	}
	return corpus.Batches
}

// relayStored answers a relay request stored, with one refused record.
func relayStored(r received) (int, http.Header, string) {
	return http.StatusOK, nil, `{"acceptance_b64":"","body_digest":"` + BodyDigest(r.body) +
		`","outcome":"stored","reason":"","refused":[{"index":0,"reason":"malformed"}],"v":1}`
}

// answers records each relay answer handed on, by device.
type answers struct {
	mu  sync.Mutex
	got map[string][][]byte
	ch  chan struct{}
}

func newAnswers() *answers { return &answers{got: map[string][][]byte{}, ch: make(chan struct{}, 256)} }

func (a *answers) take(_ context.Context, device string, answer []byte) {
	a.mu.Lock()
	a.got[device] = append(a.got[device], answer)
	a.mu.Unlock()
	a.ch <- struct{}{}
}

func (a *answers) wait(t *testing.T) {
	t.Helper()
	select {
	case <-a.ch:
	case <-time.After(10 * time.Second):
		t.Fatal("no relay answer was handed on")
	}
}

func relaySender(t *testing.T, rc *receiver, devices []string, a *answers, now func() time.Time) *Sender {
	t.Helper()
	return newTestSender(t, rc, Options{RelayDevices: devices, RelayAnswer: a.take, Now: now})
}

// TestRelayCorpusBatchesAreCarriedAndAnswersClassed drives every batch case
// of the relay corpus through the sender: each body within the request
// bound is sent as its exact bytes to the record_relay path, and the cloud
// service's verdict for it, the exact 200 answer or the 400 refusal, is
// classed. A stored answer is handed on as its exact bytes; a refusal hands
// nothing on. A body over the bound is never sent.
func TestRelayCorpusBatchesAreCarriedAndAnswersClassed(t *testing.T) {
	cases := loadRelayBatches(t)
	var mu sync.Mutex
	var current relayBatchCase
	rc := newReceiver(t, func(r received) (int, http.Header, string) {
		mu.Lock()
		c := current
		mu.Unlock()
		if BodyDigest(r.body) != c.BodyDigest {
			t.Errorf("sent a body other than the case's")
			return http.StatusBadRequest, nil, ""
		}
		if c.Verdict.Status == http.StatusOK {
			return http.StatusOK, nil, c.Verdict.Answer
		}
		return c.Verdict.Status, nil, fmt.Sprintf(`{"body_digest":%q,"outcome":%q,"reason":%q,"v":1}`, c.BodyDigest, c.Verdict.Outcome, c.Verdict.Reason)
	})
	a := newAnswers()
	clock := newTestClock()
	s := relaySender(t, rc, []string{"site-a-edge-01"}, a, clock.now)
	runSender(t, s)
	for _, c := range cases {
		if BodyDigest([]byte(c.Body)) != c.BodyDigest {
			t.Fatalf("%s: corpus body digest does not match its body", c.Name)
		}
		// Each case past the last one's rate window and back-off.
		waitReleased(t, s)
		clock.advance(RelayRateWindow + backoffCeiling)
		mu.Lock()
		current = c
		mu.Unlock()
		t.Run(c.Name, func(t *testing.T) {
			if c.Verdict.Status == http.StatusOK {
				v := Classify(KindRecordRelay, http.StatusOK, nil, []byte(c.Verdict.Answer), c.BodyDigest)
				if !v.Stored || !bytes.Equal(v.Answer, []byte(c.Verdict.Answer)) {
					t.Fatalf("the corpus answer is not classed stored as its exact bytes: %+v", v)
				}
			}
			held := s.SubmitRelayBatch("site-a-edge-01", []byte(c.Body))
			if len(c.Body) > MaxBodyBytes {
				if held {
					t.Fatal("a body over the request bound was held")
				}
				return
			}
			if !held {
				t.Fatal("a body within the bound was not held")
			}
			r := rc.next(t)
			if r.path != KindRecordRelay.Path() || string(r.body) != c.Body {
				t.Fatalf("sent %d bytes to %s, want the case's exact body", len(r.body), r.path)
			}
			if c.Verdict.Status != http.StatusOK {
				noAnswerWithin(t, a, 200*time.Millisecond)
				return
			}
			a.wait(t)
			a.mu.Lock()
			got := a.got["site-a-edge-01"]
			last := got[len(got)-1]
			a.mu.Unlock()
			if string(last) != c.Verdict.Answer {
				t.Fatal("the answer handed on is not the cloud service's exact bytes")
			}
		})
	}
}

func noAnswerWithin(t *testing.T, a *answers, d time.Duration) {
	t.Helper()
	select {
	case <-a.ch:
		t.Fatal("an answer was handed on for a batch not stored")
	case <-time.After(d):
	}
}

// TestRelayAnswerFormsAreJudged: a 200 answer is stored only with exactly
// acceptance_b64 and refused in their forms.
func TestRelayAnswerFormsAreJudged(t *testing.T) {
	digest := BodyDigest([]byte("batch"))
	answer := func(acceptance, refused string) []byte {
		return []byte(`{"acceptance_b64":` + acceptance + `,"body_digest":"` + digest + `","outcome":"stored","reason":"","refused":` + refused + `,"v":1}`)
	}
	stored := [][]byte{
		answer(`""`, `[{"index":0,"reason":"malformed"}]`),
		answer(`"eyJ2IjoxfQ=="`, `[]`),
		answer(`"eyJ2IjoxfQ=="`, `[{"index":1,"reason":"conflict"},{"index":63,"reason":"key_revoked"}]`),
	}
	for _, body := range stored {
		if v := Classify(KindRecordRelay, http.StatusOK, nil, body, digest); !v.Stored || !bytes.Equal(v.Answer, body) {
			t.Errorf("%s: not stored as its bytes", body)
		}
	}
	refused := map[string][]byte{
		"acceptance not Base64":       answer(`"eyJ2IjoxfQ"`, `[]`),
		"acceptance not a string":     answer(`null`, `[]`),
		"refused not an array":        answer(`""`, `{}`),
		"index not ascending":         answer(`""`, `[{"index":2,"reason":"malformed"},{"index":1,"reason":"malformed"}]`),
		"index repeated":              answer(`""`, `[{"index":1,"reason":"malformed"},{"index":1,"reason":"conflict"}]`),
		"index at the record bound":   answer(`""`, `[{"index":64,"reason":"malformed"}]`),
		"index with an exponent":      answer(`""`, `[{"index":1e0,"reason":"malformed"}]`),
		"index negative":              answer(`""`, `[{"index":-1,"reason":"malformed"}]`),
		"reason outside Verifying":    answer(`""`, `[{"index":0,"reason":"not_canonical"}]`),
		"refusal with another member": answer(`""`, `[{"extra":1,"index":0,"reason":"malformed"}]`),
		"refusal missing its reason":  answer(`""`, `[{"index":0}]`),
		"no added members":            []byte(`{"body_digest":"` + digest + `","outcome":"stored","reason":"","v":1}`),
		"one added member":            []byte(`{"acceptance_b64":"","body_digest":"` + digest + `","outcome":"stored","reason":"","v":1}`),
	}
	for name, body := range refused {
		if v := Classify(KindRecordRelay, http.StatusOK, nil, body, digest); v.Stored || v.Answer != nil {
			t.Errorf("%s: classed stored", name)
		}
	}
	if v := Classify(KindRecordRelay, http.StatusOK, nil, stored[0], BodyDigest([]byte("other"))); v.Stored {
		t.Error("an answer naming another body's digest is stored")
	}
	if v := Classify(KindRecordRelay, http.StatusCreated, nil, stored[0], digest); v.Stored {
		t.Error("a 201 is stored")
	}
	long := append(append([]byte(nil), stored[0][:len(stored[0])-1]...), bytes.Repeat([]byte(" "), MaxBindingResponseBytes)...)
	if v := Classify(KindRecordRelay, http.StatusOK, nil, append(long, '}'), digest); v.Stored {
		t.Error("an answer over 32768 bytes is stored")
	}
}

// TestRelayHoldsAtMostItsWindowAndItsBound: the gateway holds at most 4
// batches a runtime, at most 32 in all, none for a device that does not
// relay, and none over the body bound; a refused submission holds nothing.
func TestRelayHoldsAtMostItsWindowAndItsBound(t *testing.T) {
	rc := newReceiver(t, relayStored)
	var devices []string
	for i := range MaxRelayDevices + 1 {
		devices = append(devices, fmt.Sprintf("rt-%d", i))
	}
	s := relaySender(t, rc, devices, newAnswers(), nil)
	// Not run: nothing is sent, so every submission stays held.
	for i := range MaxRelayHeldPerDevice {
		if !s.SubmitRelayBatch("rt-0", []byte(fmt.Sprintf(`{"n":%d}`, i))) {
			t.Fatalf("batch %d of the window was not held", i)
		}
	}
	if s.SubmitRelayBatch("rt-0", []byte(`{"n":9}`)) {
		t.Fatal("a fifth batch for one runtime was held")
	}
	for _, d := range devices[1:MaxRelayDevices] {
		for range MaxRelayHeldPerDevice {
			if !s.SubmitRelayBatch(d, []byte(`{}`)) {
				t.Fatalf("%s: a batch within the bound was not held", d)
			}
		}
	}
	if s.SubmitRelayBatch(devices[MaxRelayDevices], []byte(`{}`)) {
		t.Fatal("a batch past the gateway's held bound was held")
	}
	if s.SubmitRelayBatch("not-configured", []byte(`{}`)) {
		t.Fatal("a batch for a device that does not relay was held")
	}
	s2 := relaySender(t, rc, []string{"rt-0"}, newAnswers(), nil)
	if s2.SubmitRelayBatch("rt-0", make([]byte, MaxBodyBytes+1)) {
		t.Fatal("a batch over the body bound was held")
	}
	if !s2.SubmitRelayBatch("rt-0", make([]byte, MaxBodyBytes)) {
		t.Fatal("a batch at the body bound was not held")
	}
	var off *Sender
	if off.SubmitRelayBatch("rt-0", []byte(`{}`)) {
		t.Fatal("a nil sender held a batch")
	}
	if newTestSender(t, rc, Options{}).SubmitRelayBatch("rt-0", []byte(`{}`)) {
		t.Fatal("a sender without the relay held a batch")
	}
}

// TestRelayHoldsItsOwnCopy: a caller that reuses its buffer after
// submitting changes nothing sent.
func TestRelayHoldsItsOwnCopy(t *testing.T) {
	rc := newReceiver(t, relayStored)
	s := relaySender(t, rc, []string{"a"}, newAnswers(), nil)
	buf := []byte(`{"n":1}`)
	s.SubmitRelayBatch("a", buf)
	copy(buf, `{"n":9}`)
	runSender(t, s)
	if r := rc.next(t); string(r.body) != `{"n":1}` {
		t.Fatalf("sent %q after the caller reused its buffer", r.body)
	}
}

// TestRelayHasItsOwnTwoRequests: at most 2 relay requests are in flight,
// and they take no place of the other kinds' 2.
func TestRelayHasItsOwnTwoRequests(t *testing.T) {
	rc := newReceiver(t, func(r received) (int, http.Header, string) {
		if r.path == KindRecordRelay.Path() {
			return relayStored(r)
		}
		return storedAnswer(r)
	})
	rc.holdFor = 150 * time.Millisecond
	s := relaySender(t, rc, []string{"a", "b", "c"}, newAnswers(), nil)
	s.nodeStateOn = true
	for _, d := range []string{"a", "b", "c"} {
		for i := range MaxRelayHeldPerDevice {
			s.SubmitRelayBatch(d, []byte(fmt.Sprintf(`{"%s":%d}`, d, i)))
		}
	}
	runSender(t, s)
	s.SubmitNodeState("n1", []byte(`{"n":1}`))
	s.SubmitNodeState("n2", []byte(`{"n":2}`))
	relay, other := 0, 0
	for relay+other < 3*MaxRelayHeldPerDevice+2 {
		if r := rc.next(t); r.path == KindRecordRelay.Path() {
			relay++
		} else {
			other++
		}
	}
	if peak := rc.peak.Load(); peak > MaxRequests+MaxRelayRequests || peak < MaxRelayRequests+1 {
		t.Fatalf("%d requests at once, want the relay's 2 beside the other kinds'", peak)
	}
}

// TestRelayServesRuntimesInTurn: runtimes with a batch waiting are served
// one batch each in turn, so one runtime's full window does not hold back
// another's batch.
func TestRelayServesRuntimesInTurn(t *testing.T) {
	order := make(chan string, 16)
	rc := newReceiver(t, func(r received) (int, http.Header, string) {
		var b map[string]int
		_ = json.Unmarshal(r.body, &b)
		for d := range b {
			order <- d
		}
		return relayStored(r)
	})
	rc.holdFor = 50 * time.Millisecond
	s := relaySender(t, rc, []string{"a", "b"}, newAnswers(), nil)
	for i := range MaxRelayHeldPerDevice {
		s.SubmitRelayBatch("a", []byte(fmt.Sprintf(`{"a":%d}`, i)))
	}
	s.SubmitRelayBatch("b", []byte(`{"b":0}`))
	runSender(t, s)
	first := []string{<-order, <-order}
	if !(first[0] == "a" && first[1] == "b" || first[0] == "b" && first[1] == "a") {
		t.Fatalf("the first two sends were %v, want one batch of each runtime", first)
	}
}

// TestRelaySendsAtMost16ARuntimeAMinute: a runtime's 17th request in 60 s
// of send time waits until its first leaves the window, while another
// runtime's batch still goes.
func TestRelaySendsAtMost16ARuntimeAMinute(t *testing.T) {
	clock := newTestClock()
	rc := newReceiver(t, relayStored)
	a := newAnswers()
	s := relaySender(t, rc, []string{"a", "b"}, a, clock.now)
	runSender(t, s)
	for i := range RelayRatePerDevice {
		if !s.SubmitRelayBatch("a", []byte(fmt.Sprintf(`{"a":%d}`, i))) {
			t.Fatalf("batch %d was not held", i)
		}
		rc.next(t)
		a.wait(t)
	}
	s.SubmitRelayBatch("a", []byte(`{"a":16}`))
	noRequestWithin(t, rc, 300*time.Millisecond, "a 17th request for one runtime inside 60 s")
	s.SubmitRelayBatch("b", []byte(`{"b":0}`))
	if r := rc.next(t); string(r.body) != `{"b":0}` {
		t.Fatalf("sent %q, want the other runtime's batch", r.body)
	}
	a.wait(t)
	clock.advance(RelayRateWindow)
	s.relay.wake()
	if r := rc.next(t); string(r.body) != `{"a":16}` {
		t.Fatalf("sent %q once the window moved on", r.body)
	}
}

// TestRelayNotStoredIsDroppedAndBacksOff: a batch not stored is never sent
// again, and delays the relay kind's next send by the doubling back-off or
// an honoured Retry-After, for every runtime.
func TestRelayNotStoredIsDroppedAndBacksOff(t *testing.T) {
	clock := newTestClock()
	var mu sync.Mutex
	answer := func(r received) (int, http.Header, string) { return http.StatusServiceUnavailable, nil, "" }
	rc := newReceiver(t, func(r received) (int, http.Header, string) {
		mu.Lock()
		defer mu.Unlock()
		return answer(r)
	})
	a := newAnswers()
	s := relaySender(t, rc, []string{"a", "b"}, a, clock.now)
	runSender(t, s)
	s.SubmitRelayBatch("a", []byte(`{"a":0}`))
	rc.next(t)
	waitReleased(t, s)
	s.SubmitRelayBatch("b", []byte(`{"b":0}`))
	noRequestWithin(t, rc, 300*time.Millisecond, "a relay send inside the 1 s back-off")
	clock.advance(time.Second)
	s.relay.wake()
	if r := rc.next(t); string(r.body) != `{"b":0}` {
		t.Fatalf("sent %q, want the waiting batch and never the dropped one", r.body)
	}
	waitReleased(t, s)
	mu.Lock()
	answer = retryLaterAfter("3600")
	mu.Unlock()
	clock.advance(2 * time.Second)
	s.SubmitRelayBatch("a", []byte(`{"a":1}`))
	rc.next(t)
	waitReleased(t, s)
	mu.Lock()
	answer = relayStored
	mu.Unlock()
	clock.advance(3599 * time.Second)
	s.SubmitRelayBatch("a", []byte(`{"a":2}`))
	noRequestWithin(t, rc, 300*time.Millisecond, "a relay send inside the Retry-After")
	clock.advance(time.Second)
	s.relay.wake()
	if r := rc.next(t); string(r.body) != `{"a":2}` {
		t.Fatalf("sent %q after the Retry-After", r.body)
	}
	a.wait(t)
	noRequestWithin(t, rc, 200*time.Millisecond, "a batch sent again")
}

// waitReleased waits until no relay batch is held.
func waitReleased(t *testing.T, s *Sender) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		s.relay.mu.Lock()
		total := s.relay.total
		s.relay.mu.Unlock()
		if total == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("a relay batch is still held")
		}
		time.Sleep(time.Millisecond)
	}
}

// TestRelayNeedsItsDevicesAndItsAnswer: the relay is on with both set and
// refused with one.
func TestRelayNeedsItsDevicesAndItsAnswer(t *testing.T) {
	rc := newReceiver(t, relayStored)
	for _, opts := range []Options{{RelayDevices: []string{"a"}}, {RelayAnswer: newAnswers().take}} {
		opts.Endpoint, opts.ClientID, opts.Secret = rc.server.URL, testClientID, testSecret
		if _, err := NewSender(opts); err == nil {
			t.Errorf("%+v: built", opts)
		}
	}
}

// relaySections are what becomes of each section of the relay corpus. The
// gateway carries batches and answers as exact bytes and verifies no record,
// registry or acceptance (gateway-cloud-hop/v2 Representable and enforced).
var relaySections = map[string]string{
	"records":     "the cloud service verifies each record; the gateway reads none",
	"batches":     "driven: cloudhop TestRelayCorpusBatchesAreCarriedAndAnswersClassed and recordrelay TestRelayCorpusBatchesAreAdmittedOrDroppedAtTheirStep",
	"registries":  "the runtime holds the acceptance keys",
	"acceptances": "the runtime verifies the acceptance; the gateway carries it",
}

// TestEveryRelayCorpusSectionIsAccountedFor fails on a case section of the
// relay corpus with no disposition, and on a disposition naming none.
func TestEveryRelayCorpusSectionIsAccountedFor(t *testing.T) {
	raw, err := specvectors.Read("gateway-cloud-hop/vectors/gateway-cloud-hop-relay-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus map[string]json.RawMessage
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	for section, value := range corpus {
		var cases []json.RawMessage
		if json.Unmarshal(value, &cases) != nil {
			continue
		}
		if relaySections[section] == "" {
			t.Errorf("relay corpus section %q has no disposition", section)
		}
	}
	for section := range relaySections {
		if _, ok := corpus[section]; !ok {
			t.Errorf("disposition %q names no corpus section", section)
		}
	}
}

// TestRelayStoredKeepsARetryAfterSetMeanwhile: of two relay requests in
// flight, one answered retry_later with Retry-After and then one stored, the
// stored answer does not shorten the wait the other set.
func TestRelayStoredKeepsARetryAfterSetMeanwhile(t *testing.T) {
	clock := newTestClock()
	arrived := make(chan string, 4)
	release := make(chan struct{})
	rc := newReceiver(t, func(r received) (int, http.Header, string) {
		arrived <- string(r.body)
		if string(r.body) == `{"a":0}` {
			<-release
			return relayStored(r)
		}
		return retryLaterAfter("600")(r)
	})
	a := newAnswers()
	s := relaySender(t, rc, []string{"a", "b"}, a, clock.now)
	s.SubmitRelayBatch("a", []byte(`{"a":0}`))
	s.SubmitRelayBatch("b", []byte(`{"b":0}`))
	runSender(t, s)
	for range 2 {
		select {
		case <-arrived:
		case <-time.After(10 * time.Second):
			t.Fatal("both requests were not in flight")
		}
	}
	// The retry_later settles first; then the stored one does.
	waitHeld(t, s, 1)
	close(release)
	a.wait(t)
	waitHeld(t, s, 0)
	for range 2 {
		rc.next(t)
	}
	s.SubmitRelayBatch("b", []byte(`{"b":1}`))
	noRequestWithin(t, rc, 300*time.Millisecond, "a relay send inside the Retry-After a stored answer followed")
	clock.advance(600 * time.Second)
	s.relay.wake()
	if r := rc.next(t); string(r.body) != `{"b":1}` {
		t.Fatalf("sent %q after the Retry-After", r.body)
	}
}

// waitHeld waits until the relay holds n batches.
func waitHeld(t *testing.T, s *Sender, n int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		s.relay.mu.Lock()
		total := s.relay.total
		s.relay.mu.Unlock()
		if total == n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the relay holds %d batches, want %d", total, n)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestRelayQueueKeepsNoSentBatch: a batch taken to send is no longer
// reachable from its runtime's queue, and a drained queue is gone, so a
// sent batch is held only by its exchange.
func TestRelayQueueKeepsNoSentBatch(t *testing.T) {
	rc := newReceiver(t, relayStored)
	s := relaySender(t, rc, []string{"a"}, newAnswers(), nil)
	for i := range 2 {
		s.SubmitRelayBatch("a", []byte(fmt.Sprintf(`{"a":%d}`, i)))
	}
	r := s.relay
	queue := r.waiting["a"]
	if _, batch, _ := r.take(time.Now(), true); string(batch) != `{"a":0}` || queue[0] != nil {
		t.Fatalf("took %q; the queue still holds %q", batch, queue[0])
	}
	if _, batch, _ := r.take(time.Now(), true); string(batch) != `{"a":1}` || queue[1] != nil {
		t.Fatalf("took %q; the queue still holds %q", batch, queue[1])
	}
	if _, ok := r.waiting["a"]; ok {
		t.Fatal("a drained queue is still held")
	}
}
