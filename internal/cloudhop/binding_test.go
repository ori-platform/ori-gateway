// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package cloudhop

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func testBinding(on func([]Revocation, bool)) *Binding {
	if on == nil {
		on = func([]Revocation, bool) {}
	}
	return &Binding{
		GatewayID:         "site-a-lan-gateway",
		GatewaySPKISHA256: "sha256:adbfddfab5271b57b45eac5d3a6269b1905993739f850aaba909ae2a67e2be19",
		DeviceID:          "site-a-runtime-01",
		OnRevocations:     on,
	}
}

// TestSiteBindingBodyIsTheCorpusBody: the body built from lan_app's identity
// is byte for byte each accepted corpus binding.
func TestSiteBindingBodyIsTheCorpusBody(t *testing.T) {
	c := loadHopCorpus(t)
	checked := 0
	for _, tc := range c.Requests {
		if !strings.HasPrefix(tc.Name, "accepted_site_binding") || tc.Request.Body == nil {
			continue
		}
		var fields struct {
			GatewayID string `json:"gateway_id"`
			SPKI      string `json:"gateway_spki_sha256"`
			DeviceID  string `json:"device_id"`
		}
		if err := json.Unmarshal([]byte(*tc.Request.Body), &fields); err != nil {
			t.Fatal(err)
		}
		s, err := NewSender(Options{
			Endpoint: "https://cloud.example", ClientID: testClientID, Secret: testSecret,
			Binding: &Binding{GatewayID: fields.GatewayID, GatewaySPKISHA256: fields.SPKI, DeviceID: fields.DeviceID, OnRevocations: func([]Revocation, bool) {}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if string(s.binding) != *tc.Request.Body {
			t.Errorf("%s: body %s, corpus %s", tc.Name, s.binding, *tc.Request.Body)
		}
		checked++
	}
	if checked < 4 {
		t.Fatalf("%d accepted bindings checked", checked)
	}
}

func bindingAnswer(revocations string, complete bool) func(r received) (int, http.Header, string) {
	return func(r received) (int, http.Header, string) {
		c := "false"
		if complete {
			c = "true"
		}
		return http.StatusOK, nil, `{"body_digest":"` + BodyDigest(r.body) + `","outcome":"stored","reason":"","revocations":` + revocations + `,"revocations_complete":` + c + `,"v":1}`
	}
}

// TestSiteBindingIsSentAndItsRevocationsHandedOn: the binding goes to its own
// path at the start, and a stored answer's set reaches OnRevocations.
func TestSiteBindingIsSentAndItsRevocationsHandedOn(t *testing.T) {
	rc := newReceiver(t, bindingAnswer(`[{"customer_id":"customer-a","issued_before_ms":1000}]`, true))
	got := make(chan []Revocation, 1)
	var complete bool
	s := newTestSender(t, rc, Options{Binding: testBinding(func(r []Revocation, c bool) {
		complete = c
		got <- r
	})})
	runSender(t, s)
	r := rc.next(t)
	if r.path != KindSiteBinding.Path() || string(r.body) != string(s.binding) {
		t.Fatalf("sent %s %s", r.path, r.body)
	}
	select {
	case revocations := <-got:
		if len(revocations) != 1 || revocations[0] != (Revocation{CustomerID: "customer-a", IssuedBeforeMS: 1000}) || !complete {
			t.Fatalf("revocations %+v, complete %t", revocations, complete)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no revocations handed on")
	}
}

// TestANotStoredBindingHandsNothingOn: an answer that is not stored, such as
// a plain stored answer without the members site_binding adds, changes no
// held set.
func TestANotStoredBindingHandsNothingOn(t *testing.T) {
	rc := newReceiver(t, storedAnswer)
	called := make(chan struct{}, 1)
	s := newTestSender(t, rc, Options{Binding: testBinding(func([]Revocation, bool) { called <- struct{}{} })})
	runSender(t, s)
	rc.next(t)
	select {
	case <-called:
		t.Fatal("a plain answer handed revocations on")
	case <-time.After(200 * time.Millisecond):
	}
}

// TestNoBindingSendsNeitherKind: without lan_app's binding the sender sends
// no site_binding and no time_assertion.
func TestNoBindingSendsNeitherKind(t *testing.T) {
	rc := newReceiver(t, storedAnswer)
	s := newTestSender(t, rc, Options{})
	runSender(t, s)
	if _, err := s.TimeAssertion(context.Background(), "ABEiM0RVZneImaq7zN3u/w=="); !errors.Is(err, ErrNoTimeAssertion) {
		t.Fatalf("time assertion without a binding: %v", err)
	}
	var nilSender *Sender
	if _, err := nilSender.TimeAssertion(context.Background(), "x"); !errors.Is(err, ErrNoTimeAssertion) {
		t.Fatalf("time assertion without a hop: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if len(rc.got) != 0 {
		t.Fatalf("%d requests sent", len(rc.got))
	}
}

// settable is a wall clock tests move.
type settable struct {
	mu sync.Mutex
	t  time.Time
}

func (c *settable) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *settable) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

const answeredDocument = "a time assertion's exact bytes"

func answeredAnswer(r received) (int, http.Header, string) {
	if r.path != KindTimeAssertion.Path() {
		return storedAnswer(r)
	}
	return http.StatusOK, nil, `{"body_digest":"` + BodyDigest(r.body) + `","outcome":"answered","reason":"","time_assertion_b64":"` +
		base64.StdEncoding.EncodeToString([]byte(answeredDocument)) + `","v":1}`
}

// timeRequests returns the time_assertion requests the receiver has had.
func timeRequests(rc *receiver) []received {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	var out []received
	for _, r := range rc.got {
		if r.path == KindTimeAssertion.Path() {
			out = append(out, r)
		}
	}
	return out
}

// TestTimeAssertionIsSentOnDemandAtMostOnceEveryTenSeconds: the nonce the
// caller made is sent as the canonical body, the answered document comes back
// as its exact bytes, and no second request is sent within the interval.
func TestTimeAssertionIsSentOnDemandAtMostOnceEveryTenSeconds(t *testing.T) {
	rc := newReceiver(t, answeredAnswer)
	clock := &settable{t: time.Unix(1787000000, 0)}
	s := newTestSender(t, rc, Options{Binding: testBinding(nil), Now: clock.now})
	const nonce = "ABEiM0RVZneImaq7zN3u/w=="
	document, err := s.TimeAssertion(context.Background(), nonce)
	if err != nil || string(document) != answeredDocument {
		t.Fatalf("answer %q: %v", document, err)
	}
	sent := timeRequests(rc)
	if len(sent) != 1 || string(sent[0].body) != `{"nonce":"`+nonce+`","v":1}` {
		t.Fatalf("sent %d, body %q", len(sent), sent[0].body)
	}
	clock.advance(TimeAssertionInterval - time.Millisecond)
	if _, err := s.TimeAssertion(context.Background(), nonce); !errors.Is(err, ErrNoTimeAssertion) {
		t.Fatalf("within the interval: %v", err)
	}
	clock.advance(time.Millisecond)
	if _, err := s.TimeAssertion(context.Background(), nonce); err != nil {
		t.Fatalf("after the interval: %v", err)
	}
	if n := len(timeRequests(rc)); n != 2 {
		t.Fatalf("%d requests", n)
	}
}

// TestTimeAssertionBacksOffAndHonoursRetryAfter: an answer that is not
// answered delays the next send by the back-off or an honoured Retry-After,
// never less than the interval; an answer resets it.
func TestTimeAssertionBacksOffAndHonoursRetryAfter(t *testing.T) {
	var mu sync.Mutex
	answer := retryLaterAfter("30")
	rc := newReceiver(t, func(r received) (int, http.Header, string) {
		mu.Lock()
		defer mu.Unlock()
		return answer(r)
	})
	clock := &settable{t: time.Unix(1787000000, 0)}
	s := newTestSender(t, rc, Options{Binding: testBinding(nil), Now: clock.now})
	if _, err := s.TimeAssertion(context.Background(), "ABEiM0RVZneImaq7zN3u/w=="); !errors.Is(err, ErrNoTimeAssertion) {
		t.Fatalf("retry_later: %v", err)
	}
	clock.advance(30*time.Second - time.Millisecond)
	if _, err := s.TimeAssertion(context.Background(), "ABEiM0RVZneImaq7zN3u/w=="); !errors.Is(err, ErrNoTimeAssertion) || len(timeRequests(rc)) != 1 {
		t.Fatalf("before Retry-After: %v, %d requests", err, len(timeRequests(rc)))
	}
	mu.Lock()
	answer = answeredAnswer
	mu.Unlock()
	clock.advance(time.Millisecond)
	if _, err := s.TimeAssertion(context.Background(), "ABEiM0RVZneImaq7zN3u/w=="); err != nil {
		t.Fatalf("after Retry-After: %v", err)
	}
	if s.timeBackoff.backoff != 0 {
		t.Fatalf("an answer left a back-off of %s", s.timeBackoff.backoff)
	}
}

// TestOneTimeAssertionAtATime: a request while one is in flight is not sent.
func TestOneTimeAssertionAtATime(t *testing.T) {
	rc := newReceiver(t, answeredAnswer)
	rc.holdFor = 300 * time.Millisecond
	s := newTestSender(t, rc, Options{Binding: testBinding(nil)})
	done := make(chan error, 1)
	go func() {
		_, err := s.TimeAssertion(context.Background(), "ABEiM0RVZneImaq7zN3u/w==")
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	if _, err := s.TimeAssertion(context.Background(), "AAAAAAAAAAAAAAAAAAAAAA=="); !errors.Is(err, ErrNoTimeAssertion) {
		t.Fatalf("a second request in flight: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if n := len(timeRequests(rc)); n != 1 {
		t.Fatalf("%d requests", n)
	}
}

// TestRetryLaterIsJudgedWithoutAddedMembers: a retry_later answer carrying a
// kind's added members is not of the form *Response* allows for it, so its
// Retry-After is not honoured.
func TestRetryLaterIsJudgedWithoutAddedMembers(t *testing.T) {
	body := []byte(`{"v":1}`)
	digest := BodyDigest(body)
	header := http.Header{"Retry-After": {"30"}}
	plain := `{"body_digest":"` + digest + `","outcome":"retry_later","reason":"","v":1}`
	if v := Classify(KindSiteBinding, http.StatusServiceUnavailable, header, []byte(plain), digest); !v.RetryAfter {
		t.Fatalf("a plain retry_later is not honoured: %+v", v)
	}
	for kind, extra := range map[Kind]string{
		KindSiteBinding:   `"revocations":[],"revocations_complete":true,`,
		KindTimeAssertion: `"time_assertion_b64":"AA==",`,
	} {
		withAdded := `{"body_digest":"` + digest + `","outcome":"retry_later","reason":"",` + extra + `"v":1}`
		if v := Classify(kind, http.StatusServiceUnavailable, header, []byte(withAdded), digest); v.RetryAfter || v.Stored {
			t.Errorf("%s: a retry_later with added members is honoured: %+v", kind, v)
		}
	}
}

// TestTimeAssertionB64IsCanonical: only canonical padded Base64 is answered;
// the line breaks Go's strict decoder skips are refused.
func TestTimeAssertionB64IsCanonical(t *testing.T) {
	body := []byte(`{"nonce":"ABEiM0RVZneImaq7zN3u/w==","v":1}`)
	digest := BodyDigest(body)
	answer := func(b64 string) Verdict {
		text, _ := json.Marshal(b64)
		return Classify(KindTimeAssertion, http.StatusOK, nil,
			[]byte(`{"body_digest":"`+digest+`","outcome":"answered","reason":"","time_assertion_b64":`+string(text)+`,"v":1}`), digest)
	}
	if v := answer("AAEC"); !v.Stored || string(v.TimeAssertion) != "\x00\x01\x02" {
		t.Fatalf("canonical text: %+v", v)
	}
	for _, b64 := range []string{"\r\n", "\n", "AA\nEC", "AAEC\r\n", "\rAAEC", "AAF=", "AAEC=", "AA==AA=="} {
		if v := answer(b64); v.Stored {
			t.Errorf("%q answered as %q", b64, v.TimeAssertion)
		}
	}
}
