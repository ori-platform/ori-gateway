// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package alertdelivery

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/mqttauth"
	"github.com/ori-platform/ori-gateway/internal/mqttauth/mqttauthtest"
)

// fakeClock is a settable wall clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) set(t time.Time) {
	c.mu.Lock()
	c.t = t
	c.mu.Unlock()
}

// testRecords returns distinct records the store admits, from the transport
// corpus's accepted requests.
func testRecords(t *testing.T) [][]byte {
	t.Helper()
	seen := map[string]bool{}
	var out [][]byte
	for _, tc := range loadTransportCorpus(t).Requests {
		if tc.Verdict.Check != nil || seen[tc.Request.Body] {
			continue
		}
		if _, reason := form([]byte(tc.Request.Body)); reason != "" {
			continue
		}
		seen[tc.Request.Body] = true
		out = append(out, []byte(tc.Request.Body))
	}
	if len(out) < 3 {
		t.Fatalf("only %d distinct records", len(out))
	}
	return out
}

type forwardHarness struct {
	store  *Store
	dir    string
	clock  *fakeClock
	fwd    *Forwarder
	server *httptest.Server
	hits   atomic.Int64
}

const testForwardSecret = "0734739d7b9882418aae058436b4d8579d6a9d3726236541d338fa6293eb35b4"

// newForwardHarness serves answer on a TLS test server; answer gets the
// request and its verified body digest.
func newForwardHarness(t *testing.T, max int, answer func(w http.ResponseWriter, r *http.Request, digest string)) *forwardHarness {
	t.Helper()
	h := &forwardHarness{dir: filepath.Join(t.TempDir(), "q"), clock: &fakeClock{t: time.UnixMilli(1787000000000)}}
	store, err := Open(h.dir, max, h.clock.now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	h.store = store
	h.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.hits.Add(1)
		body, _ := io.ReadAll(r.Body)
		answer(w, r, RecordDigest(body))
	}))
	t.Cleanup(h.server.Close)
	fwd, err := NewForwarder(ForwarderOptions{
		Endpoint: h.server.URL, ClientID: "gateway-site-a", Secret: testForwardSecret,
		Store: store, HTTPClient: h.server.Client(), Now: h.clock.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.fwd = fwd
	return h
}

func answerJSON(w http.ResponseWriter, status int, outcome, reason, digest string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, `{"outcome":"`+outcome+`","reason":"`+reason+`","record_digest":"`+digest+`","v":1}`)
}

func (h *forwardHarness) commit(t *testing.T, device string, record []byte) Entry {
	t.Helper()
	dev, _ := form(record)
	if verdict, _ := h.store.Commit(dev, record); verdict != VerdictQueued {
		t.Fatalf("commit: %s", verdict)
	}
	for _, e := range h.store.Entries() {
		if e.Digest == strings.TrimPrefix(RecordDigest(record), "sha256:") {
			return e
		}
	}
	t.Fatal("committed record not listed")
	return Entry{}
}

// TestAStoredAnswerRetiresTheExactBytesSent: the request carries the
// record's exact bytes to the contract's path under a verifiable signature,
// and only the bound stored answer retires it.
func TestAStoredAnswerRetiresTheExactBytesSent(t *testing.T) {
	records := testRecords(t)
	var got struct {
		path, auth, digest, body string
		header                   http.Header
	}
	h := newForwardHarness(t, 8, func(w http.ResponseWriter, r *http.Request, digest string) {
		got.path, got.header, got.digest = r.URL.Path, r.Header.Clone(), digest
		answerJSON(w, 200, "stored", "", digest)
	})
	e := h.commit(t, "", records[0])
	h.fwd.forward(context.Background(), e)
	if len(h.store.Entries()) != 0 {
		t.Fatal("a stored answer did not retire the record")
	}
	if got.path != ForwardPath || got.digest != RecordDigest(records[0]) || got.header.Get(HeaderForwardDigest) != got.digest {
		t.Fatalf("request path %q digest %q header %q", got.path, got.digest, got.header.Get(HeaderForwardDigest))
	}
	sent, _ := strconv.ParseInt(got.header.Get(HeaderForwardSentAt), 10, 64)
	input, err := ForwardHMACInput(got.header.Get(HeaderForwardClient), got.header.Get(HeaderForwardKeyID), sent,
		got.header.Get(HeaderForwardNonce), got.digest)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, []byte(testForwardSecret))
	mac.Write(input)
	if got.header.Get("Authorization") != forwardAuthPrefix+hex.EncodeToString(mac.Sum(nil)) {
		t.Fatal("the request's Authorization does not verify")
	}
	if got.header.Get("Content-Type") != ForwardContentType || sent != h.clock.now().UnixMilli() {
		t.Fatalf("content type %q sent-at %d", got.header.Get("Content-Type"), sent)
	}
}

// TestAnAppChannelRecordIsHeldAcknowledgedAndForwardedUnchanged takes a v 3
// record on app from its topic to the receiver: held and acknowledged queued,
// sent as its exact bytes, and kept while a receiver that does not take v 3
// answers unsupported_version.
func TestAnAppChannelRecordIsHeldAcknowledgedAndForwardedUnchanged(t *testing.T) {
	var record string
	for _, tc := range loadAppChannelRecords(t) {
		if tc.Name == "app_row1_accepted" {
			record = tc.Record
		}
	}
	if record == "" {
		t.Fatal("the corpus has no app_row1_accepted record")
	}
	var bodies []string
	h := newForwardHarness(t, 8, func(w http.ResponseWriter, r *http.Request, digest string) {
		bodies = append(bodies, digest)
		if len(bodies) == 1 {
			answerJSON(w, 202, "retry_later", "unsupported_version", digest)
			return
		}
		answerJSON(w, 200, "stored", "", digest)
	})
	rec := &recorder{}
	receiver, err := NewReceiver(h.store, []string{"site-a-edge-01"}, rec.publish, mqttauth.NewSigningClock(time.Now, nil),
		mqttauthtest.One(t, "site-a-edge-01", testSecret, ""), h.clock.now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := receiver.Handle(context.Background(), topic, []byte(record)); err != nil {
		t.Fatal(err)
	}
	var ack acknowledgement
	if len(rec.sent) != 1 || json.Unmarshal(rec.sent[0].payload, &ack) != nil ||
		ack.Outcome != "queued" || ack.Reason != "" || ack.RecordDigest != RecordDigest([]byte(record)) {
		t.Fatalf("acknowledged %+v (%d published)", ack, len(rec.sent))
	}
	for sends, wantHeld := range []int{1, 0} {
		entries := h.store.Entries()
		if len(entries) != 1 {
			t.Fatalf("%d records held before send %d", len(entries), sends+1)
		}
		h.fwd.forward(context.Background(), entries[0])
		if held := len(h.store.Entries()); held != wantHeld {
			t.Fatalf("%d records held after send %d, want %d", held, sends+1, wantHeld)
		}
	}
	// The harness digests the body it received, so an equal digest is the
	// record's exact bytes.
	if want := RecordDigest([]byte(record)); len(bodies) != 2 || bodies[0] != want || bodies[1] != want {
		t.Fatalf("sent %v, want %s twice", bodies, want)
	}
}

// TestNothingButABoundRetireAnswerRetires: an answer for another digest,
// a redirect, an oversized body, an unpaired status and a transport failure
// each keep the record.
func TestNothingButABoundRetireAnswerRetires(t *testing.T) {
	records := testRecords(t)
	other := RecordDigest([]byte("another record"))
	cases := map[string]func(w http.ResponseWriter, r *http.Request, digest string){
		"another digest": func(w http.ResponseWriter, _ *http.Request, _ string) { answerJSON(w, 200, "stored", "", other) },
		"redirect": func(w http.ResponseWriter, r *http.Request, _ string) {
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		},
		"oversized": func(w http.ResponseWriter, _ *http.Request, digest string) {
			w.WriteHeader(200)
			_, _ = io.WriteString(w, `{"outcome":"stored","reason":"","record_digest":"`+digest+`","v":1}`+strings.Repeat(" ", MaxForwardResponseBytes))
		},
		"unpaired":  func(w http.ResponseWriter, _ *http.Request, digest string) { answerJSON(w, 201, "stored", "", digest) },
		"transport": func(w http.ResponseWriter, _ *http.Request, _ string) { panic(http.ErrAbortHandler) },
	}
	for name, answer := range cases {
		t.Run(name, func(t *testing.T) {
			h := newForwardHarness(t, 8, answer)
			h.server.Config.ErrorLog = nil
			e := h.commit(t, "", records[0])
			h.fwd.forward(context.Background(), e)
			if len(h.store.Entries()) != 1 {
				t.Fatal("the record left custody")
			}
			if name == "redirect" && h.hits.Load() != 1 {
				t.Fatalf("redirect followed: %d requests", h.hits.Load())
			}
			if a := h.fwd.pending[e.Digest]; a == nil || !a.next.After(h.clock.now()) {
				t.Fatal("no back-off scheduled")
			}
		})
	}
}

// TestARefusalRejectsDurablyAndCounts: a bound 422 moves the record into the
// rejected store with its reason, and the count survives a reopen.
func TestARefusalRejectsDurablyAndCounts(t *testing.T) {
	records := testRecords(t)
	h := newForwardHarness(t, 8, func(w http.ResponseWriter, _ *http.Request, digest string) {
		answerJSON(w, 422, "refused", "signature_invalid", digest)
	})
	e := h.commit(t, "", records[0])
	h.fwd.forward(context.Background(), e)
	if len(h.store.Entries()) != 0 {
		t.Fatal("a rejected record stayed in custody")
	}
	if got := h.store.Rejections(e.Device); got.Rejected["signature_invalid"] != 1 || got.StoreState != StateAvailable {
		t.Fatalf("rejections %+v", got)
	}
	if err := h.store.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := Open(h.dir, 8, h.clock.now)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if got := again.Rejections(e.Device); got.Rejected["signature_invalid"] != 1 || len(again.Entries()) != 0 {
		t.Fatalf("after reopen: %+v, %d in custody", got, len(again.Entries()))
	}
	// The rejected file holds the exact bytes after its header line.
	files, _ := filepath.Glob(filepath.Join(h.dir, rejectedDirName, "*"+rejectedSuffix))
	if len(files) != 1 {
		t.Fatalf("%d rejected files", len(files))
	}
	body, _ := os.ReadFile(files[0])
	if _, rest, _ := strings.Cut(string(body), "\n"); rest != string(records[0]) {
		t.Fatal("the rejected payload is not the record's exact bytes")
	}
}

// TestAHoldEndsSevenDaysAfterItsFirstAnswer: answers alternating between the
// two held-back reasons, a restart and a clock set back never extend the
// hold; at its deadline the record is rejected under the last reason, even
// without another answer.
func TestAHoldEndsSevenDaysAfterItsFirstAnswer(t *testing.T) {
	records := testRecords(t)
	reason := "key_not_enrolled"
	var mu sync.Mutex
	h := newForwardHarness(t, 8, func(w http.ResponseWriter, _ *http.Request, digest string) {
		mu.Lock()
		defer mu.Unlock()
		if reason == "not_owned" {
			answerJSON(w, 403, "refused", reason, digest)
			return
		}
		answerJSON(w, 202, "retry_later", reason, digest)
	})
	start := h.clock.now()
	e := h.commit(t, "", records[0])
	h.fwd.forward(context.Background(), e)
	h.clock.set(start.Add(3 * 24 * time.Hour))
	mu.Lock()
	reason = "not_owned"
	mu.Unlock()
	h.fwd.forward(context.Background(), e)
	// A clock set back before the latest answer.
	h.clock.set(start.Add(24 * time.Hour))
	if ended, _ := h.store.HoldEnded(e.Digest); ended {
		t.Fatal("ended early")
	}
	// Restart: the hold is durable.
	if err := h.store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := Open(h.dir, 8, h.clock.now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	h.fwd.store = store
	// From the latest recorded instant (day 3), 4 days on is the deadline,
	// though the wall clock reads day 5 then.
	h.clock.set(start.Add(5*24*time.Hour - time.Millisecond))
	if ended, _ := store.HoldEnded(e.Digest); ended {
		t.Fatal("ended before the deadline")
	}
	h.clock.set(start.Add(HoldBound))
	hits := h.hits.Load()
	h.fwd.forward(context.Background(), e)
	if h.hits.Load() != hits {
		t.Fatal("a record past its hold was sent again")
	}
	if len(store.Entries()) != 0 || store.Rejections(e.Device).Rejected["not_owned"] != 1 {
		t.Fatalf("not rejected under the last reason: %+v", store.Rejections(e.Device))
	}
}

// TestCapacityEvictsOnlyRejectedPayloadsAndCountsBoth: a device's rejected
// share evicts its oldest payload, counted apart from the rejection; neither
// count ever decreases, retention expiry counts nothing.
func TestCapacityEvictsOnlyRejectedPayloadsAndCountsBoth(t *testing.T) {
	records := testRecords(t)
	h := newForwardHarness(t, 1, func(w http.ResponseWriter, _ *http.Request, digest string) {
		answerJSON(w, 400, "refused", "malformed", digest)
	})
	device, _ := form(records[0])
	var same [][]byte
	for _, r := range records {
		if d, _ := form(r); d == device {
			same = append(same, r)
		}
	}
	if len(same) < 2 {
		t.Skip("the corpus has one record for the device")
	}
	for _, r := range same[:2] {
		e := h.commit(t, "", r)
		h.fwd.forward(context.Background(), e)
	}
	got := h.store.Rejections(device)
	if got.Rejected["malformed"] != 2 || got.Evicted["malformed"] != 1 {
		t.Fatalf("rejections %+v", got)
	}
	h.clock.set(h.clock.now().Add(RejectedRetention))
	h.store.ExpireRejected()
	files, _ := filepath.Glob(filepath.Join(h.dir, rejectedDirName, "*"+rejectedSuffix))
	if got := h.store.Rejections(device); len(files) != 0 || got.Rejected["malformed"] != 2 || got.Evicted["malformed"] != 1 {
		t.Fatalf("after expiry: %d files, %+v", len(files), got)
	}
}

// TestAMoveCutShortIsFinishedOrUndoneOnce: a record crashed mid-move into
// the rejected store leaves custody, counted once, when its rejected file
// committed, and returns to custody, uncounted, when it did not.
func TestAMoveCutShortIsFinishedOrUndoneOnce(t *testing.T) {
	records := testRecords(t)
	for _, committed := range []bool{true, false} {
		dir := filepath.Join(t.TempDir(), "q")
		clock := &fakeClock{t: time.UnixMilli(1787000000000)}
		store, err := Open(dir, 8, clock.now)
		if err != nil {
			t.Fatal(err)
		}
		device, _ := form(records[0])
		if v, _ := store.Commit(device, records[0]); v != VerdictQueued {
			t.Fatal(v)
		}
		_ = store.Close()
		digest := strings.TrimPrefix(RecordDigest(records[0]), "sha256:")
		// The crash: the record renamed for the move to file 1, and that file
		// committed or not, with no count and no removal.
		if err := os.Rename(filepath.Join(dir, digest+recordSuffix), filepath.Join(dir, rejectingName(digest, 1))); err != nil {
			t.Fatal(err)
		}
		if committed {
			body := append(rejectedHeader(device, "key_revoked", 422, clock.now().UnixMilli()), records[0]...)
			if err := os.WriteFile(filepath.Join(dir, rejectedDirName, "1-"+digest+rejectedSuffix), body, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for range 2 {
			store, err = Open(dir, 8, clock.now)
			if err != nil {
				t.Fatal(err)
			}
			want := int64(0)
			if committed {
				want = 1
			}
			inCustody := len(store.Entries())
			if got := store.Rejections(device).Rejected["key_revoked"]; got != want || inCustody != 1-int(want) || !store.Available() {
				t.Fatalf("committed=%v: count %d, %d in custody, available %v", committed, got, inCustody, store.Available())
			}
			_ = store.Close()
		}
		leftovers, _ := filepath.Glob(filepath.Join(dir, "*"+rejectingInfix+"*"))
		if len(leftovers) != 0 {
			t.Fatalf("a moving file remains: %v", leftovers)
		}
	}
}

// TestBytesRejectedAgainAreANewRejection: bytes committed again after their
// record was rejected are a new record, and their rejection is counted and
// recorded under its own reason, the first copy kept.
func TestBytesRejectedAgainAreANewRejection(t *testing.T) {
	records := testRecords(t)
	dir := filepath.Join(t.TempDir(), "q")
	clock := &fakeClock{t: time.UnixMilli(1787000000000)}
	store, err := Open(dir, 8, clock.now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	device, _ := form(records[0])
	digest := strings.TrimPrefix(RecordDigest(records[0]), "sha256:")
	for _, reason := range []string{"signature_invalid", "key_revoked"} {
		if v, _ := store.Commit(device, records[0]); v != VerdictQueued {
			t.Fatalf("commit before %s: %s", reason, v)
		}
		if err := store.Reject(digest, reason, 422); err != nil {
			t.Fatal(err)
		}
	}
	got := store.Rejections(device)
	files, _ := filepath.Glob(filepath.Join(dir, rejectedDirName, "*"+rejectedSuffix))
	if got.Rejected["signature_invalid"] != 1 || got.Rejected["key_revoked"] != 1 || len(files) != 2 || len(store.Entries()) != 0 {
		t.Fatalf("rejections %+v, %d files, %d in custody", got, len(files), len(store.Entries()))
	}
}

// TestACountedEvictionIsNeverCountedTwice: an eviction counted, whose file
// was not removed before a crash, is removed uncounted when the store is next
// read.
func TestACountedEvictionIsNeverCountedTwice(t *testing.T) {
	records := testRecords(t)
	dir := filepath.Join(t.TempDir(), "q")
	clock := &fakeClock{t: time.UnixMilli(1787000000000)}
	store, err := Open(dir, 1, clock.now)
	if err != nil {
		t.Fatal(err)
	}
	device, _ := form(records[0])
	var same [][]byte
	for _, r := range records {
		if d, _ := form(r); d == device {
			same = append(same, r)
		}
	}
	if len(same) < 2 {
		t.Skip("the corpus has one record for the device")
	}
	reject := func(r []byte) error {
		if v, _ := store.Commit(device, r); v != VerdictQueued {
			t.Fatal(v)
		}
		return store.Reject(strings.TrimPrefix(RecordDigest(r), "sha256:"), "malformed", 400)
	}
	if err := reject(same[0]); err != nil {
		t.Fatal(err)
	}
	// The crash: the eviction's count is written, its removal never is.
	removeRejected = func(string) error { return os.ErrPermission }
	t.Cleanup(func() { removeRejected = os.Remove })
	if err := reject(same[1]); err == nil {
		t.Fatal("a failed eviction did not fail the rejection")
	}
	if len(store.Entries()) != 1 {
		t.Fatal("a record left custody though its share could not be made")
	}
	removeRejected = os.Remove
	_ = store.Close()
	for range 2 {
		store, err = Open(dir, 1, clock.now)
		if err != nil {
			t.Fatal(err)
		}
		files, _ := filepath.Glob(filepath.Join(dir, rejectedDirName, "*"+rejectedSuffix))
		if got := store.Rejections(device); len(files) != 0 || got.Evicted["malformed"] != 1 || got.Rejected["malformed"] != 1 {
			t.Fatalf("after the crash: %d files, %+v", len(files), got)
		}
		_ = store.Close()
	}
}

// TestAtMostFourRequestsAreInFlight: the forwarder never has more than
// MaxForwardRequests exchanges open.
func TestAtMostFourRequestsAreInFlight(t *testing.T) {
	records := testRecords(t)
	var open, peak atomic.Int64
	release := make(chan struct{})
	h := newForwardHarness(t, 64, func(w http.ResponseWriter, _ *http.Request, digest string) {
		n := open.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		<-release
		open.Add(-1)
		answerJSON(w, 200, "stored", "", digest)
	})
	for _, r := range records {
		h.commit(t, "", r)
	}
	if len(records) <= MaxForwardRequests {
		t.Skip("too few records to exceed the bound")
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	h.fwd.dispatch(ctx, &wg)
	h.fwd.dispatch(ctx, &wg)
	deadline := time.Now().Add(5 * time.Second)
	for open.Load() < MaxForwardRequests && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := len(h.fwd.inFlight); got != MaxForwardRequests {
		t.Fatalf("%d in flight", got)
	}
	close(release)
	wg.Wait()
	cancel()
	if peak.Load() > MaxForwardRequests {
		t.Fatalf("peak %d", peak.Load())
	}
}

func TestTheEndpointIsAnHTTPSOrigin(t *testing.T) {
	for endpoint, ok := range map[string]bool{
		"https://receiver.example":      true,
		"https://receiver.example:8443": true,
		"http://receiver.example":       false,
		"https://receiver.example/":     false,
		"https://receiver.example/v1":   false,
		"https://u@receiver.example":    false,
		"https://receiver.example?x=1":  false,
		"https://receiver.example?":     false,
		"https://receiver.example#f":    false,
		"https://receiver.example#":     false,
		"https://":                      false,
		"https://:443":                  false,
		"receiver.example":              false,
		"":                              false,
	} {
		_, err := forwardOrigin(endpoint)
		if (err == nil) != ok {
			t.Errorf("%q: err %v", endpoint, err)
		}
	}
}

func TestRetryAfterReadsDeltaSecondsOnly(t *testing.T) {
	for value, want := range map[string]time.Duration{
		"":                              0,
		"5":                             5 * time.Second,
		"0":                             0,
		"-1":                            0,
		"1.5":                           0,
		"Wed, 21 Oct 2026 07:28:00 GMT": 0,
		"9999999":                       0,
	} {
		if got := retryAfter(value); got != want {
			t.Errorf("%q: %v, want %v", value, got, want)
		}
	}
}

// TestTheBackOffDoublesToItsCeiling: one second, doubling, to 300 s, or
// 3600 s for retry_later with a reason; a Retry-After within the long
// ceiling replaces it.
func TestTheBackOffDoublesToItsCeiling(t *testing.T) {
	h := newForwardHarness(t, 1, func(http.ResponseWriter, *http.Request, string) {})
	for i, want := range []time.Duration{1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300} {
		h.fwd.backoff(Entry{Digest: "d"}, causeExchangeFailed, 0, backoffCeiling, 0)
		if got := h.fwd.pending["d"].next.Sub(h.clock.now()); got != want*time.Second {
			t.Fatalf("step %d: %v, want %v", i, got, want*time.Second)
		}
	}
	for range 20 {
		h.fwd.backoff(Entry{Digest: "l"}, causeExchangeFailed, 0, longBackoffCeiling, 0)
	}
	if got := h.fwd.pending["l"].next.Sub(h.clock.now()); got != longBackoffCeiling {
		t.Fatalf("long ceiling %v", got)
	}
	h.fwd.backoff(Entry{Digest: "r"}, causeExchangeFailed, 0, backoffCeiling, 90*time.Second)
	if got := h.fwd.pending["r"].next.Sub(h.clock.now()); got != 90*time.Second {
		t.Fatalf("retry-after %v", got)
	}
	h.fwd.backoff(Entry{Digest: "r"}, causeExchangeFailed, 0, backoffCeiling, 10*time.Hour)
	if got := h.fwd.pending["r"].next.Sub(h.clock.now()); got != longBackoffCeiling {
		t.Fatalf("retry-after bound %v", got)
	}
}

// TestAClockSetBackNeverStallsAHold: within a run, a wall clock set back
// before the latest recorded instant does not stop the hold's time, which
// counts on the monotonic clock; that time is carried across a restart in the
// latest instant written at each answer.
func TestAClockSetBackNeverStallsAHold(t *testing.T) {
	records := testRecords(t)
	h := newForwardHarness(t, 8, func(w http.ResponseWriter, _ *http.Request, digest string) {
		answerJSON(w, 202, "retry_later", "key_not_enrolled", digest)
	})
	mono := &fakeClock{t: time.Unix(0, 0)}
	h.store.mono = mono.now
	start := h.clock.now()
	e := h.commit(t, "", records[0])
	h.fwd.forward(context.Background(), e)
	// Three real days pass, the wall clock with them; an answer records it.
	mono.set(mono.now().Add(3 * 24 * time.Hour))
	h.clock.set(start.Add(3 * 24 * time.Hour))
	h.fwd.forward(context.Background(), e)
	// The wall clock is set back two days; four more real days pass.
	h.clock.set(start.Add(24 * time.Hour))
	mono.set(mono.now().Add(4*24*time.Hour - time.Millisecond))
	if ended, _ := h.store.HoldEnded(e.Digest); ended {
		t.Fatal("ended before seven real days")
	}
	mono.set(mono.now().Add(time.Millisecond))
	if ended, _ := h.store.HoldEnded(e.Digest); !ended {
		t.Fatal("a clock set back stalled the hold")
	}
	// An answer now records the instant the hold has reached, so a restart
	// does not lose it, though the wall clock still reads day 1.
	ended, err := h.store.Hold(e.Digest, "not_owned")
	if err != nil || !ended {
		t.Fatalf("hold %v %v", ended, err)
	}
	if err := h.store.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := Open(h.dir, 8, h.clock.now)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if ended, _ := again.HoldEnded(e.Digest); !ended {
		t.Fatal("a restart lost the time the hold had run")
	}
}

// TestARejectionThatCannotCommitLeavesTheRecordInCustody: when the
// rejected copy cannot be written, the record stays in custody, readable and
// uncounted; when it is written but its directory cannot be synced, the
// record stays until the rejected store is read again, which then finishes
// the move, counted once.
func TestARejectionThatCannotCommitLeavesTheRecordInCustody(t *testing.T) {
	records := testRecords(t)
	device, _ := form(records[0])
	digest := strings.TrimPrefix(RecordDigest(records[0]), "sha256:")

	t.Run("write fails", func(t *testing.T) {
		store := openStore(t, filepath.Join(t.TempDir(), "q"), 8)
		if v, _ := store.Commit(device, records[0]); v != VerdictQueued {
			t.Fatal(v)
		}
		if err := os.Chmod(store.rejDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(store.rejDir, 0o700) })
		if err := store.Reject(digest, "malformed", 400); err == nil {
			t.Fatal("a rejection that could not be written succeeded")
		}
		if _, err := store.Payload(digest); err != nil || len(store.Entries()) != 1 {
			t.Fatalf("the record left custody: %v", err)
		}
		if got := store.Rejections(device).Rejected["malformed"]; got != 0 {
			t.Fatalf("counted %d", got)
		}
	})

	t.Run("sync fails", func(t *testing.T) {
		store := openStore(t, filepath.Join(t.TempDir(), "q"), 8)
		if v, _ := store.Commit(device, records[0]); v != VerdictQueued {
			t.Fatal(v)
		}
		sync := store.syncDir
		store.syncDir = func(dir string) error {
			if dir == store.rejDir {
				return os.ErrPermission
			}
			return sync(dir)
		}
		if err := store.Reject(digest, "malformed", 400); err == nil {
			t.Fatal("a rejection whose copy is not durable succeeded")
		}
		if len(store.Entries()) != 1 {
			t.Fatal("the record left custody before its copy was durable")
		}
		store.syncDir = sync
		if _, err := store.Payload(digest); err == nil {
			t.Fatal("the record was read though its move had committed")
		}
		if got := store.Rejections(device).Rejected["malformed"]; got != 1 || len(store.Entries()) != 0 {
			t.Fatalf("after the store was read again: count %d, %d in custody", got, len(store.Entries()))
		}
		if moving, _ := filepath.Glob(filepath.Join(store.dir, "*"+rejectingInfix+"*")); len(moving) != 0 {
			t.Fatalf("a finished move left its file: %v", moving)
		}
	})

	t.Run("custody sync fails", func(t *testing.T) {
		store := openStore(t, filepath.Join(t.TempDir(), "q"), 8)
		if v, _ := store.Commit(device, records[0]); v != VerdictQueued {
			t.Fatal(v)
		}
		sync := store.syncDir
		store.syncDir = func(dir string) error {
			if dir == store.dir {
				return os.ErrPermission
			}
			return sync(dir)
		}
		if err := store.Reject(digest, "malformed", 400); err == nil {
			t.Fatal("a rejection whose move is not durable succeeded")
		}
		if files, _ := filepath.Glob(filepath.Join(store.rejDir, "*"+rejectedSuffix)); len(files) != 0 {
			t.Fatal("the rejected copy was written before the move was durable")
		}
		store.syncDir = sync
		if _, err := store.Payload(digest); err != nil || store.Rejections(device).Rejected["malformed"] != 0 {
			t.Fatalf("the move was not undone: %v", err)
		}
	})
}

// TestAMoveCutShortIsSettledBeforeAnyEviction: once the rejected store is
// read again, a move cut short is finished before eviction can remove its
// file, so its record never returns to custody to be rejected and counted a
// second time.
func TestAMoveCutShortIsSettledBeforeAnyEviction(t *testing.T) {
	records := testRecords(t)
	device, _ := form(records[0])
	var same [][]byte
	for _, r := range records {
		if d, _ := form(r); d == device {
			same = append(same, r)
		}
	}
	if len(same) < 3 {
		t.Skip("the corpus has fewer than three records for the device")
	}
	store := openStore(t, filepath.Join(t.TempDir(), "q"), 2)
	digestOf := func(r []byte) string { return strings.TrimPrefix(RecordDigest(r), "sha256:") }
	commit := func(r []byte) {
		if v, _ := store.Commit(device, r); v != VerdictQueued {
			t.Fatal(v)
		}
	}
	commit(same[0])
	sync := store.syncDir
	store.syncDir = func(dir string) error {
		if dir == store.rejDir {
			return os.ErrPermission
		}
		return sync(dir)
	}
	if err := store.Reject(digestOf(same[0]), "signature_invalid", 422); err == nil {
		t.Fatal("a rejection whose copy is not durable succeeded")
	}
	store.syncDir = sync
	for _, r := range same[1:3] {
		commit(r)
		if err := store.Reject(digestOf(r), "malformed", 400); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Payload(digestOf(same[0])); err == nil {
		t.Fatal("the first record returned to custody")
	}
	got := store.Rejections(device)
	if got.Rejected["signature_invalid"] != 1 || got.Rejected["malformed"] != 2 || got.Evicted["signature_invalid"] != 1 || len(store.Entries()) != 0 {
		t.Fatalf("rejections %+v, %d in custody", got, len(store.Entries()))
	}
}

// TestAnUndecidableMoveLeavesCustodyUnavailable: a move cut short is never
// undone while the rejected store cannot be read, since its file may be
// durable and counted.
func TestAnUndecidableMoveLeavesCustodyUnavailable(t *testing.T) {
	records := testRecords(t)
	dir := filepath.Join(t.TempDir(), "q")
	store := openStore(t, dir, 8)
	device, _ := form(records[0])
	if v, _ := store.Commit(device, records[0]); v != VerdictQueued {
		t.Fatal(v)
	}
	_ = store.Close()
	digest := strings.TrimPrefix(RecordDigest(records[0]), "sha256:")
	if err := os.Rename(filepath.Join(dir, digest+recordSuffix), filepath.Join(dir, rejectingName(digest, 1))); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, rejectedDirName, countersName), []byte("not counters"), 0o600); err != nil {
		t.Fatal(err)
	}
	again, err := Open(dir, 8, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if again.Available() {
		t.Fatal("custody read as available with a move it cannot decide")
	}
	if _, err := os.Stat(filepath.Join(dir, rejectingName(digest, 1))); err != nil {
		t.Fatalf("the undecidable move was changed: %v", err)
	}
}

// TestAnExchangeEndsAtItsDeadline: a receiver that never answers keeps the
// record, and the exchange ends at the deadline.
func TestAnExchangeEndsAtItsDeadline(t *testing.T) {
	records := testRecords(t)
	h := newForwardHarness(t, 8, func(_ http.ResponseWriter, r *http.Request, _ string) {
		<-r.Context().Done()
	})
	h.fwd.deadline = 100 * time.Millisecond
	e := h.commit(t, "", records[0])
	begun := time.Now()
	h.fwd.forward(context.Background(), e)
	if took := time.Since(begun); took > 5*time.Second {
		t.Fatalf("the exchange took %v", took)
	}
	if len(h.store.Entries()) != 1 || h.fwd.pending[e.Digest] == nil {
		t.Fatal("a timed-out exchange did not keep the record and back off")
	}
}

// TestARetireThatFailsIsSentAgainLater: a stored answer whose retirement
// cannot be made durable backs off, and the record is sent again.
func TestARetireThatFailsIsSentAgainLater(t *testing.T) {
	records := testRecords(t)
	h := newForwardHarness(t, 8, func(w http.ResponseWriter, _ *http.Request, digest string) {
		answerJSON(w, 200, "stored", "", digest)
	})
	e := h.commit(t, "", records[0])
	h.store.syncDir = func(string) error { return os.ErrPermission }
	h.fwd.forward(context.Background(), e)
	if a := h.fwd.pending[e.Digest]; a == nil || !a.next.After(h.clock.now()) {
		t.Fatal("a failed retirement scheduled no back-off")
	}
}

// TestAnUnreadableHoldLeavesTheStoreUnavailable: a hold file that does not
// read as a hold is never guessed at.
func TestAnUnreadableHoldLeavesTheStoreUnavailable(t *testing.T) {
	records := testRecords(t)
	dir := filepath.Join(t.TempDir(), "q")
	store := openStore(t, dir, 8)
	device, _ := form(records[0])
	if v, _ := store.Commit(device, records[0]); v != VerdictQueued {
		t.Fatal(v)
	}
	_ = store.Close()
	digest := strings.TrimPrefix(RecordDigest(records[0]), "sha256:")
	for _, body := range []string{"", "1 2\n", "2 1 not_owned\n", "1 2 malformed\n", "1 2 not_owned", "x 2 not_owned\n"} {
		if err := os.WriteFile(filepath.Join(dir, digest+holdSuffix), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		again, err := Open(dir, 8, nil)
		if err != nil {
			t.Fatal(err)
		}
		if again.Available() {
			t.Errorf("hold %q read as a hold", body)
		}
		_ = again.Close()
	}
}

// TestACountersFileNamingAnotherFileIsRefused: the counters file never
// names a path outside the rejected store, and is refused when it does.
func TestACountersFileNamingAnotherFileIsRefused(t *testing.T) {
	records := testRecords(t)
	dir := filepath.Join(t.TempDir(), "q")
	store := openStore(t, dir, 8)
	device, _ := form(records[0])
	if v, _ := store.Commit(device, records[0]); v != VerdictQueued {
		t.Fatal(v)
	}
	_ = store.Close()
	digest := strings.TrimPrefix(RecordDigest(records[0]), "sha256:")
	for _, body := range []string{
		`{"seq":0,"rejected":{},"evicted":{},"evicting":"../` + digest + `.record"}`,
		`{"seq":0,"rejected":{"d":{"malformed":-1}},"evicted":{},"evicting":""}`,
		`{"seq":0,"rejected":{"d":{"other":1}},"evicted":{},"evicting":""}`,
		`{"seq":0,"rejected":{},"evicted":{},"evicting":"","extra":1}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, rejectedDirName, countersName), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		again, err := Open(dir, 8, nil)
		if err != nil {
			t.Fatal(err)
		}
		if again.Rejections(device).StoreState != StateUnavailable {
			t.Errorf("counters %s accepted", body)
		}
		_ = again.Close()
		if _, err := os.Stat(filepath.Join(dir, digest+recordSuffix)); err != nil {
			t.Fatalf("a custody record was removed: %v", err)
		}
	}
}

// TestAHoldWhoseSyncFailedNeverStartsAgain: a hold file renamed into place
// whose directory sync failed is the hold in memory too, so the next
// held-back answer does not start it again.
func TestAHoldWhoseSyncFailedNeverStartsAgain(t *testing.T) {
	records := testRecords(t)
	clock := &fakeClock{t: time.UnixMilli(1787000000000)}
	store, err := Open(filepath.Join(t.TempDir(), "q"), 8, clock.now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	device, _ := form(records[0])
	if v, _ := store.Commit(device, records[0]); v != VerdictQueued {
		t.Fatal(v)
	}
	digest := strings.TrimPrefix(RecordDigest(records[0]), "sha256:")
	sync := store.syncDir
	store.syncDir = func(string) error { return os.ErrPermission }
	if _, err := store.Hold(digest, "not_owned"); err == nil {
		t.Fatal("a hold whose sync failed succeeded")
	}
	store.syncDir = sync
	clock.set(clock.now().Add(HoldBound))
	if ended, err := store.Hold(digest, "not_owned"); err != nil || !ended {
		t.Fatalf("the hold started again: ended %v, %v", ended, err)
	}
}

// TestAHoldEndsAtItsDeadlineWhileBackingOff: a record whose hold has ended
// is rejected at the next scan, though its back-off has not run out.
func TestAHoldEndsAtItsDeadlineWhileBackingOff(t *testing.T) {
	records := testRecords(t)
	h := newForwardHarness(t, 8, func(w http.ResponseWriter, _ *http.Request, digest string) {
		answerJSON(w, 403, "refused", "not_owned", digest)
	})
	e := h.commit(t, "", records[0])
	h.fwd.forward(context.Background(), e)
	h.clock.set(h.clock.now().Add(HoldBound))
	h.fwd.pending[e.Digest].next = h.clock.now().Add(time.Hour)
	var wg sync.WaitGroup
	h.fwd.dispatch(context.Background(), &wg)
	wg.Wait()
	if len(h.store.Entries()) != 0 || h.store.Rejections(e.Device).Rejected["not_owned"] != 1 {
		t.Fatalf("not rejected at the deadline: %+v", h.store.Rejections(e.Device))
	}
}

// TestAReloadWithinARunKeepsAHoldsProgress: a store read again within a run,
// after a fault, keeps the real time a hold has run, though the wall clock
// was set back.
func TestAReloadWithinARunKeepsAHoldsProgress(t *testing.T) {
	records := testRecords(t)
	clock := &fakeClock{t: time.UnixMilli(1787000000000)}
	mono := &fakeClock{t: time.Unix(0, 0)}
	store, err := Open(filepath.Join(t.TempDir(), "q"), 8, clock.now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.mono = mono.now
	device, _ := form(records[0])
	if v, _ := store.Commit(device, records[0]); v != VerdictQueued {
		t.Fatal(v)
	}
	digest := strings.TrimPrefix(RecordDigest(records[0]), "sha256:")
	start := clock.now()
	if _, err := store.Hold(digest, "not_owned"); err != nil {
		t.Fatal(err)
	}
	mono.set(mono.now().Add(3 * 24 * time.Hour))
	clock.set(start.Add(3 * 24 * time.Hour))
	if _, err := store.Hold(digest, "not_owned"); err != nil {
		t.Fatal(err)
	}
	clock.set(start.Add(24 * time.Hour))
	mono.set(mono.now().Add(2 * 24 * time.Hour))
	// A fault, and the store read again at the next commit.
	store.available.Store(false)
	if v, _ := store.Commit(device, records[1]); v != VerdictQueued {
		t.Fatalf("commit after the fault: %s", v)
	}
	mono.set(mono.now().Add(2 * 24 * time.Hour))
	if ended, _ := store.HoldEnded(digest); !ended {
		t.Fatal("the reload lost the time the hold had run")
	}
}

// TestHeldCountsCustodyUnderAHoldByItsLatestReason: custody reports every
// held reason, zero included; a record counts under the reason of its latest
// held-back answer, and still counts once its hold has ended, until it is
// moved out.
func TestHeldCountsCustodyUnderAHoldByItsLatestReason(t *testing.T) {
	records := testRecords(t)
	clock := &fakeClock{t: time.UnixMilli(1787000000000)}
	store, err := Open(filepath.Join(t.TempDir(), "q"), 8, clock.now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	device, _ := form(records[0])
	for _, r := range records[:2] {
		if v, _ := store.Commit(device, r); v != VerdictQueued {
			t.Fatal(v)
		}
	}
	want := func(enrolled, owned int64) {
		t.Helper()
		got := store.Custody(device).Held
		if len(got) != len(HeldReasons) || got["key_not_enrolled"] != enrolled || got["not_owned"] != owned {
			t.Fatalf("held = %v, want key_not_enrolled %d, not_owned %d", got, enrolled, owned)
		}
	}
	want(0, 0)
	digest := strings.TrimPrefix(RecordDigest(records[0]), "sha256:")
	if _, err := store.Hold(digest, "key_not_enrolled"); err != nil {
		t.Fatal(err)
	}
	want(1, 0)
	if _, err := store.Hold(digest, "not_owned"); err != nil {
		t.Fatal(err)
	}
	want(0, 1)
	clock.set(clock.now().Add(HoldBound))
	if ended, _ := store.HoldEnded(digest); !ended {
		t.Fatal("the hold did not end")
	}
	want(0, 1)
	if got := store.Custody("another-device").Held; len(got) != len(HeldReasons) || got["not_owned"] != 0 {
		t.Fatalf("another device's held = %v", got)
	}
	if err := store.Reject(digest, "not_owned", 0); err != nil {
		t.Fatal(err)
	}
	want(0, 0)
}

// TestUnauthenticatedRefusalsCountEvery400Only: every send answered with the
// unauthenticated form under 400 counts, a retry included; a 401 and an
// authenticated 400, which is a rejection, do not.
func TestUnauthenticatedRefusalsCountEvery400Only(t *testing.T) {
	records := testRecords(t)
	status := 400
	h := newForwardHarness(t, 8, func(w http.ResponseWriter, _ *http.Request, digest string) {
		if status == 0 {
			answerJSON(w, 400, "refused", "malformed", digest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"outcome":"refused","reason":"","v":1}`)
	})
	e := h.commit(t, "", records[0])
	h.fwd.forward(context.Background(), e)
	h.fwd.forward(context.Background(), e)
	status = 401
	h.fwd.forward(context.Background(), e)
	if got := h.fwd.UnauthenticatedRefusals(e.Device); got != 2 {
		t.Fatalf("unauthenticated refusals = %d, want 2", got)
	}
	status = 0
	h.fwd.forward(context.Background(), e)
	if got := h.fwd.UnauthenticatedRefusals(e.Device); got != 2 || h.store.Rejections(e.Device).Rejected["malformed"] != 1 {
		t.Fatalf("an authenticated 400: unauthenticated %d, rejections %+v", got, h.store.Rejections(e.Device))
	}
	if got := h.fwd.UnauthenticatedRefusals("another-device"); got != 0 {
		t.Fatalf("another device reads %d", got)
	}
}
