// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package cloudhop

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/asynclog"
)

const (
	testSecret   = "e2810172bbbb1c654713d40a9b17710776ec920e06a7a3fbf1db9f31fe7709dc"
	testClientID = "gateway-site-a"
)

// received is one request as the receiver saw it.
type received struct {
	path   string
	header http.Header
	body   []byte
}

// receiver is a TLS test receiver that verifies each request's HMAC as
// the cloud receiver would, records it, and answers with answer.
type receiver struct {
	t       *testing.T
	server  *httptest.Server
	mu      sync.Mutex
	got     []received
	answer  func(r received) (int, http.Header, string)
	reqs    chan received
	active  atomic.Int32
	peak    atomic.Int32
	holdFor time.Duration
}

func newReceiver(t *testing.T, answer func(r received) (int, http.Header, string)) *receiver {
	t.Helper()
	rc := &receiver{t: t, answer: answer, reqs: make(chan received, 64)}
	rc.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := rc.active.Add(1)
		defer rc.active.Add(-1)
		for {
			p := rc.peak.Load()
			if n <= p || rc.peak.CompareAndSwap(p, n) {
				break
			}
		}
		if rc.holdFor > 0 {
			time.Sleep(rc.holdFor)
		}
		body, _ := io.ReadAll(r.Body)
		got := received{path: r.URL.RequestURI(), header: r.Header.Clone(), body: body}
		rc.verify(got)
		rc.mu.Lock()
		rc.got = append(rc.got, got)
		rc.mu.Unlock()
		status, header, response := rc.answer(got)
		maps.Copy(w.Header(), header)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, response)
		rc.reqs <- got
	}))
	t.Cleanup(rc.server.Close)
	return rc
}

// verify checks a request as checks 2 to 4 of Order would.
func (rc *receiver) verify(r received) {
	t := rc.t
	keyID, _ := KeyID(testSecret)
	h := r.header
	if r.header.Get("Content-Type") != ContentType || h.Get(HeaderClient) != testClientID || h.Get(HeaderKeyID) != keyID {
		t.Errorf("headers %v", h)
	}
	if h.Get(HeaderDigest) != BodyDigest(r.body) {
		t.Errorf("digest %s for a body of %d bytes", h.Get(HeaderDigest), len(r.body))
	}
	sentAt, err := strconv.ParseInt(h.Get(HeaderSentAt), 10, 64)
	if err != nil {
		t.Errorf("sent-at %q", h.Get(HeaderSentAt))
	}
	if !nonceForm.MatchString(h.Get(HeaderNonce)) {
		t.Errorf("nonce %q", h.Get(HeaderNonce))
	}
	input, err := HMACInput(testClientID, keyID, sentAt, h.Get(HeaderNonce), r.path, h.Get(HeaderDigest))
	if err != nil {
		t.Error(err)
	}
	mac := hmac.New(sha256.New, []byte(testSecret))
	mac.Write(input)
	if h.Get("Authorization") != authPrefix+hex.EncodeToString(mac.Sum(nil)) {
		t.Errorf("authorization does not verify")
	}
}

func (rc *receiver) next(t *testing.T) received {
	t.Helper()
	select {
	case r := <-rc.reqs:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("no request arrived")
	}
	return received{}
}

func storedAnswer(r received) (int, http.Header, string) {
	return http.StatusOK, nil, `{"body_digest":"` + BodyDigest(r.body) + `","outcome":"stored","reason":"","v":1}`
}

func newTestSender(t *testing.T, rc *receiver, opts Options) *Sender {
	t.Helper()
	opts.Endpoint = rc.server.URL
	opts.ClientID = testClientID
	opts.Secret = testSecret
	opts.HTTPClient = rc.server.Client()
	opts.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	s, err := NewSender(opts)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func runSender(t *testing.T, s *Sender) context.CancelFunc {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = s.Run(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("the sender did not stop")
		}
	})
	return cancel
}

func TestNewSenderRefusesSettingsOutsideTheContract(t *testing.T) {
	ok := Options{Endpoint: "https://cloud.example", ClientID: testClientID, Secret: testSecret}
	if _, err := NewSender(ok); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Options){
		"http":            func(o *Options) { o.Endpoint = "http://cloud.example" },
		"path":            func(o *Options) { o.Endpoint = "https://cloud.example/v1" },
		"trailing slash":  func(o *Options) { o.Endpoint = "https://cloud.example/" },
		"userinfo":        func(o *Options) { o.Endpoint = "https://u:p@cloud.example" },
		"query":           func(o *Options) { o.Endpoint = "https://cloud.example?x=1" },
		"fragment":        func(o *Options) { o.Endpoint = "https://cloud.example#x" },
		"client empty":    func(o *Options) { o.ClientID = "" },
		"client 129":      func(o *Options) { o.ClientID = strings.Repeat("a", 129) },
		"client lead":     func(o *Options) { o.ClientID = " gw" },
		"client trail":    func(o *Options) { o.ClientID = "gw " },
		"client non-text": func(o *Options) { o.ClientID = "gwé" },
		"secret empty":    func(o *Options) { o.Secret = "" },
	} {
		o := ok
		mutate(&o)
		_, err := NewSender(o)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), "cloud.example") || strings.Contains(err.Error(), testSecret) {
			t.Errorf("%s: the refusal names a value: %v", name, err)
		}
	}
}

// TestSiteHealthIsSentSignedAndLatest: the projection is built at the send
// and sent as its exact bytes, signed for its own path.
func TestSiteHealthIsSentSignedAndLatest(t *testing.T) {
	rc := newReceiver(t, storedAnswer)
	var builds atomic.Int32
	s := newTestSender(t, rc, Options{SiteHealth: func() ([]byte, error) {
		builds.Add(1)
		return []byte(`{"status":"degraded"}` + "\n"), nil
	}})
	runSender(t, s)
	r := rc.next(t)
	if r.path != KindSiteHealth.Path() || string(r.body) != `{"status":"degraded"}`+"\n" {
		t.Fatalf("sent %s %q", r.path, r.body)
	}
	if builds.Load() != 1 {
		t.Fatalf("built %d times", builds.Load())
	}
}

// TestWeeklyReportIsResentUntilStoredThenDropped: a report not stored is
// sent again as the same bytes, with back-off; once stored it is not sent
// again.
func TestWeeklyReportIsResentUntilStoredThenDropped(t *testing.T) {
	var calls atomic.Int32
	rc := newReceiver(t, func(r received) (int, http.Header, string) {
		if calls.Add(1) == 1 {
			return http.StatusServiceUnavailable, nil, `{"body_digest":"` + BodyDigest(r.body) + `","outcome":"retry_later","reason":"","v":1}`
		}
		return storedAnswer(r)
	})
	s := newTestSender(t, rc, Options{WeeklyReport: true})
	runSender(t, s)
	s.SubmitWeeklyReport([]byte(`{"site_name":"A"}`))
	first, second := rc.next(t), rc.next(t)
	if second.path != KindWeeklyReport.Path() || !bytes.Equal(first.body, second.body) {
		t.Fatalf("resent %s %q after %q", second.path, second.body, first.body)
	}
	if first.header.Get(HeaderNonce) == second.header.Get(HeaderNonce) {
		t.Fatal("a retry reused its nonce")
	}
	select {
	case r := <-rc.reqs:
		t.Fatalf("a stored report was sent again: %q", r.body)
	case <-time.After(1500 * time.Millisecond):
	}
}

// retryLaterAfter answers a bound 503 retry_later with one Retry-After of
// seconds.
func retryLaterAfter(seconds string) func(r received) (int, http.Header, string) {
	return func(r received) (int, http.Header, string) {
		return http.StatusServiceUnavailable, http.Header{"Retry-After": {seconds}},
			`{"body_digest":"` + BodyDigest(r.body) + `","outcome":"retry_later","reason":"","v":1}`
	}
}

// TestWeeklyReportRetryWaitsForRetryAfter: a report submitted before Run
// leaves its notification queued; that notification names the generation
// already in hand, so it neither ends the Retry-After wait nor resets the
// back-off.
func TestWeeklyReportRetryWaitsForRetryAfter(t *testing.T) {
	var calls atomic.Int32
	later := retryLaterAfter("2")
	rc := newReceiver(t, func(r received) (int, http.Header, string) {
		if calls.Add(1) == 1 {
			return later(r)
		}
		return storedAnswer(r)
	})
	s := newTestSender(t, rc, Options{WeeklyReport: true})
	s.SubmitWeeklyReport([]byte(`{"site_name":"A"}`))
	runSender(t, s)
	rc.next(t)
	firstAt := time.Now()
	second := rc.next(t)
	if gap := time.Since(firstAt); gap < 1900*time.Millisecond {
		t.Fatalf("the retry came %v after a Retry-After of 2 s", gap)
	}
	if string(second.body) != `{"site_name":"A"}` {
		t.Fatalf("resent %q", second.body)
	}
}

// TestNewerWeeklyReportEndsTheWait: a newer generation is sent at once, not
// after the wait the report it replaces was given.
func TestNewerWeeklyReportEndsTheWait(t *testing.T) {
	rc := newReceiver(t, retryLaterAfter("3600"))
	s := newTestSender(t, rc, Options{WeeklyReport: true})
	s.SubmitWeeklyReport([]byte(`{"site_name":"A"}`))
	runSender(t, s)
	rc.next(t)
	s.SubmitWeeklyReport([]byte(`{"site_name":"B"}`))
	if r := rc.next(t); string(r.body) != `{"site_name":"B"}` {
		t.Fatalf("sent %q, not the newer report", r.body)
	}
}

// TestWeeklyReportOverTheBoundIsNotSent: it is logged and dropped, and
// replaces the report before it.
func TestWeeklyReportOverTheBoundIsNotSent(t *testing.T) {
	rc := newReceiver(t, func(r received) (int, http.Header, string) { return http.StatusServiceUnavailable, nil, "" })
	s := newTestSender(t, rc, Options{WeeklyReport: true})
	s.SubmitWeeklyReport([]byte(`{"a":1}`))
	s.SubmitWeeklyReport(bytes.Repeat([]byte("x"), MaxBodyBytes+1))
	s.mu.Lock()
	report := s.report
	s.mu.Unlock()
	if report != nil {
		t.Fatalf("a report over the bound is held: %d bytes", len(report))
	}
}

func tierCItem(proposal string, createdAt int64, itemDevice string) map[string]any {
	return map[string]any{
		"device_id":                        itemDevice,
		"proposal_id":                      proposal,
		"created_at":                       json.Number(strconv.FormatInt(createdAt, 10)),
		"proposed_action":                  "open_valve",
		"operator_decision":                "approved",
		"operator_response_channel":        "sms",
		"operator_response_received_at_ms": nil,
		"approval_timeout_seconds":         json.Number("300.0"),
		"safe_default_action":              "keep_closed",
		"safe_default_used":                false,
		"action_taken":                     "open_valve",
		"action_executed":                  true,
		"reading_value":                    json.Number("18.5"),
	}
}

// TestTierCRowsAreTheWindowUnderTheRequestedDevice: each device's rows are
// read for the 7-day window, reduced under the requested device whatever the
// item names, sent as canonical pages; rows outside the window and items not
// sent are left out.
func TestTierCRowsAreTheWindowUnderTheRequestedDevice(t *testing.T) {
	now := time.UnixMilli(1787000000000)
	rc := newReceiver(t, storedAnswer)
	var mu sync.Mutex
	asked := map[string]int64{}
	s := newTestSender(t, rc, Options{
		Devices: []string{"site-a-edge-01"},
		Now:     func() time.Time { return now },
		TierC: fixedItems(1000, func(_ context.Context, device string, since int64) ([]map[string]any, error) {
			mu.Lock()
			asked[device] = since
			mu.Unlock()
			absent := tierCItem("p-absent", now.UnixMilli(), device)
			delete(absent, "action_executed")
			return []map[string]any{
				tierCItem("p-1", now.UnixMilli()-1000, "unknown"),
				tierCItem("p-old", now.UnixMilli()-TierCWindowMS-1, device),
				absent,
				tierCItem("p-edge", now.UnixMilli()-TierCWindowMS, "another-device"),
			}, nil
		}),
	})
	runSender(t, s)
	r := rc.next(t)
	mu.Lock()
	since := asked["site-a-edge-01"]
	mu.Unlock()
	if since != now.UnixMilli()-TierCWindowMS {
		t.Fatalf("read since %d", since)
	}
	want := `{"items":[` +
		`{"action_executed":true,"action_taken":"open_valve","approval_timeout_seconds":300,"created_at":1786999999000,"device_id":"site-a-edge-01","operator_decision":"approved","operator_response_channel":"sms","operator_response_received_at_ms":null,"proposal_id":"p-1","proposed_action":"open_valve","safe_default_action":"keep_closed","safe_default_used":false},` +
		`{"action_executed":true,"action_taken":"open_valve","approval_timeout_seconds":300,"created_at":1786395200000,"device_id":"site-a-edge-01","operator_decision":"approved","operator_response_channel":"sms","operator_response_received_at_ms":null,"proposal_id":"p-edge","proposed_action":"open_valve","safe_default_action":"keep_closed","safe_default_used":false}` +
		`],"v":1}`
	if r.path != KindTierCDecisions.Path() || string(r.body) != want {
		t.Fatalf("sent %s\n%s\nwant\n%s", r.path, r.body, want)
	}
}

// TestPagesSplitAtTheBodyBound: rows fill pages up to the bound and no page
// is over it.
func TestPagesSplitAtTheBodyBound(t *testing.T) {
	var rows []Row
	for i := range 400 {
		item := tierCItem(strings.Repeat("p", 300)+strconv.Itoa(i), 1, "d")
		row, why := ReduceRow(item, "d")
		if why != "" {
			t.Fatal(why)
		}
		rows = append(rows, row)
	}
	pages := Pages(rows)
	if len(pages) < 2 {
		t.Fatalf("%d pages", len(pages))
	}
	total := 0
	for _, p := range pages {
		if len(p) > MaxBodyBytes {
			t.Fatalf("a page of %d bytes", len(p))
		}
		var page struct {
			Items []json.RawMessage `json:"items"`
			V     int               `json:"v"`
		}
		if err := json.Unmarshal(p, &page); err != nil || page.V != 1 || len(page.Items) == 0 {
			t.Fatalf("page %q: %v", p[:40], err)
		}
		total += len(page.Items)
	}
	if total != len(rows) {
		t.Fatalf("%d rows paged, want %d", total, len(rows))
	}
	// Every page but the last could take no further row.
	for i := 0; i+1 < len(pages); i++ {
		if len(pages[i])+1+len(rows[0].Canonical) <= MaxBodyBytes {
			t.Fatalf("page %d of %d bytes had room for another row", i, len(pages[i]))
		}
	}
}

func TestIntegerValueJudgesTheValue(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want int64
		why  string
	}{
		{"300", 300, ""}, {"300.0", 300, ""}, {"3e2", 300, ""}, {"3.00E+2", 300, ""}, {"30000e-2", 300, ""},
		{"-0", 0, ""}, {"0.000", 0, ""}, {"0e999999999999", 0, ""},
		{"9007199254740991", 9007199254740991, ""}, {"-9007199254740991", -9007199254740991, ""},
		{"9007199254740992", 0, NotSentIntegerOutOfRange}, {"1e16", 0, NotSentIntegerOutOfRange},
		{"1e999999999999", 0, NotSentIntegerOutOfRange}, {"300.5", 0, NotSentMemberType},
		{"1e-999999999999", 0, NotSentMemberType}, {"12345678901234567890", 0, NotSentIntegerOutOfRange},
	} {
		got, why := integerValue(tc.in)
		if got != tc.want || why != tc.why {
			t.Errorf("integerValue(%s) = %d %q, want %d %q", tc.in, got, why, tc.want, tc.why)
		}
	}
}

// TestNoRedirectAndNoLongAnswerIsStored: a redirect is not followed, and an
// answer over 4096 bytes is no answer.
func TestNoRedirectAndNoLongAnswerIsStored(t *testing.T) {
	var redirected atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { redirected.Add(1) }))
	defer target.Close()
	var calls atomic.Int32
	rc := newReceiver(t, func(r received) (int, http.Header, string) {
		if calls.Add(1) == 1 {
			return http.StatusTemporaryRedirect, http.Header{"Location": {target.URL + KindWeeklyReport.Path()}}, ""
		}
		_, _, stored := storedAnswer(r)
		return http.StatusOK, nil, stored + strings.Repeat(" ", MaxResponseBytes)
	})
	s := newTestSender(t, rc, Options{WeeklyReport: true})
	s.SubmitWeeklyReport([]byte(`{}`))
	v, sent := s.send(context.Background(), KindWeeklyReport, []byte(`{}`))
	if !sent || v.Stored || v.Status != http.StatusTemporaryRedirect || redirected.Load() != 0 {
		t.Fatalf("redirect: %+v sent=%t followed=%d", v, sent, redirected.Load())
	}
	if v, sent := s.send(context.Background(), KindWeeklyReport, []byte(`{}`)); sent || v.Stored {
		t.Fatalf("a long answer: %+v sent=%t", v, sent)
	}
}

// TestAtMostTwoRequestsAtOnce: three kinds due together never hold more than
// two requests in flight.
func TestAtMostTwoRequestsAtOnce(t *testing.T) {
	rc := newReceiver(t, storedAnswer)
	rc.holdFor = 300 * time.Millisecond
	s := newTestSender(t, rc, Options{
		SiteHealth:   func() ([]byte, error) { return []byte(`{}`), nil },
		WeeklyReport: true,
		Devices:      []string{"d"},
		TierC: fixedItems(1000, func(context.Context, string, int64) ([]map[string]any, error) {
			return []map[string]any{tierCItem("p", time.Now().UnixMilli(), "d")}, nil
		}),
	})
	s.SubmitWeeklyReport([]byte(`{"r":1}`))
	runSender(t, s)
	for range 3 {
		rc.next(t)
	}
	if peak := rc.peak.Load(); peak > MaxRequests || peak < 2 {
		t.Fatalf("peak in flight %d", peak)
	}
}

// TestStopCancelsTheExchangeInFlight: Run returns once ctx ends, cancelling a
// request the receiver holds.
func TestStopCancelsTheExchangeInFlight(t *testing.T) {
	release := make(chan struct{})
	arrived := make(chan struct{}, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case arrived <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer server.Close()
	// Released before the server closes, which waits for its handlers.
	defer close(release)
	s, err := NewSender(Options{
		Endpoint: server.URL, ClientID: testClientID, Secret: testSecret, HTTPClient: server.Client(),
		SiteHealth: func() ([]byte, error) { return []byte(`{}`), nil },
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = s.Run(ctx); close(done) }()
	<-arrived
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after the stop")
	}
}

// TestNotStoredLogsNoResponseString: a log line carries the status and only
// an outcome and reason a table row names.
func TestNotStoredLogsNoResponseString(t *testing.T) {
	rc := newReceiver(t, func(r received) (int, http.Header, string) {
		return http.StatusBadRequest, nil, `{"body_digest":"` + BodyDigest(r.body) + `","outcome":"refused","reason":"canary-reason-7f3a","v":1}`
	})
	var logs bytes.Buffer
	s := newTestSender(t, rc, Options{WeeklyReport: true})
	s.logger = slog.New(slog.NewTextHandler(&logs, nil))
	s.send(context.Background(), KindWeeklyReport, []byte(`{"secret-body":1}`))
	out := logs.String()
	if !strings.Contains(out, "status=400") || strings.Contains(out, "canary") || strings.Contains(out, "secret-body") || strings.Contains(out, testSecret) {
		t.Fatalf("log %q", out)
	}
}

// fixedItems serves the items read returns as an export of pages of size
// items each.
func fixedItems(size int, read func(context.Context, string, int64) ([]map[string]any, error)) TierCSource {
	return func(ctx context.Context, device string, since int64, visit func([]map[string]any, bool) bool) error {
		items, err := read(ctx, device, since)
		if err != nil {
			return err
		}
		for start := 0; start < len(items) || start == 0; start += size {
			if !visit(items[start:min(start+size, len(items))], false) {
				return nil
			}
		}
		return nil
	}
}

// exportPages is a paged Tier C export: it serves pages in order, restarting
// once from the first page after serving restartAfter pages when that is
// positive, and counts the pages it serves.
type exportPages struct {
	pages        [][]map[string]any
	restartAfter int
	served       int
}

func (e *exportPages) source() TierCSource {
	return func(_ context.Context, _ string, _ int64, visit func([]map[string]any, bool) bool) error {
		restarted := false
		for i := 0; i < len(e.pages); i++ {
			e.served++
			if !visit(e.pages[i], restarted) {
				return nil
			}
			restarted = false
			if e.restartAfter > 0 && e.served == e.restartAfter {
				i, restarted = -1, true
			}
		}
		return nil
	}
}

// tierCPage is one export page of n rows for device d, named prefix0 onward,
// newest first from createdAt, one millisecond apart.
func tierCPage(prefix string, n int, createdAt int64) []map[string]any {
	page := make([]map[string]any, n)
	for i := range page {
		page[i] = tierCItem(prefix+strconv.Itoa(i), createdAt-int64(i), "d")
	}
	return page
}

// sentProposals is every proposal_id the receiver took, in order, and fails
// on a page over the body bound.
func sentProposals(t *testing.T, rc *receiver) []string {
	t.Helper()
	rc.mu.Lock()
	defer rc.mu.Unlock()
	var ids []string
	for _, r := range rc.got {
		if len(r.body) > MaxBodyBytes {
			t.Fatalf("a page of %d bytes", len(r.body))
		}
		var page struct {
			Items []struct {
				ProposalID string `json:"proposal_id"`
			} `json:"items"`
		}
		if err := json.Unmarshal(r.body, &page); err != nil {
			t.Fatal(err)
		}
		for _, item := range page.Items {
			ids = append(ids, item.ProposalID)
		}
	}
	return ids
}

// TestTierCSendsEveryRowOfTheWindow: a window of more rows than one export
// page holds is read page after page and every row reaches the receiver,
// once.
func TestTierCSendsEveryRowOfTheWindow(t *testing.T) {
	rc := newReceiver(t, storedAnswer)
	now := time.Now().UnixMilli()
	export := &exportPages{pages: [][]map[string]any{
		tierCPage("a", 1000, now), tierCPage("b", 1000, now-1000), tierCPage("c", 1000, now-2000),
	}}
	s := newTestSender(t, rc, Options{Devices: []string{"d"}, TierC: export.source()})
	s.sendTierC(context.Background(), "d", &retry{})
	ids := sentProposals(t, rc)
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			t.Fatalf("%s sent twice", id)
		}
		seen[id] = true
	}
	if len(seen) != 3000 || export.served != 3 {
		t.Fatalf("%d rows sent from %d export pages, want 3000 from 3", len(seen), export.served)
	}
	if len(rc.got) < 2 {
		t.Fatalf("%d hop pages; the case does not span the body bound", len(rc.got))
	}
}

// TestTierCStopsReadingPastTheWindow: no export page is read after one whose
// rows reach before the window, and no row before the window is sent.
func TestTierCStopsReadingPastTheWindow(t *testing.T) {
	rc := newReceiver(t, storedAnswer)
	now := time.Now().UnixMilli()
	edge := now - TierCWindowMS
	export := &exportPages{pages: [][]map[string]any{
		tierCPage("a", 10, now), tierCPage("b", 10, edge+5), tierCPage("c", 10, edge-100),
	}}
	s := newTestSender(t, rc, Options{Devices: []string{"d"}, TierC: export.source()})
	s.sendTierC(context.Background(), "d", &retry{})
	if export.served != 2 {
		t.Fatalf("%d export pages read, want 2", export.served)
	}
	ids := sentProposals(t, rc)
	for _, id := range ids {
		if id == "b9" || strings.HasPrefix(id, "c") {
			t.Fatalf("%s, before the window, was sent", id)
		}
	}
	// a0..a9 and the in-window rows of b; the exact edge depends on when the
	// send read the clock, so only the bounds are held.
	if len(ids) < 10 || len(ids) > 16 {
		t.Fatalf("%d rows sent", len(ids))
	}
}

// TestTierCRestartSendsNoRowTwice: an export that restarts from its first
// page drops what was taken before it, so no row is sent twice.
func TestTierCRestartSendsNoRowTwice(t *testing.T) {
	rc := newReceiver(t, storedAnswer)
	now := time.Now().UnixMilli()
	export := &exportPages{pages: [][]map[string]any{
		tierCPage("a", 50, now), tierCPage("b", 50, now-50),
	}, restartAfter: 1}
	s := newTestSender(t, rc, Options{Devices: []string{"d"}, TierC: export.source()})
	s.sendTierC(context.Background(), "d", &retry{})
	ids := sentProposals(t, rc)
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			t.Fatalf("%s sent twice", id)
		}
		seen[id] = true
	}
	if len(seen) != 100 || export.served != 3 {
		t.Fatalf("%d rows from %d export pages, want 100 from 3", len(seen), export.served)
	}
}

// TestTierCStopsReadingAtARefusal: once a hop page is not stored, no further
// export page is read and nothing more is sent.
func TestTierCStopsReadingAtARefusal(t *testing.T) {
	rc := newReceiver(t, func(r received) (int, http.Header, string) {
		return http.StatusServiceUnavailable, nil, `{"body_digest":"` + BodyDigest(r.body) + `","outcome":"retry_later","reason":"","v":1}`
	})
	now := time.Now().UnixMilli()
	// Each export page fills more than one hop page, so the first is sent
	// while the first export page is read.
	export := &exportPages{pages: [][]map[string]any{
		tierCPage("a", 1000, now), tierCPage("b", 1000, now-1000),
	}}
	s := newTestSender(t, rc, Options{Devices: []string{"d"}, TierC: export.source()})
	s.sendTierC(context.Background(), "d", &retry{})
	if export.served != 1 || len(rc.got) != 1 {
		t.Fatalf("%d export pages read and %d hop pages sent, want 1 and 1", export.served, len(rc.got))
	}
}

// TestRunWithNoActiveKindWaitsForItsContext: a sender with no kind to send
// returns only when its context ends.
func TestRunWithNoActiveKindWaitsForItsContext(t *testing.T) {
	rc := newReceiver(t, storedAnswer)
	s := newTestSender(t, rc, Options{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	select {
	case err := <-done:
		t.Fatalf("Run returned before its context ended: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after its context ended")
	}
}

// TestAStoredSendWritesOnePacedLine: a stored send writes one INFO line naming
// its kind, status and outcome, and nothing of the body, endpoint, client or
// secret; a burst of stored sends of one kind writes one line at once.
func TestAStoredSendWritesOnePacedLine(t *testing.T) {
	rc := newReceiver(t, storedAnswer)
	var mu sync.Mutex
	var logs bytes.Buffer
	sink := writerFunc(func(p []byte) (int, error) { mu.Lock(); defer mu.Unlock(); return logs.Write(p) })
	logger, queue := asynclog.New(slog.NewTextHandler(sink, nil), "test log lines dropped")
	s, err := NewSender(Options{
		Endpoint: rc.server.URL, ClientID: testClientID, Secret: testSecret, HTTPClient: rc.server.Client(),
		WeeklyReport: true, Logger: logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if v, ok := s.send(context.Background(), KindWeeklyReport, []byte(`{"secret-body":1}`)); !ok || !v.Stored {
			t.Fatalf("send = %+v, %t", v, ok)
		}
	}
	if !queue.Flush(time.Second) {
		t.Fatal("the log queue did not drain")
	}
	mu.Lock()
	out := logs.String()
	mu.Unlock()
	if n := strings.Count(out, `msg="cloud hop: stored"`); n != 1 {
		t.Fatalf("5 stored sends wrote %d lines, want 1:\n%s", n, out)
	}
	if !strings.Contains(out, "level=INFO") || !strings.Contains(out, "kind=weekly_report") || !strings.Contains(out, "status=200") || !strings.Contains(out, "outcome=stored") {
		t.Fatalf("log %q", out)
	}
	for _, f := range []string{"secret-body", testSecret, testClientID, rc.server.URL} {
		if strings.Contains(out, f) {
			t.Fatalf("the log carries %q: %s", f, out)
		}
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// steppingClock reads later by step at each call, so a test sees the
// sender's schedule and back-off pass without waiting for them.
func steppingClock(step time.Duration) func() time.Time {
	var mu sync.Mutex
	at := time.UnixMilli(1787000000000)
	return func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		at = at.Add(step)
		return at
	}
}

// TestNodeStateIsSentAsItsBytesUntilStored: an accepted record is sent as
// its exact bytes on its own path, again as the same bytes while not
// stored, and not again once stored.
func TestNodeStateIsSentAsItsBytesUntilStored(t *testing.T) {
	var calls atomic.Int32
	rc := newReceiver(t, func(r received) (int, http.Header, string) {
		if calls.Add(1) == 1 {
			return http.StatusServiceUnavailable, nil, `{"body_digest":"` + BodyDigest(r.body) + `","outcome":"retry_later","reason":"","v":1}`
		}
		return storedAnswer(r)
	})
	s := newTestSender(t, rc, Options{NodeState: true, Now: steppingClock(NodeStateInterval + time.Second)})
	runSender(t, s)
	record := []byte(`{"boot_generation":1,"device_id":"site-a-edge-01"}`)
	s.SubmitNodeState("site-a-edge-01", record)
	first, second := rc.next(t), rc.next(t)
	if first.path != KindNodeState.Path() || !bytes.Equal(first.body, record) || !bytes.Equal(second.body, record) {
		t.Fatalf("sent %s %q, then %q", first.path, first.body, second.body)
	}
	select {
	case r := <-rc.reqs:
		t.Fatalf("a stored record was sent again: %q", r.body)
	case <-time.After(1500 * time.Millisecond):
	}
}

// TestNodeStateIsLatestWinsPerDevice: a newer record replaces one not yet
// sent for its device, and each device's latest is sent, one request at a
// time.
func TestNodeStateIsLatestWinsPerDevice(t *testing.T) {
	rc := newReceiver(t, storedAnswer)
	rc.holdFor = 50 * time.Millisecond
	s := newTestSender(t, rc, Options{NodeState: true})
	s.SubmitNodeState("a", []byte(`{"n":1}`))
	s.SubmitNodeState("a", []byte(`{"n":2}`))
	s.SubmitNodeState("b", []byte(`{"n":3}`))
	runSender(t, s)
	got := map[string]bool{string(rc.next(t).body): true, string(rc.next(t).body): true}
	if !got[`{"n":2}`] || !got[`{"n":3}`] {
		t.Fatalf("sent %v, want each device's latest record", got)
	}
	select {
	case r := <-rc.reqs:
		t.Fatalf("a replaced or stored record was sent: %q", r.body)
	case <-time.After(500 * time.Millisecond):
	}
	if p := rc.peak.Load(); p != 1 {
		t.Fatalf("%d node_state requests were in flight at once", p)
	}
}

// TestNodeStateWaitsItsIntervalPerDevice: a device's next record is sent no
// sooner than NodeStateInterval after its last send.
func TestNodeStateWaitsItsIntervalPerDevice(t *testing.T) {
	rc := newReceiver(t, storedAnswer)
	fixed := time.UnixMilli(1787000000000)
	s := newTestSender(t, rc, Options{NodeState: true, Now: func() time.Time { return fixed }})
	runSender(t, s)
	s.SubmitNodeState("a", []byte(`{"n":1}`))
	rc.next(t)
	s.SubmitNodeState("a", []byte(`{"n":2}`))
	s.SubmitNodeState("b", []byte(`{"n":3}`))
	if r := rc.next(t); string(r.body) != `{"n":3}` {
		t.Fatalf("sent %q, want only the other device's record within the interval", r.body)
	}
	select {
	case r := <-rc.reqs:
		t.Fatalf("a device's record was sent within its interval: %q", r.body)
	case <-time.After(time.Second):
	}
}

// TestNodeStateStoredForAReplacedRecordKeepsTheNewer: a stored answer for a
// record replaced while it was in flight leaves the newer one to send.
func TestNodeStateStoredForAReplacedRecordKeepsTheNewer(t *testing.T) {
	var s *Sender
	rc := newReceiver(t, func(r received) (int, http.Header, string) {
		if string(r.body) == `{"n":1}` {
			s.SubmitNodeState("a", []byte(`{"n":2}`))
		}
		return storedAnswer(r)
	})
	s = newTestSender(t, rc, Options{NodeState: true, Now: steppingClock(NodeStateInterval + time.Second)})
	s.SubmitNodeState("a", []byte(`{"n":1}`))
	runSender(t, s)
	rc.next(t)
	if r := rc.next(t); string(r.body) != `{"n":2}` {
		t.Fatalf("sent %q, want the newer record", r.body)
	}
}

// TestNodeStateOverTheBoundOrDisabledIsNotHeld: a record over the body bound
// replaces the one before it and is not held; with the kind disabled nothing
// is held.
func TestNodeStateOverTheBoundOrDisabledIsNotHeld(t *testing.T) {
	rc := newReceiver(t, storedAnswer)
	s := newTestSender(t, rc, Options{NodeState: true})
	s.SubmitNodeState("a", []byte(`{"n":1}`))
	s.SubmitNodeState("a", bytes.Repeat([]byte("x"), MaxBodyBytes+1))
	off := newTestSender(t, rc, Options{})
	off.SubmitNodeState("a", []byte(`{"n":1}`))
	s.mu.Lock()
	held := len(s.nodeState)
	s.mu.Unlock()
	if held != 0 || len(off.nodeState) != 0 {
		t.Fatalf("held %d records, and %d with the kind disabled", held, len(off.nodeState))
	}
}

// testClock is a wall clock the test moves, counting its reads, so a test can
// wait until the sender has taken the readings it schedules by.
type testClock struct {
	at    atomic.Int64
	reads atomic.Int64
	// answered is reads as the receiver answered the latest request: after
	// the sender read the clock to sign it, before it reads the clock again.
	answered atomic.Int64
}

func newTestClock() *testClock {
	c := &testClock{}
	c.at.Store(1787000000000)
	return c
}

func (c *testClock) now() time.Time {
	c.reads.Add(1)
	return time.UnixMilli(c.at.Load())
}

func (c *testClock) advance(d time.Duration) { c.at.Add(d.Milliseconds()) }

// answering wraps a receiver's answer to record the clock's reads as each
// request is answered.
func (c *testClock) answering(answer func(received) (int, http.Header, string)) func(received) (int, http.Header, string) {
	return func(r received) (int, http.Header, string) {
		c.answered.Store(c.reads.Load())
		return answer(r)
	}
}

// settled waits until the node_state loop has read the clock twice since the
// latest request was answered: once to schedule the device it sent, once at
// the head of the loop, where it now waits. Counting from the answer, which
// comes before both reads, never misses one.
func (c *testClock) settled(t *testing.T) {
	t.Helper()
	since := c.answered.Load()
	deadline := time.Now().Add(10 * time.Second)
	for c.reads.Load() < since+2 {
		if time.Now().After(deadline) {
			t.Fatal("the sender did not schedule its next send")
		}
		time.Sleep(time.Millisecond)
	}
}

func noRequestWithin(t *testing.T, rc *receiver, d time.Duration, why string) {
	t.Helper()
	select {
	case r := <-rc.reqs:
		t.Fatalf("%s: sent %q", why, r.body)
	case <-time.After(d):
	}
}

// TestNodeStateHonoursRetryAfterPerDevice: a retry_later with Retry-After
// delays that device's next send by that many seconds, and only that
// device's.
func TestNodeStateHonoursRetryAfterPerDevice(t *testing.T) {
	later := retryLaterAfter("3600")
	clock := newTestClock()
	rc := newReceiver(t, clock.answering(func(r received) (int, http.Header, string) {
		if string(r.body) == `{"d":"a"}` {
			return later(r)
		}
		return storedAnswer(r)
	}))
	s := newTestSender(t, rc, Options{NodeState: true, Now: clock.now})
	runSender(t, s)
	s.SubmitNodeState("a", []byte(`{"d":"a"}`))
	rc.next(t)
	clock.settled(t)
	clock.advance(3599 * time.Second)
	s.SubmitNodeState("a", []byte(`{"d":"a"}`))
	s.SubmitNodeState("b", []byte(`{"d":"b"}`))
	if r := rc.next(t); string(r.body) != `{"d":"b"}` {
		t.Fatalf("sent %q, want the other device's record, which no Retry-After delays", r.body)
	}
	clock.settled(t)
	s.SubmitNodeState("a", []byte(`{"d":"a"}`))
	noRequestWithin(t, rc, 300*time.Millisecond, "a record sent inside its device's Retry-After")
	clock.advance(2 * time.Second)
	s.SubmitNodeState("a", []byte(`{"d":"a"}`))
	if r := rc.next(t); string(r.body) != `{"d":"a"}` {
		t.Fatalf("sent %q after the Retry-After", r.body)
	}
}

// TestNodeStateBacksOffByDoubling: each not_stored doubles the device's
// back-off from 1 s, under the 10 s floor, so the wait after the fifth is
// 16 s.
func TestNodeStateBacksOffByDoubling(t *testing.T) {
	clock := newTestClock()
	rc := newReceiver(t, clock.answering(func(r received) (int, http.Header, string) { return http.StatusServiceUnavailable, nil, "" }))
	s := newTestSender(t, rc, Options{NodeState: true, Now: clock.now})
	runSender(t, s)
	record := []byte(`{"d":"a"}`)
	s.SubmitNodeState("a", record)
	for i := 1; i <= 4; i++ {
		rc.next(t)
		clock.settled(t)
		// Back-offs of 1, 2, 4 and 8 s wait the 10 s floor.
		clock.advance(NodeStateInterval + time.Second)
		s.SubmitNodeState("a", record)
	}
	rc.next(t)
	clock.settled(t)
	clock.advance(15 * time.Second)
	s.SubmitNodeState("a", record)
	noRequestWithin(t, rc, 300*time.Millisecond, "a record sent inside a 16 s back-off")
	clock.advance(2 * time.Second)
	s.SubmitNodeState("a", record)
	rc.next(t)
}

// TestNodeStateHoldsItsOwnCopy: a caller that reuses its buffer after
// submitting changes nothing held.
func TestNodeStateHoldsItsOwnCopy(t *testing.T) {
	rc := newReceiver(t, storedAnswer)
	s := newTestSender(t, rc, Options{NodeState: true})
	buf := []byte(`{"n":1}`)
	s.SubmitNodeState("a", buf)
	copy(buf, `{"n":9}`)
	s.mu.Lock()
	held := string(s.nodeState["a"].record)
	s.mu.Unlock()
	if held != `{"n":1}` {
		t.Fatalf("held %q after the caller reused its buffer", held)
	}
}
