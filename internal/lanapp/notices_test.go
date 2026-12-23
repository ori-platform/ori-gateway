// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanapp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/appnotice"
	"github.com/ori-platform/ori-gateway/internal/appnotice/appnoticetest"
)

// TestNoticesQueryForms holds the notices query parser to lan-app-api/v2
// App notices: exactly device_id and after, each once, compared after
// percent-decoding, after a decimal integer with no sign or leading zero up
// to 2^53 - 1, and a non-empty device_id.
func TestNoticesQueryForms(t *testing.T) {
	for raw, want := range map[string]*noticesQuery{
		"device_id=edge-01&after=0":                  {deviceID: "edge-01"},
		"after=7&device_id=edge-01":                  {deviceID: "edge-01", after: 7},
		"device%5Fid=edge-01&after=9007199254740991": {deviceID: "edge-01", after: 9007199254740991},
		"device_id=a+b&after=1":                      {deviceID: "a+b", after: 1},
		"device_id=edge-01&after=9007199254740992":   nil,
		"device_id=edge-01&after=-1":                 nil,
		"device_id=edge-01&after=%2B1":               nil,
		"device_id=edge-01&after=01":                 nil,
		"device_id=edge-01&after=1.0":                nil,
		"device_id=edge-01&after=":                   nil,
		"device_id=&after=0":                         nil,
		"device_id=edge-01":                          nil,
		"after=0":                                    nil,
		"device_id=edge-01&after=0&after=0":          nil,
		"device_id=edge-01&after=0&device%5Fid=x":    nil,
		"device_id=edge-01&after=0&limit=5":          nil,
		"device_id=edge-01&after=0&":                 nil,
		"device_id=edge-01&after":                    nil,
		"device_id=%FF&after=0":                      nil,
		"device_id=edge-01&after=%zz":                nil,
		"":                                           nil,
	} {
		got, ok := parseNoticesQuery(raw)
		switch {
		case want == nil && ok:
			t.Errorf("%q accepted as %+v", raw, got)
		case want != nil && (!ok || got != *want):
			t.Errorf("%q read %+v %v, want %+v", raw, got, ok, *want)
		}
	}
}

// recordingNotices is the real store, with every Serve recorded.
type recordingNotices struct {
	*appnotice.Store
	mu      sync.Mutex
	served  [][]int64
	refuse  bool
	devices []string
	// during runs after the page is read, before it is answered.
	during func()
}

func (n *recordingNotices) Page(deviceID string, after int64, limit int) (appnotice.Page, bool) {
	n.mu.Lock()
	refuse, during := n.refuse, n.during
	n.devices = append(n.devices, deviceID)
	n.mu.Unlock()
	if refuse {
		return appnotice.Page{}, false
	}
	page, ok := n.Store.Page(deviceID, after, limit)
	if during != nil {
		during()
	}
	return page, ok
}

func (n *recordingNotices) Serve(deviceID string, held []appnotice.Held) {
	var seqs []int64
	for _, h := range held {
		seqs = append(seqs, h.Seq)
	}
	n.mu.Lock()
	n.served = append(n.served, seqs)
	n.mu.Unlock()
	n.Store.Serve(deviceID, held)
}

func (n *recordingNotices) servedSoFar() [][]int64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.served)
}

func startNotices(t *testing.T, count int) (*readFixture, *recordingNotices) {
	t.Helper()
	store := appnotice.Open(t.TempDir(), nil)
	for i := 1; i <= count; i++ {
		body := appnoticetest.OptionalBody(fmt.Sprintf("notice-%016d", i))
		body["text"] = "A notice."
		if i == 2 {
			body["notice"], body["class"] = appnotice.KindTierD, nil
		}
		n := noticeOf(t, "edge-01", appnoticetest.Record("edge-01", int64(i), body))
		if outcome, _, _ := store.Commit("edge-01", n); outcome != appnotice.OutcomeAccepted {
			t.Fatalf("seed %d: %s", i, outcome)
		}
	}
	notices := &recordingNotices{Store: store}
	f := &readFixture{healthy: true}
	f.r = startServer(t, Options{DeviceIDs: []string{"edge-01", "edge-02"}, Notices: notices})
	f.app = newApp(t, f.r, nil)
	return f, notices
}

type noticesAnswer struct {
	V          int                          `json:"v"`
	DeviceID   string                       `json:"device_id"`
	HighestSeq int64                        `json:"highest_seq"`
	Notices    []map[string]json.RawMessage `json:"notices"`
}

func (f *readFixture) notices(t *testing.T, query, bearer string) (int, http.Header, []byte) {
	t.Helper()
	return f.get(t, PathNotices+"?"+query, bearer)
}

// A product read pages one device's notices in ascending seq, at most 50
// after the cursor, with the highest seq held, each notice exactly its
// members; each answered page serves what it holds.
func TestNoticesPageInAscendingSeq(t *testing.T) {
	f, notices := startNotices(t, 60)
	bearer := f.session(t, SessionProduct)
	read := func(after int64) noticesAnswer {
		t.Helper()
		status, header, raw := f.notices(t, fmt.Sprintf("device_id=edge-01&after=%d", after), bearer)
		if status != http.StatusOK || header.Get("Content-Type") != "application/json" || header.Get("Cache-Control") != "no-store" {
			t.Fatalf("after %d: %d %v %s", after, status, header, raw)
		}
		var members map[string]json.RawMessage
		_ = json.Unmarshal(raw, &members)
		if len(members) != 4 {
			t.Fatalf("answer members %s", raw)
		}
		var answer noticesAnswer
		if err := json.Unmarshal(raw, &answer); err != nil || answer.V != 1 || answer.DeviceID != "edge-01" || answer.Notices == nil {
			t.Fatalf("answer %s: %v", raw, err)
		}
		return answer
	}
	seqs := func(a noticesAnswer) []int64 {
		var out []int64
		for _, n := range a.Notices {
			var seq int64
			_ = json.Unmarshal(n["seq"], &seq)
			out = append(out, seq)
		}
		return out
	}
	first := read(0)
	if first.HighestSeq != 60 || len(first.Notices) != MaxNoticesPage || seqs(first)[0] != 1 || seqs(first)[49] != 50 {
		t.Fatalf("first page highest %d seqs %v", first.HighestSeq, seqs(first))
	}
	for i, n := range first.Notices {
		keys := make([]string, 0, len(n))
		for k := range n {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		if want := []string{"alert_id", "class", "created_at_ms", "notice", "received_at_ms", "seq", "text"}; !slices.Equal(keys, want) {
			t.Fatalf("notice %d members %v", i, keys)
		}
	}
	if string(first.Notices[1]["class"]) != "null" || string(first.Notices[1]["notice"]) != `"tier_d"` ||
		string(first.Notices[0]["class"]) != `"grid_power_restored"` || string(first.Notices[0]["alert_id"]) != `"notice-0000000000000001"` {
		t.Fatalf("notices %v %v", first.Notices[0], first.Notices[1])
	}
	second := read(50)
	if got := seqs(second); second.HighestSeq != 60 || len(got) != 10 || got[0] != 51 || got[9] != 60 {
		t.Fatalf("second page %v", got)
	}
	if past := read(100); past.HighestSeq != 60 || len(past.Notices) != 0 {
		t.Fatalf("past the end %+v", past)
	}
	served := notices.servedSoFar()
	if len(served) != 3 || len(served[0]) != 50 || len(served[1]) != 10 || len(served[2]) != 0 {
		t.Fatalf("served %v", served)
	}
	// A device configured but holding nothing.
	if empty := readDevice(t, f, bearer, "edge-02"); empty.HighestSeq != 0 || len(empty.Notices) != 0 {
		t.Fatalf("empty %+v", empty)
	}
}

func readDevice(t *testing.T, f *readFixture, bearer, device string) noticesAnswer {
	t.Helper()
	status, _, raw := f.notices(t, "device_id="+device+"&after=0", bearer)
	var answer noticesAnswer
	if status != http.StatusOK || json.Unmarshal(raw, &answer) != nil || answer.Notices == nil {
		t.Fatalf("%d %s", status, raw)
	}
	return answer
}

// A refused read reaches no store and serves nothing: a malformed query, an
// unconfigured device, no session, a proposal session, a stopped run; a
// store that cannot be read is a bare 503 that serves nothing.
func TestARefusedNoticesReadServesNothing(t *testing.T) {
	f, notices := startNotices(t, 3)
	product := f.session(t, SessionProduct)
	for _, c := range []struct {
		name, query, bearer string
		status              int
		refusal             string
	}{
		{"malformed without a session", "device_id=edge-01", "", http.StatusBadRequest, ReasonMalformed},
		{"no session", "device_id=edge-01&after=0", "", http.StatusUnauthorized, ReasonUnauthenticated},
		{"proposal session", "device_id=edge-01&after=0", f.session(t, SessionProposal), http.StatusUnauthorized, ReasonUnauthenticated},
		{"unconfigured device", "device_id=edge-09&after=0", product, http.StatusBadRequest, ReasonMalformed},
		{"no query", "", product, http.StatusBadRequest, ReasonMalformed},
	} {
		t.Run(c.name, func(t *testing.T) {
			status, _, raw := f.notices(t, c.query, c.bearer)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			if status != c.status || body["refusal"] != c.refusal || len(body) != 2 {
				t.Fatalf("%d %s", status, raw)
			}
		})
	}
	if status, _, _ := f.get(t, PathNotices, product); status != http.StatusBadRequest {
		t.Fatalf("a read with no query answered %d", status)
	}
	notices.mu.Lock()
	notices.refuse = true
	reached := len(notices.devices)
	notices.mu.Unlock()
	if reached != 0 {
		t.Fatalf("%d refused reads reached the store", reached)
	}
	status, _, raw := f.notices(t, "device_id=edge-01&after=0", product)
	if status != http.StatusServiceUnavailable || len(raw) != 0 {
		t.Fatalf("an unreadable store answered %d %s", status, raw)
	}
	if served := notices.servedSoFar(); len(served) != 0 {
		t.Fatalf("served %v", served)
	}
}

// A stop decided while the page is read is a bare 503 that serves nothing.
func TestStopDuringANoticesReadIsABare503(t *testing.T) {
	f, notices := startNotices(t, 3)
	bearer := f.session(t, SessionProduct)
	notices.mu.Lock()
	notices.during = f.r.decide
	notices.mu.Unlock()
	status, _, raw := f.notices(t, "device_id=edge-01&after=0", bearer)
	if status != http.StatusServiceUnavailable || len(raw) != 0 {
		t.Fatalf("status %d body %s, want a bare 503", status, raw)
	}
	if served := notices.servedSoFar(); len(served) != 0 {
		t.Fatalf("served %v", served)
	}
}

// testWriter is a ResponseWriter whose body write and flush each fail, or
// write short, as set; each fault is apart from the others.
type testWriter struct {
	writeErr, flushErr error
	short, whole       bool
}

func (w *testWriter) Header() http.Header { return http.Header{} }
func (w *testWriter) WriteHeader(int)     {}
func (w *testWriter) Write(p []byte) (int, error) {
	if w.writeErr != nil && w.whole {
		return len(p), w.writeErr
	}
	if w.writeErr != nil {
		return 0, w.writeErr
	}
	if w.short {
		return len(p) / 2, nil
	}
	return len(p), nil
}
func (w *testWriter) FlushError() error { return w.flushErr }

// A notices answer serves its notices only when the whole body is written
// and flushed: a failed write, a short write or a failed flush serves
// nothing.
func TestANoticesAnswerServesOnlyAWholeFlushedWrite(t *testing.T) {
	fault := errors.New("connection reset")
	for name, c := range map[string]struct {
		w     *testWriter
		serve bool
	}{
		"whole":                     {&testWriter{}, true},
		"failed write":              {&testWriter{writeErr: fault}, false},
		"short write":               {&testWriter{short: true}, false},
		"whole write with an error": {&testWriter{writeErr: fault, whole: true}, false},
		"failed flush":              {&testWriter{flushErr: fault}, false},
	} {
		served := false
		answerThenServe(c.w, []byte(`{"v":1}`), func() { served = true })
		if served != c.serve {
			t.Errorf("%s: served %v", name, served)
		}
	}
	rec := httptest.NewRecorder()
	if !writeEncoded(rec, []byte(`{"v":1}`)) || rec.Body.String() != `{"v":1}` || !rec.Flushed || rec.Header().Get("Content-Length") != "7" {
		t.Fatal("a whole write to a recorder reported failed")
	}
}

// noticeOf is the notice carrying record, as check 5 admits it on device's
// topic.
func noticeOf(t *testing.T, device string, record []byte) appnotice.Notice {
	t.Helper()
	members := appnoticetest.Notice(device, record, "")
	var body struct {
		Body struct {
			AlertID string `json:"alert_id"`
		} `json:"body"`
	}
	if err := json.Unmarshal(record, &body); err != nil {
		t.Fatal(err)
	}
	members["alert_id"] = body.Body.AlertID
	members["v"] = json.Number("1")
	judged := appnotice.Judge(members, device)
	if !judged.Answered || judged.Reason != "" {
		t.Fatalf("the test notice was judged %+v", judged)
	}
	return judged.Notice
}
