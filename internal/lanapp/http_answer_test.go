// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanapp

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/lanrelay"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// httpAnswerCase is one of the corpus's answers on the proposal path.
type httpAnswerCase struct {
	Name     string            `json:"name"`
	Endpoint string            `json:"endpoint"`
	Expect   string            `json:"expect"`
	Status   int               `json:"status"`
	Body     json.RawMessage   `json:"body"`
	Headers  map[string]string `json:"headers"`
	Result   string            `json:"result"`
}

// httpAnswerPins are the success answers of endpoints this version does not
// serve. Each stays pinned until its endpoint is served, and the test fails a
// pin whose endpoint is.
var httpAnswerPins = map[string]struct{ Requirement, Issue, Path, Method string }{
	"success_reply_queued_200": {Requirement: "missing_requirement:lan-reply-relay", Issue: "https://github.com/ori-platform/ori-gateway/issues/119", Method: http.MethodPost, Path: "/lan/v1/proposals/AB12CD34/replies"},
	"stored_relay_200":         {Requirement: "missing_requirement:lan-reply-relay", Issue: "https://github.com/ori-platform/ori-gateway/issues/119", Method: http.MethodPost, Path: "/lan/v1/proposals/AB12CD34/replies"},
}

func readHTTPAnswers(t *testing.T) []httpAnswerCase {
	t.Helper()
	raw, err := specvectors.Read(admissionCorpus)
	if err != nil {
		t.Fatalf("the lan-app-api admission vectors are required: %v", err)
	}
	var corpus struct {
		Cases []httpAnswerCase `json:"http_answer_cases"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil || len(corpus.Cases) == 0 {
		t.Fatalf("http_answer_cases: %v", err)
	}
	return corpus.Cases
}

// answer is what one of the gateway's writers put on the wire.
type answer struct {
	name   string
	status int
	header http.Header
	body   []byte
}

func record(name string, write func(http.ResponseWriter)) answer {
	rec := httptest.NewRecorder()
	write(rec)
	return answer{name: name, status: rec.Code, header: rec.Header(), body: rec.Body.Bytes()}
}

// decodeExact reads JSON keeping each number's text, so 1 and 1.0 differ.
func decodeExact(raw []byte) (any, bool) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil || d.More() {
		return nil, false
	}
	return v, true
}

// caseBare reports a corpus case with no body: its body is the JSON null
// sentinel.
func caseBare(body json.RawMessage) bool {
	return string(body) == "null"
}

// wireBare reports an answer with no body on the wire: zero bytes, nothing
// else.
func wireBare(body []byte) bool {
	return len(body) == 0
}

// sameAnswer judges an answer against a case as the contract does: a bare
// answer by its status alone; a refusal by its status, its exact body, and
// its exact Content-Type and Cache-Control, an absent header differing from
// a present one.
func sameAnswer(c httpAnswerCase, a answer) bool {
	if c.Status != a.status || caseBare(c.Body) != wireBare(a.body) {
		return false
	}
	if caseBare(c.Body) {
		return true
	}
	want, ok1 := decodeExact(c.Body)
	got, ok2 := decodeExact(a.body)
	if !ok1 || !ok2 || !reflect.DeepEqual(want, got) {
		return false
	}
	for _, name := range []string{"Content-Type", "Cache-Control"} {
		wantValue, wantSet := c.Headers[name]
		gotValues := a.header.Values(name)
		if wantSet != (len(gotValues) > 0) || (wantSet && (len(gotValues) != 1 || gotValues[0] != wantValue)) {
			return false
		}
	}
	return true
}

// TestHTTPAnswerCorpus holds every answer the gateway's writers can put on
// the proposal path against the corpus's http_answer_cases: each valid
// refusal and bare answer is one the gateway writes, no invalid answer is,
// the status table is the corpus's, and the successes of the endpoints this
// version serves have the corpus's form.
func TestHTTPAnswerCorpus(t *testing.T) {
	cases := readHTTPAnswers(t)
	now := time.Unix(1_787_000_000, 0)
	s := testServer(t, &now)
	handler := s.Handler()

	writers := []answer{
		record("refuseBound", s.refuseBound),
		record("refuseUnavailable", s.refuseUnavailable),
		record("unlisted reason", func(w http.ResponseWriter) { s.refuse(w, "storage_unavailable") }),
		record("unknown path", func(w http.ResponseWriter) {
			handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/lan/v1/unknown", nil))
		}),
		record("unknown method", func(w http.ResponseWriter) {
			handler.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, PathProposalChallenge, nil))
		}),
	}
	if unlisted := writers[2]; unlisted.status != http.StatusServiceUnavailable || !wireBare(unlisted.body) {
		t.Fatalf("an unlisted reason is answered %d %s, want a bare 503", unlisted.status, unlisted.body)
	}
	for reason := range refusalStatus {
		writers = append(writers, record("refuse "+reason, func(w http.ResponseWriter) { s.refuse(w, reason) }))
	}

	table := map[string]int{}
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			if pin, pinned := httpAnswerPins[c.Name]; pinned {
				got := record("pinned", func(w http.ResponseWriter) {
					handler.ServeHTTP(w, httptest.NewRequest(pin.Method, pin.Path, nil))
				})
				if got.status != http.StatusNotFound {
					t.Fatalf("%s %s is served (%d): unpin the case", pin.Method, pin.Path, got.status)
				}
				return
			}
			if c.Status == http.StatusOK {
				checkServedSuccess(t, c)
				return
			}
			var producedBy []string
			for _, a := range writers {
				if sameAnswer(c, a) {
					producedBy = append(producedBy, a.name)
				}
			}
			switch c.Expect {
			case "valid":
				if len(producedBy) == 0 {
					t.Fatalf("no writer answers %d %s", c.Status, c.Body)
				}
				var body struct{ Refusal string }
				if !caseBare(c.Body) && json.Unmarshal(c.Body, &body) == nil {
					table[body.Refusal] = c.Status
				}
			case "invalid":
				if len(producedBy) != 0 {
					t.Fatalf("%v answers the invalid %d %s %v", producedBy, c.Status, c.Body, c.Headers)
				}
			default:
				t.Fatalf("expect %q", c.Expect)
			}
		})
	}
	if !reflect.DeepEqual(table, refusalStatus) {
		t.Fatalf("status table %v, the corpus answers %v", refusalStatus, table)
	}
}

// checkServedSuccess holds a served endpoint's success to the corpus case:
// status 200, Content-Type exactly application/json, and the case's members,
// with the values a test gateway for site-a and edge-01 gives.
func checkServedSuccess(t *testing.T, c httpAnswerCase) {
	t.Helper()
	r := startServer(t, Options{Proposals: &fakeProposals{
		candidates: []lanrelay.Proposal{fixtureProposal},
		decision:   lanrelay.Decision{Allowed: []string{fixtureProposal.ProposalID}, IdentityEpoch: fixtureEpoch},
	}})
	app := newApp(t, r, nil)
	var status int
	var header http.Header
	var body map[string]any
	switch c.Endpoint {
	case "GET " + PathProposalChallenge:
		status, header, body = app.do(t, r, http.MethodGet, PathProposalChallenge, nil)
	case "POST " + PathProposalSession:
		_, _, challenge := app.do(t, r, http.MethodGet, PathProposalChallenge, nil)
		status, header, body = app.do(t, r, http.MethodPost, PathProposalSession, app.prove(t, "site-a", "edge-01", challenge["challenge"].(string)))
	case "GET " + PathProposals:
		_, _, challenge := app.do(t, r, http.MethodGet, PathProposalChallenge, nil)
		_, _, session := app.do(t, r, http.MethodPost, PathProposalSession, app.prove(t, "site-a", "edge-01", challenge["challenge"].(string)))
		req, _ := http.NewRequest(http.MethodGet, "https://"+r.addr+PathProposals, nil)
		req.Header.Set("Authorization", "Bearer "+session["session_id"].(string))
		resp, err := app.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if !sameJSON(t, raw, c.Body) {
			t.Fatalf("answered %s, want %s", raw, c.Body)
		}
		status, header = resp.StatusCode, resp.Header
		_ = json.Unmarshal(raw, &body)
	default:
		t.Fatalf("a success for %s, which this version does not serve, is not pinned", c.Endpoint)
	}
	if status != c.Status || header.Values("Content-Type")[0] != c.Headers["Content-Type"] || len(header.Values("Content-Type")) != 1 {
		t.Fatalf("%d %v", status, header)
	}
	var want map[string]any
	if err := json.Unmarshal(c.Body, &want); err != nil {
		t.Fatal(err)
	}
	if len(want) != len(body) {
		t.Fatalf("members %v, want those of %v", body, want)
	}
	for k, v := range want {
		got, ok := body[k]
		if !ok || reflect.TypeOf(got) != reflect.TypeOf(v) {
			t.Fatalf("member %s: %v, want the form of %v", k, got, v)
		}
		if s, isString := v.(string); isString && (k == "challenge" || k == "session_id") {
			if len(got.(string)) != len(s) || !strings.HasSuffix(got.(string), "=") {
				t.Fatalf("member %s: %q, want the form of %q", k, got, s)
			}
			continue
		}
		if !reflect.DeepEqual(got, v) {
			t.Fatalf("member %s: %v, want %v", k, got, v)
		}
	}
}

// TestWireBareIsZeroBytes holds the oracle: a body of null, spaces or a
// newline on the wire is a body, never a bare answer.
func TestWireBareIsZeroBytes(t *testing.T) {
	bare := httpAnswerCase{Status: http.StatusTooManyRequests, Body: json.RawMessage("null")}
	for _, body := range []string{"null", " ", "\n", "\r\n"} {
		if sameAnswer(bare, answer{status: http.StatusTooManyRequests, body: []byte(body)}) {
			t.Errorf("a wire body %q was judged bare", body)
		}
	}
	if !sameAnswer(bare, answer{status: http.StatusTooManyRequests}) {
		t.Error("an empty wire body was not judged bare")
	}
}
