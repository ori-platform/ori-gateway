// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanapp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/runtimeclient"
	"github.com/ori-platform/ori-gateway/internal/site"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// readCorpus is the admission corpus's read families.
type readCorpus struct {
	Health []struct {
		Name    string          `json:"name"`
		Expect  string          `json:"expect"`
		Body    json.RawMessage `json:"body"`
		Context struct {
			DeviceIDs []string `json:"device_ids"`
		} `json:"context"`
	} `json:"health_answer_cases"`
	Queries []struct {
		Name    string     `json:"name"`
		Expect  string     `json:"expect"`
		Query   [][]string `json:"query"`
		Context struct {
			DeviceIDs []string `json:"device_ids"`
		} `json:"context"`
	} `json:"readings_query_cases"`
	Answers []struct {
		Name      string            `json:"name"`
		Expect    string            `json:"expect"`
		Query     map[string]string `json:"query"`
		Traversal struct {
			Failed bool              `json:"failed"`
			Rows   []json.RawMessage `json:"rows"`
		} `json:"traversal"`
		Answer struct {
			Status int             `json:"status"`
			Body   json.RawMessage `json:"body"`
		} `json:"answer"`
	} `json:"readings_answer_cases"`
}

func readReadCorpus(t *testing.T) readCorpus {
	t.Helper()
	raw, err := specvectors.Read(admissionCorpus)
	if err != nil {
		t.Fatalf("the lan-app-api admission vectors are required: %v", err)
	}
	var corpus readCorpus
	if err := json.Unmarshal(raw, &corpus); err != nil || len(corpus.Health) == 0 || len(corpus.Queries) == 0 || len(corpus.Answers) == 0 {
		t.Fatalf("read families: %v", err)
	}
	return corpus
}

// percentEncode encodes every byte outside RFC 3986's unreserved set.
func percentEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("-._~", c) >= 0 {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

func encodeQuery(pairs [][]string) string {
	parts := make([]string, 0, len(pairs))
	for _, pair := range pairs {
		parts = append(parts, percentEncode(pair[0])+"="+percentEncode(pair[1]))
	}
	return strings.Join(parts, "&")
}

// readFixture is a running surface with a product session for one app.
type readFixture struct {
	r       running
	app     appClient
	mu      sync.Mutex
	health  []site.DeviceHealth
	healthy bool
	rows    []map[string]any
	fail    error
	posture map[string]site.PostureRecord
	asked   []runtimeclient.SensorHistoryWindow
}

func startReads(t *testing.T, devices []string) *readFixture {
	t.Helper()
	f := &readFixture{healthy: true}
	f.r = startServer(t, Options{
		DeviceIDs: devices,
		SiteHealth: func() ([]site.DeviceHealth, bool) {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.health, f.healthy
		},
		Posture: func() map[string]site.PostureRecord {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.posture
		},
		Readings: func(ctx context.Context, req runtimeclient.SensorHistoryWindow, visit runtimeclient.PageVisitor) error {
			f.mu.Lock()
			f.asked = append(f.asked, req)
			rows, fail := f.rows, f.fail
			f.mu.Unlock()
			if fail != nil {
				return fail
			}
			for start := 0; start < len(rows) || start == 0; start += runtimeclient.MaxLimit {
				if !visit(rows[start:min(start+runtimeclient.MaxLimit, len(rows))], false) {
					return nil
				}
			}
			return nil
		},
	})
	f.app = newApp(t, f.r, nil)
	return f
}

// set changes the fixture's answers under its lock.
func (f *readFixture) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

// session opens a session of kind for the fixture's app and returns its
// bearer value.
func (f *readFixture) session(t *testing.T, kind SessionKind) string {
	t.Helper()
	id := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		t.Fatal(err)
	}
	if !f.r.server.sessions.open(id, kind, "site-a", sha256.Sum256(f.app.spki), time.Now()) {
		t.Fatal("session not opened")
	}
	return base64.StdEncoding.EncodeToString(id)
}

// get sends GET target under bearer and returns the status, headers and raw
// body.
func (f *readFixture) get(t *testing.T, target, bearer string) (int, http.Header, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, "https://"+f.r.addr+target, nil)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := f.app.client.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", target, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, raw
}

func numbered(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var out map[string]any
	if err := d.Decode(&out); err != nil {
		t.Fatalf("row %s: %v", raw, err)
	}
	return out
}

// TestReadingsQueryCorpus holds the readings query parser to every
// readings_query_cases verdict, each query sent percent-encoded.
func TestReadingsQueryCorpus(t *testing.T) {
	for _, c := range readReadCorpus(t).Queries {
		t.Run(c.Name, func(t *testing.T) {
			s, err := newServer(Options{ListenAddr: "127.0.0.1:0", SiteID: "site-a", DeviceID: "edge-01", Identity: testIdentity(t), DeviceIDs: c.Context.DeviceIDs})
			if err != nil {
				t.Fatal(err)
			}
			q, ok := s.parseReadingsQuery(encodeQuery(c.Query))
			ok = ok && s.knownDevice(q.deviceID)
			switch c.Expect {
			case "accept":
				if !ok {
					t.Fatalf("refused %v", c.Query)
				}
				values := map[string]string{}
				for _, pair := range c.Query {
					values[pair[0]] = pair[1]
				}
				got := map[string]string{
					"device_id": q.deviceID, "sensor_id": q.sensorID,
					"since_ms": fmt.Sprint(q.sinceMS), "until_ms": fmt.Sprint(q.untilMS), "bucket_ms": fmt.Sprint(q.bucketMS),
				}
				if !reflect.DeepEqual(got, values) {
					t.Fatalf("read %v from %v", got, values)
				}
			case "malformed":
				if ok {
					t.Fatalf("accepted %v", c.Query)
				}
			default:
				t.Fatalf("expect %q", c.Expect)
			}
		})
	}
}

// TestReadingsQueryDecodesPercentOnly holds the parser to percent-decoding
// alone: a literal + is a plus sign, never a space, and an encoded name
// counts as its decoded name.
func TestReadingsQueryDecodesPercentOnly(t *testing.T) {
	s, err := newServer(Options{ListenAddr: "127.0.0.1:0", SiteID: "site-a", DeviceID: "edge-01", Identity: testIdentity(t), DeviceIDs: []string{"edge-01"}})
	if err != nil {
		t.Fatal(err)
	}
	q, ok := s.parseReadingsQuery("device_id=edge-01&sensor_id=a+b&since_ms=0&until_ms=0&bucket%5Fms=300000")
	if !ok || q.sensorID != "a+b" || q.bucketMS != 300000 {
		t.Fatalf("%+v %v", q, ok)
	}
	for _, raw := range []string{
		"device_id=edge-01&sensor_id=a&since_ms=0&until_ms=0&bucket_ms=300000&",
		"device_id=edge-01&sensor_id=a&since_ms=0&until_ms=0&bucket_ms",
		"device_id=edge-01&sensor_id=%FF&since_ms=0&until_ms=0&bucket_ms=300000",
		"device_id=edge-01&sensor_id=a&since_ms=0&until_ms=0&bucket_ms=300000&bucket%5Fms=300000",
		"device_id=edge-01&sensor_id=a&since_ms=%2B1&until_ms=2&bucket_ms=300000",
		"device_id=edge-01&sensor_id=a&since_ms=0&until_ms=0&bucket_ms=%zz",
	} {
		if _, ok := s.parseReadingsQuery(raw); ok {
			t.Errorf("accepted %q", raw)
		}
	}
}

// healthInput reads, for each configured device, the entry a body states
// for it: its state, with its projection and integer receipt when current.
// Anything else reads unknown, so an encoding of the input equals the body
// only when the body is one the gateway writes.
func healthInput(t *testing.T, body json.RawMessage, devices []string) []site.DeviceHealth {
	t.Helper()
	var parsed struct {
		Devices []map[string]json.RawMessage `json:"devices"`
	}
	_ = json.Unmarshal(body, &parsed)
	stated := map[string]map[string]json.RawMessage{}
	for _, entry := range parsed.Devices {
		var id string
		if json.Unmarshal(entry["device_id"], &id) == nil {
			stated[id] = entry
		}
	}
	sorted := append([]string(nil), devices...)
	for i := range sorted {
		for j := i + 1; j < len(sorted); j++ {
			if sorted[j] < sorted[i] {
				sorted[i], sorted[j] = sorted[j], sorted[i]
			}
		}
	}
	out := make([]site.DeviceHealth, 0, len(sorted))
	for _, id := range sorted {
		entry := site.DeviceHealth{DeviceID: id, State: site.DeviceStateUnknown}
		if member, ok := stated[id]; ok {
			var state site.DeviceState
			_ = json.Unmarshal(member["state"], &state)
			var received int64
			receivedOK := json.Unmarshal(member["received_at_ms"], &received) == nil && !bytes.ContainsAny(member["received_at_ms"], ".eE\"")
			switch {
			case state == site.DeviceStateRetainedCritical:
				entry.State = state
			case state == site.DeviceStateCurrent && len(member["projection"]) > 0 && member["projection"][0] == '{' && receivedOK:
				entry.State, entry.Projection, entry.ReceivedAtMS = state, member["projection"], received
			}
		}
		out = append(out, entry)
	}
	return out
}

// TestHealthAnswerCorpus holds the site-health encoding to every
// health_answer_cases verdict: the answer for the entries a valid body states
// is exactly that body, and the answer for what an invalid body states never
// is. It judges the encoding of entries alone; their order and the devices
// listed are site.Registry.DeviceHealth's (TestDeviceHealthStates), and
// healthInput supplies them here.
func TestHealthAnswerCorpus(t *testing.T) {
	corpus := readReadCorpus(t)
	f := startReads(t, nil)
	for _, c := range corpus.Health {
		t.Run(c.Name, func(t *testing.T) {
			f.set(func() { f.health = healthInput(t, c.Body, c.Context.DeviceIDs) })
			status, header, raw := f.get(t, PathSiteHealth, f.session(t, SessionProduct))
			if status != http.StatusOK || header.Get("Content-Type") != "application/json" || header.Get("Cache-Control") != "no-store" {
				t.Fatalf("%d %v %s", status, header, raw)
			}
			want, ok1 := decodeExact(c.Body)
			got, ok2 := decodeExact(raw)
			same := ok1 && ok2 && reflect.DeepEqual(want, got)
			switch c.Expect {
			case "valid":
				if !same {
					t.Fatalf("answered %s, want %s", raw, c.Body)
				}
			case "invalid":
				if same {
					t.Fatalf("answered the invalid %s", raw)
				}
			default:
				t.Fatalf("expect %q", c.Expect)
			}
		})
	}
}

// TestReadingsAnswerCorpus holds the readings answer to every
// readings_answer_cases verdict: the gateway's answer to the case's query
// over its traversal is the case's answer exactly when the case is valid.
func TestReadingsAnswerCorpus(t *testing.T) {
	corpus := readReadCorpus(t)
	f := startReads(t, []string{"edge-01", "edge-02", "edge-03"})
	for _, c := range corpus.Answers {
		t.Run(c.Name, func(t *testing.T) {
			rows := make([]map[string]any, 0, len(c.Traversal.Rows))
			for _, row := range c.Traversal.Rows {
				rows = append(rows, numbered(t, row))
			}
			f.set(func() {
				f.rows, f.fail = rows, nil
				if c.Traversal.Failed {
					f.fail = errors.New("traversal failed")
				}
			})
			pairs := make([][]string, 0, len(readingsParameters))
			for _, name := range readingsParameters {
				pairs = append(pairs, []string{name, c.Query[name]})
			}
			status, _, raw := f.get(t, PathReadings+"?"+encodeQuery(pairs), f.session(t, SessionProduct))
			want, ok1 := decodeExact(c.Answer.Body)
			got, ok2 := decodeExact(raw)
			same := status == c.Answer.Status && ok1 && ok2 && reflect.DeepEqual(want, got)
			switch c.Expect {
			case "valid":
				if !same {
					t.Fatalf("answered %d %.300s, want %d %.300s", status, raw, c.Answer.Status, c.Answer.Body)
				}
			case "invalid":
				if same {
					t.Fatalf("answered the invalid %d %.300s", status, raw)
				}
			default:
				t.Fatalf("expect %q", c.Expect)
			}
		})
	}
}

// TestReadsGateOrder holds each read to the check order: the method, then
// the query's syntax, then a live product session under the same key and its
// bound, then, for readings, the device's membership of gateway.device_ids.
func TestReadsGateOrder(t *testing.T) {
	f := startReads(t, []string{"edge-01"})
	f.set(func() {
		f.health = []site.DeviceHealth{{DeviceID: "edge-01", State: site.DeviceStateUnknown}}
		f.posture = map[string]site.PostureRecord{"edge-01": {State: "unknown", Reason: "no_record"}}
	})
	good := PathReadings + "?device_id=edge-01&sensor_id=s&since_ms=0&until_ms=300000&bucket_ms=300000"
	product := f.session(t, SessionProduct)
	proposal := f.session(t, SessionProposal)
	other := base64.StdEncoding.EncodeToString(make([]byte, 32))

	check := func(target, bearer string, wantStatus int, wantReason string) {
		t.Helper()
		status, header, raw := f.get(t, target, bearer)
		if status != wantStatus {
			t.Fatalf("%s under %q: %d %s, want %d", target, bearer, status, raw, wantStatus)
		}
		if wantReason == "" {
			if wantStatus != http.StatusOK && len(raw) != 0 {
				t.Fatalf("%s: a body on a bare %d: %s", target, status, raw)
			}
			return
		}
		var body map[string]any
		if json.Unmarshal(raw, &body) != nil || body["refusal"] != wantReason || header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: %s %v, want %s", target, raw, header, wantReason)
		}
	}
	check(PathSiteHealth, product, http.StatusOK, "")
	check(good, product, http.StatusOK, "")
	check(PathSiteHealth+"?", product, http.StatusBadRequest, ReasonMalformed)
	check(PathSiteHealth+"?x=1", "", http.StatusBadRequest, ReasonMalformed)
	check(PathReadings, product, http.StatusBadRequest, ReasonMalformed)
	check(good+"&x=1", "", http.StatusBadRequest, ReasonMalformed)
	// Membership of gateway.device_ids is judged after the session, so no
	// request without one tells a configured device from another.
	unknown := PathReadings + "?device_id=edge-09&sensor_id=s&since_ms=0&until_ms=300000&bucket_ms=300000"
	check(unknown, "", http.StatusUnauthorized, ReasonUnauthenticated)
	check(unknown, proposal, http.StatusUnauthorized, ReasonUnauthenticated)
	check(unknown, product, http.StatusBadRequest, ReasonMalformed)
	check(PathSiteHealth, "", http.StatusUnauthorized, ReasonUnauthenticated)
	check(PathSiteHealth, "not-base64", http.StatusUnauthorized, ReasonUnauthenticated)
	check(PathSiteHealth, proposal, http.StatusUnauthorized, ReasonUnauthenticated)
	check(good, proposal, http.StatusUnauthorized, ReasonUnauthenticated)
	check(PathSiteHealth, other, http.StatusUnauthorized, ReasonSessionExpired)
	check(PathPosture, product, http.StatusOK, "")
	check(PathPosture+"?", product, http.StatusBadRequest, ReasonMalformed)
	check(PathPosture+"?device_id=edge-01", "", http.StatusBadRequest, ReasonMalformed)
	check(PathPosture, "", http.StatusUnauthorized, ReasonUnauthenticated)
	check(PathPosture, proposal, http.StatusUnauthorized, ReasonUnauthenticated)
	check(PathPosture, other, http.StatusUnauthorized, ReasonSessionExpired)

	f.set(func() { f.healthy = false })
	check(PathSiteHealth, product, http.StatusServiceUnavailable, "")
	f.set(func() { f.healthy, f.fail = true, errors.New("export failed") })
	check(good, product, http.StatusServiceUnavailable, ReasonRuntimeReadingsUnavailable)
	f.set(func() { f.fail = nil })

	// The session's own request bound answers a bare 429.
	limited := f.session(t, SessionProduct)
	saw429 := false
	for range SessionRequestBurst + 2 {
		if status, _, _ := f.get(t, PathSiteHealth, limited); status == http.StatusTooManyRequests {
			saw429 = true
			break
		}
	}
	if !saw429 {
		t.Fatal("a session over its request bound was served")
	}

	// The method precedes the rest.
	req, _ := http.NewRequest(http.MethodPost, "https://"+f.r.addr+PathSiteHealth, nil)
	resp, err := f.app.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != http.MethodGet {
		t.Fatalf("POST site health: %d %v", resp.StatusCode, resp.Header)
	}
}

// TestServedReadRefusalsMatchTheCorpus asks each product-session read endpoint
// for every refusal and bare answer the corpus gives it, and holds what is
// served to the case. A case this test does not know how to provoke fails it.
func TestServedReadRefusalsMatchTheCorpus(t *testing.T) {
	f := startReads(t, []string{"edge-01"})
	product := f.session(t, SessionProduct)
	dead := base64.StdEncoding.EncodeToString(make([]byte, 32))
	good := "?device_id=edge-01&sensor_id=s&since_ms=0&until_ms=300000&bucket_ms=300000"
	requests := map[string]struct {
		query, bearer string
		prepare       func()
	}{
		"read_unauthenticated_401":                 {},
		"read_session_expired_401":                 {bearer: dead},
		"readings_malformed_400":                   {bearer: product},
		"health_bare_503":                          {bearer: product, prepare: func() { f.healthy = false }},
		"refusal_runtime_readings_unavailable_503": {query: good, bearer: product, prepare: func() { f.fail = errors.New("export failed") }},
	}
	served := map[string]bool{}
	for _, c := range readHTTPAnswers(t) {
		path, isGet := strings.CutPrefix(c.Endpoint, "GET ")
		read := isGet && (path == PathSiteHealth || path == PathReadings || path == PathPosture || path == PathNotices)
		if !read || c.Expect != "valid" || c.Status == http.StatusOK {
			continue
		}
		request, ok := requests[c.Name]
		if !ok {
			t.Errorf("%s: no request provokes this %s case", c.Name, c.Endpoint)
			continue
		}
		served[c.Name] = true
		if request.prepare != nil {
			f.set(request.prepare)
		}
		status, header, raw := f.get(t, path+request.query, request.bearer)
		if !sameAnswer(c, answer{status: status, header: header, body: raw}) {
			t.Errorf("%s: %s answered %d %v %s, want %d %v %s", c.Name, c.Endpoint, status, header, raw, c.Status, c.Headers, c.Body)
		}
	}
	for name := range requests {
		if !served[name] {
			t.Errorf("%s is not in the corpus", name)
		}
	}
}

// TestReadingsTraversal holds the traversal: the window sent is the query's
// exactly, a traversal that begins again keeps only its second pass, and
// the in-flight bound answers 429 before any export is asked.
func TestReadingsTraversal(t *testing.T) {
	f := startReads(t, []string{"edge-01"})
	target := PathReadings + "?device_id=edge-01&sensor_id=s&since_ms=0&until_ms=0&bucket_ms=300000"
	if status, _, raw := f.get(t, target, f.session(t, SessionProduct)); status != http.StatusOK {
		t.Fatalf("%d %s", status, raw)
	}
	f.mu.Lock()
	asked := append([]runtimeclient.SensorHistoryWindow(nil), f.asked...)
	f.mu.Unlock()
	if want := (runtimeclient.SensorHistoryWindow{DeviceID: "edge-01", SensorID: "s", BucketMS: 300000}); len(asked) != 1 || asked[0] != want {
		t.Fatalf("asked %+v", asked)
	}

	s := f.r.server
	for range MaxReadingsInFlight {
		s.readings <- struct{}{}
	}
	if status, _, raw := f.get(t, target, f.session(t, SessionProduct)); status != http.StatusTooManyRequests || len(raw) != 0 {
		t.Fatalf("%d %s", status, raw)
	}
	f.mu.Lock()
	n := len(f.asked)
	f.mu.Unlock()
	if n != 1 {
		t.Fatalf("an export was asked over the in-flight bound: %d", n)
	}

	restarting := testServer(t, new(time.Time))
	restarting.opts.Readings = func(_ context.Context, _ runtimeclient.SensorHistoryWindow, visit runtimeclient.PageVisitor) error {
		visit([]map[string]any{{"n": json.Number("1")}}, false)
		visit([]map[string]any{{"n": json.Number("2")}}, true)
		return nil
	}
	rows, ok := restarting.traverse(context.Background(), readingsQuery{deviceID: "edge-01", sensorID: "s", bucketMS: 300000})
	if !ok || len(rows) != 1 || rows[0]["n"] != json.Number("2") {
		t.Fatalf("%v %v", rows, ok)
	}
}

// TestStopMidTraversalIsABare503 holds a readings traversal in flight when
// the run stops to the stop rule: it is cancelled at once and answered with a
// bare 503, never a refusal body and never a closed connection.
func TestStopMidTraversalIsABare503(t *testing.T) {
	entered := make(chan struct{})
	r := startServer(t, Options{
		DeviceIDs: []string{"edge-01"},
		Readings: func(ctx context.Context, _ runtimeclient.SensorHistoryWindow, _ runtimeclient.PageVisitor) error {
			close(entered)
			<-ctx.Done()
			return ctx.Err()
		},
	})
	f := &readFixture{r: r, app: newApp(t, r, nil)}
	bearer := f.session(t, SessionProduct)
	type result struct {
		status int
		body   []byte
		err    error
	}
	done := make(chan result, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, "https://"+r.addr+PathReadings+"?device_id=edge-01&sensor_id=s&since_ms=0&until_ms=0&bucket_ms=300000", nil)
		req.Header.Set("Authorization", "Bearer "+bearer)
		resp, err := f.app.client.Do(req)
		if err != nil {
			done <- result{err: err}
			return
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		done <- result{status: resp.StatusCode, body: raw, err: err}
	}()
	<-entered
	started := time.Now()
	r.stop()
	got := <-done
	if got.err != nil || got.status != http.StatusServiceUnavailable || len(got.body) != 0 {
		t.Fatalf("a traversal stopped mid-flight was answered %d %q %v", got.status, got.body, got.err)
	}
	if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
		t.Fatalf("the stop waited %v for the traversal", elapsed)
	}
}

// TestStopDuringThePostureReadIsABare503 holds that a stop decided while the
// posture is read answers a bare 503, never the records.
func TestStopDuringThePostureReadIsABare503(t *testing.T) {
	var decide func()
	r := startServer(t, Options{
		DeviceIDs: []string{"edge-01"},
		Posture: func() map[string]site.PostureRecord {
			decide()
			return map[string]site.PostureRecord{"edge-01": {State: "unknown", Reason: "no_record"}}
		},
	})
	decide = r.decide
	f := &readFixture{r: r, healthy: true}
	f.app = newApp(t, r, nil)
	status, _, body := f.get(t, PathPosture, f.session(t, SessionProduct))
	if status != http.StatusServiceUnavailable || len(body) != 0 {
		t.Fatalf("status %d body %s, want a bare 503", status, body)
	}
}

// TestPostureAnswer holds GET /lan/v1/posture to lan-app-api/v1: one record
// per gateway.device_ids entry sorted by device_id, each with exactly the
// members its state and refusals give, and a bare 503 when a configured
// device has no view.
func TestPostureAnswer(t *testing.T) {
	f := startReads(t, []string{"edge-03", "edge-01", "edge-04", "edge-02"})
	at, refused := int64(1787000000000), int64(1787000001000)
	views := map[string]site.PostureRecord{
		"edge-01": {State: "current", RecordB64: "e30=", ReceivedAtMS: &at},
		"edge-02": {State: "stale", RecordB64: "e30=", ReceivedAtMS: &at, LastRefusal: "key_mismatch", LastRefusalAtMS: &refused},
		"edge-03": {State: "unknown", Reason: "no_pinned_key"},
		"edge-04": {State: "unknown", Reason: "conflict", LastRefusal: "conflict", LastRefusalAtMS: &refused},
		"edge-09": {State: "unknown", Reason: "no_record"},
	}
	f.set(func() { f.posture = views })
	session := f.session(t, SessionProduct)
	status, header, raw := f.get(t, PathPosture, session)
	want := `{"records":[` +
		`{"device_id":"edge-01","state":"current","record_b64":"e30=","received_at_ms":1787000000000},` +
		`{"device_id":"edge-02","state":"stale","record_b64":"e30=","received_at_ms":1787000000000,"last_refusal":"key_mismatch","last_refusal_at_ms":1787000001000},` +
		`{"device_id":"edge-03","state":"unknown","reason":"no_pinned_key"},` +
		`{"device_id":"edge-04","state":"unknown","reason":"conflict","last_refusal":"conflict","last_refusal_at_ms":1787000001000}],"v":1}`
	if status != http.StatusOK || string(raw) != want || header.Get("Cache-Control") != "no-store" || header.Get("Content-Type") != "application/json" {
		t.Fatalf("%d %v\n%s\nwant\n%s", status, header, raw, want)
	}
	f.set(func() { f.posture = map[string]site.PostureRecord{"edge-01": views["edge-01"]} })
	if status, _, raw := f.get(t, PathPosture, session); status != http.StatusServiceUnavailable || len(raw) != 0 {
		t.Fatalf("a device with no view answered %d %s, want a bare 503", status, raw)
	}
}

// TestStopDuringTheSiteHealthReadIsABare503 holds that a stop decided while
// the site health is read answers a bare 503, never the health.
func TestStopDuringTheSiteHealthReadIsABare503(t *testing.T) {
	var decide func()
	r := startServer(t, Options{
		DeviceIDs: []string{"edge-01"},
		SiteHealth: func() ([]site.DeviceHealth, bool) {
			decide()
			return nil, true
		},
	})
	decide = r.decide
	f := &readFixture{r: r, healthy: true}
	f.app = newApp(t, r, nil)
	status, _, body := f.get(t, PathSiteHealth, f.session(t, SessionProduct))
	if status != http.StatusServiceUnavailable || len(body) != 0 {
		t.Fatalf("status %d body %s, want a bare 503", status, body)
	}
}
