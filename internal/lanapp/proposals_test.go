// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanapp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/lanrelay"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// fakeProposals is a proposal source whose candidates and runtime answer a
// test sets.
type fakeProposals struct {
	mu         sync.Mutex
	candidates []lanrelay.Proposal
	decision   lanrelay.Decision
	err        error
	asked      []disclosureAsk
	// during runs inside Disclose, as the runtime is asked.
	during func(*fakeProposals)
}

type disclosureAsk struct {
	digest string
	ids    []string
}

func (f *fakeProposals) Candidates() []lanrelay.Proposal {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.candidates
}

func (f *fakeProposals) Disclose(_ context.Context, digest string, ids []string) (lanrelay.Decision, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, disclosureAsk{digest, ids})
	if f.during != nil {
		f.during(f)
	}
	return f.decision, f.err
}

func (f *fakeProposals) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

// fixtureProposal is the corpus fixture's projection.
var fixtureProposal = lanrelay.Proposal{
	ProposalID: "AB12CD34", CreatedAtMS: 1787000000000, ExpiresAtMS: 1787000030000,
	Summary:                 "Open protected circuit",
	AuthoritySnapshotDigest: "sha256:0574c9b61f88caef251ffa6a8ee7a408ab40c34f343b5eb27b18c0c8b45715d1",
}

const fixtureEpoch = "AAECAwQFBgcICQoLDA0ODw=="

func startProposals(t *testing.T, source ProposalSource) *readFixture {
	t.Helper()
	f := &readFixture{healthy: true}
	opts := Options{DeviceIDs: []string{"edge-01"}}
	if source != nil {
		opts.Proposals = source
	}
	f.r = startServer(t, opts)
	f.app = newApp(t, f.r, nil)
	return f
}

// TestProposalResponseCorpus holds the gateway's answer to every
// proposal_response_cases context. The gateway is given the case's context
// (the projected candidates, and the runtime's allowed subset and epoch), and
// its answer is judged: a valid case's response is exactly what it answers; a
// refusal case is refused runtime_disclosure_unavailable with no runtime
// query; and no malformed or unauthorized response is ever what it answers.
func TestProposalResponseCorpus(t *testing.T) {
	raw, err := specvectors.Read(admissionCorpus)
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Fixtures struct {
			ProposalResponse json.RawMessage `json:"proposal_response"`
		} `json:"fixtures"`
		Cases []struct {
			Name     string          `json:"name"`
			Expect   string          `json:"expect"`
			Context  map[string]any  `json:"context"`
			Response json.RawMessage `json:"response"`
		} `json:"proposal_response_cases"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil || len(corpus.Cases) == 0 {
		t.Fatalf("proposal_response_cases: %v", err)
	}
	for _, c := range corpus.Cases {
		t.Run(c.Name, func(t *testing.T) {
			projected, allowed := 1, []string{"AB12CD34"}
			if n, ok := c.Context["projected_count"].(float64); ok {
				projected = int(n)
			}
			if ids, ok := c.Context["allowed_ids"].([]any); ok {
				allowed = []string{}
				for _, id := range ids {
					allowed = append(allowed, id.(string))
				}
			}
			source := &fakeProposals{}
			for i := range projected {
				p := fixtureProposal
				if i > 0 {
					p.ProposalID = fmt.Sprintf("ZZ%06d", i)
				}
				source.candidates = append(source.candidates, p)
			}
			source.decision = lanrelay.Decision{Allowed: allowed}
			if len(allowed) > 0 {
				source.decision.IdentityEpoch = fixtureEpoch
			}
			f := startProposals(t, source)
			status, _, body := f.get(t, PathProposals, f.session(t, SessionProposal))

			want := c.Response
			if want == nil {
				want = corpus.Fixtures.ProposalResponse
			}
			same := status == http.StatusOK && sameJSON(t, body, want)
			switch c.Expect {
			case "valid":
				if !same {
					t.Fatalf("answered %d %s, want %s", status, body, want)
				}
				if projected == 0 && len(source.asked) != 0 {
					t.Fatal("an empty candidate set queried the runtime")
				}
			case "refuse_no_metadata":
				if status != http.StatusServiceUnavailable || !sameJSON(t, body, json.RawMessage(`{"v":1,"refusal":"runtime_disclosure_unavailable"}`)) {
					t.Fatalf("answered %d %s, want runtime_disclosure_unavailable", status, body)
				}
				if len(source.asked) != 0 {
					t.Fatal("a read over MaxListed candidates queried the runtime")
				}
			case "malformed", "unauthorized_metadata":
				if same {
					t.Fatalf("the gateway answered the %s response %s", c.Expect, body)
				}
			default:
				t.Fatalf("expect %q", c.Expect)
			}
		})
	}
}

func sameJSON(t *testing.T, got []byte, want json.RawMessage) bool {
	t.Helper()
	a, ok1 := decodeExact(got)
	b, ok2 := decodeExact(want)
	return ok1 && ok2 && reflect.DeepEqual(a, b)
}

// TestProposalsGateOrder holds the read's checks, in order: the method, the
// client certificate, no query, a live session of either kind under the same
// key, then the runtime's fresh decision for exactly the presented key and the
// open candidates.
func TestProposalsGateOrder(t *testing.T) {
	source := &fakeProposals{candidates: []lanrelay.Proposal{fixtureProposal}, decision: lanrelay.Decision{Allowed: []string{"AB12CD34"}, IdentityEpoch: fixtureEpoch}}
	f := startProposals(t, source)
	product := f.session(t, SessionProduct)
	proposal := f.session(t, SessionProposal)

	refused := func(target, bearer string, wantStatus int, wantReason string) {
		t.Helper()
		status, header, raw := f.get(t, target, bearer)
		if status != wantStatus {
			t.Fatalf("%s under %q: %d %s, want %d", target, bearer, status, raw, wantStatus)
		}
		var body map[string]any
		if json.Unmarshal(raw, &body) != nil || body["refusal"] != wantReason || header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: %s, want %s", target, raw, wantReason)
		}
	}
	for _, bearer := range []string{product, proposal} {
		status, header, raw := f.get(t, PathProposals, bearer)
		if status != http.StatusOK || header.Get("Cache-Control") != "no-store" || !sameJSON(t, raw, json.RawMessage(
			`{"v":1,"site_id":"site-a","device_id":"edge-01","proposals":[{"proposal_id":"AB12CD34","created_at_ms":1787000000000,"expires_at_ms":1787000030000,"summary":"Open protected circuit","authority_snapshot_digest":"sha256:0574c9b61f88caef251ffa6a8ee7a408ab40c34f343b5eb27b18c0c8b45715d1","identity_epoch":"AAECAwQFBgcICQoLDA0ODw=="}]}`)) {
			t.Fatalf("%d %v %s", status, header, raw)
		}
	}
	if len(source.asked) != 2 || source.asked[0].digest != f.app.digest() || !reflect.DeepEqual(source.asked[0].ids, []string{"AB12CD34"}) {
		t.Fatalf("the runtime was asked %+v, want the presented key and the candidates", source.asked)
	}

	asked := len(source.asked)
	refused(PathProposals+"?", product, http.StatusBadRequest, ReasonMalformed)
	refused(PathProposals+"?cursor=1", "", http.StatusBadRequest, ReasonMalformed)
	refused(PathProposals, "", http.StatusUnauthorized, ReasonUnauthenticated)
	refused(PathProposals, "not-base64", http.StatusUnauthorized, ReasonUnauthenticated)
	refused(PathProposals, f.session(t, SessionProduct)[:4]+"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", http.StatusUnauthorized, ReasonSessionExpired)
	if len(source.asked) != asked {
		t.Fatal("a refused read queried the runtime")
	}

	// No verified answer, or a deny, discloses nothing.
	source.set(func() { source.err = lanrelay.ErrUnavailable })
	refused(PathProposals, proposal, http.StatusServiceUnavailable, ReasonRuntimeDisclosureUnavailable)
	source.set(func() { source.err, source.decision = nil, lanrelay.Decision{Allowed: []string{}} })
	status, _, raw := f.get(t, PathProposals, proposal)
	if status != http.StatusOK || !sameJSON(t, raw, json.RawMessage(`{"v":1,"site_id":"site-a","device_id":"edge-01","proposals":[]}`)) {
		t.Fatalf("a deny: %d %s", status, raw)
	}
	// The gateway's own disclosure bound is a bare 429; a fault of its own a
	// bare 503.
	for err, want := range map[error]int{lanrelay.ErrBound: http.StatusTooManyRequests, lanrelay.ErrFault: http.StatusServiceUnavailable} {
		source.set(func() { source.err = err })
		status, _, raw := f.get(t, PathProposals, f.session(t, SessionProposal))
		if status != want || len(raw) != 0 {
			t.Fatalf("%v: %d %s, want a bare %d", err, status, raw, want)
		}
	}
	source.set(func() { source.err = nil })
	// A proposal closed or expired while the runtime was asked is not listed.
	source.set(func() {
		source.decision = lanrelay.Decision{Allowed: []string{"AB12CD34"}, IdentityEpoch: fixtureEpoch}
		source.during = func(f *fakeProposals) { f.candidates = nil }
	})
	status, _, raw = f.get(t, PathProposals, proposal)
	if status != http.StatusOK || !sameJSON(t, raw, json.RawMessage(`{"v":1,"site_id":"site-a","device_id":"edge-01","proposals":[]}`)) {
		t.Fatalf("a proposal closed during the exchange: %d %s", status, raw)
	}
	source.set(func() { source.candidates, source.during = []lanrelay.Proposal{fixtureProposal}, nil })
	// An allowed ID the gateway did not ask about is never listed.
	source.set(func() {
		source.decision = lanrelay.Decision{Allowed: []string{"ZZZZZZZZ"}, IdentityEpoch: fixtureEpoch}
	})
	status, _, raw = f.get(t, PathProposals, proposal)
	if status != http.StatusOK || !sameJSON(t, raw, json.RawMessage(`{"v":1,"site_id":"site-a","device_id":"edge-01","proposals":[]}`)) {
		t.Fatalf("an unrequested ID: %d %s", status, raw)
	}

	// The method precedes the rest.
	req, _ := http.NewRequest(http.MethodPost, "https://"+f.r.addr+PathProposals, nil)
	resp, err := f.app.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != http.MethodGet {
		t.Fatalf("POST proposals: %d %v", resp.StatusCode, resp.Header)
	}
}

// TestProposalsWithoutARelayDiscloseNothing holds the read with no relay,
// as with gateway.auth off: it is refused runtime_disclosure_unavailable,
// never answered as an empty list.
func TestProposalsWithoutARelayDiscloseNothing(t *testing.T) {
	f := startProposals(t, nil)
	status, _, raw := f.get(t, PathProposals, f.session(t, SessionProposal))
	if status != http.StatusServiceUnavailable || !sameJSON(t, raw, json.RawMessage(`{"v":1,"refusal":"runtime_disclosure_unavailable"}`)) {
		t.Fatalf("%d %s", status, raw)
	}
}

// TestStopDuringDisclosureIsABare503 holds that a read the stop decision
// cancels mid-exchange answers a bare 503.
func TestStopDuringDisclosureIsABare503(t *testing.T) {
	entered := make(chan struct{})
	source := &blockingProposals{entered: entered}
	f := startProposals(t, source)
	bearer := f.session(t, SessionProposal)
	result := make(chan [2]any, 1)
	go func() {
		status, _, raw := f.get(t, PathProposals, bearer)
		result <- [2]any{status, raw}
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the read never asked the runtime")
	}
	f.r.stop()
	got := <-result
	if got[0] != http.StatusServiceUnavailable || len(got[1].([]byte)) != 0 {
		t.Fatalf("%v %s", got[0], got[1])
	}
}

type blockingProposals struct{ entered chan struct{} }

func (b *blockingProposals) Candidates() []lanrelay.Proposal {
	return []lanrelay.Proposal{fixtureProposal}
}

func (b *blockingProposals) Disclose(ctx context.Context, _ string, _ []string) (lanrelay.Decision, error) {
	close(b.entered)
	<-ctx.Done()
	return lanrelay.Decision{}, errors.Join(lanrelay.ErrUnavailable, ctx.Err())
}

// TestStopDuringACandidateReadIsABare503 holds that a stop decided while the
// candidates are read, before the exchange or after it, answers a bare 503:
// never a listing and never a refusal body.
func TestStopDuringACandidateReadIsABare503(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stopAt int
		count  int
	}{
		{"no_candidates", 1, 0},
		{"over_the_listing_bound", 1, lanrelay.MaxListed + 1},
		{"read_after_the_decision", 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := &stoppingProposals{stopAt: tc.stopAt, count: tc.count}
			f := startProposals(t, source)
			source.stop = f.r.decide
			status, _, body := f.get(t, PathProposals, f.session(t, SessionProposal))
			if status != http.StatusServiceUnavailable || len(body) != 0 {
				t.Fatalf("status %d body %s, want a bare 503", status, body)
			}
		})
	}
}

// stoppingProposals decides the stop during its stopAt-th candidate read.
type stoppingProposals struct {
	stop          func()
	calls, stopAt int
	count         int
}

func (p *stoppingProposals) Candidates() []lanrelay.Proposal {
	p.calls++
	if p.calls == p.stopAt {
		p.stop()
	}
	out := make([]lanrelay.Proposal, p.count)
	for i := range out {
		out[i] = fixtureProposal
	}
	return out
}

func (p *stoppingProposals) Disclose(context.Context, string, []string) (lanrelay.Decision, error) {
	return lanrelay.Decision{Allowed: []string{fixtureProposal.ProposalID}, IdentityEpoch: fixtureEpoch}, nil
}
