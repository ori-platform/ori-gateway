// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanrelay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
	"github.com/ori-platform/ori-gateway/internal/mqttauth/mqttauthtest"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

const (
	testSecret  = "runtime-gateway-envelope-secret-for-lan-relay-tests"
	otherSecret = "another-secret-the-runtime-does-not-hold-for-tests"
	appDigest   = "sha256:0b73df8b73250db92d416929408849b8afbc8140687134662419402dbed06454"
	snapDigest  = "sha256:0574c9b61f88caef251ffa6a8ee7a408ab40c34f343b5eb27b18c0c8b45715d1"
	testEpoch   = "AAECAwQFBgcICQoLDA0ODw=="
)

type published struct {
	topic   string
	payload []byte
}

type rig struct {
	relay *Relay
	now   time.Time
	mu    sync.Mutex
	sent  []published
	// respond, when set, answers each published request.
	respond func(req map[string]any)
	fail    error
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{now: time.UnixMilli(1_787_000_000_000)}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	clock := func() time.Time {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.now
	}
	relay, err := New(Options{
		SiteID: "site-a", DeviceID: "edge-01", Credentials: mqttauthtest.One(t, "edge-01", testSecret, ""),
		Clock: mqttauth.NewSigningClock(clock, quiet), QoS: 1, Now: clock, Logger: quiet,
		Publish: func(_ context.Context, topic string, _ byte, retained bool, payload []byte) error {
			if retained {
				t.Error("a LAN request was published retained")
			}
			r.mu.Lock()
			r.sent = append(r.sent, published{topic, payload})
			respond, fail := r.respond, r.fail
			r.mu.Unlock()
			if fail != nil {
				return fail
			}
			if respond != nil {
				var req map[string]any
				if err := json.Unmarshal(payload, &req); err != nil {
					t.Errorf("request %s: %v", payload, err)
				}
				go respond(req)
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	r.relay = relay
	return r
}

// published returns what the relay has published so far.
func (r *rig) published() []published {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.sent)
}

func (r *rig) advance(d time.Duration) {
	r.mu.Lock()
	r.now = r.now.Add(d)
	r.mu.Unlock()
}

func (r *rig) wall() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.now.UnixMilli()
}

// signed returns body signed as messageType under correlation, as the runtime
// signs it.
func signed(t *testing.T, body map[string]any, messageType, device, correlation, secret string, at int64) []byte {
	t.Helper()
	unsigned := maps.Clone(body)
	delete(unsigned, "auth")
	auth, err := mqttauth.Sign(unsigned, messageType, device, correlation, at, secret)
	if err != nil {
		t.Fatal(err)
	}
	unsigned["auth"] = auth
	raw, err := json.Marshal(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	if err := contracts.AdmitPayload(contracts.FamilyLanProposal, raw); err != nil {
		t.Fatalf("the test payload is not admitted: %v", err)
	}
	return raw
}

func projection(id, operation string, expires int64, summary string) map[string]any {
	return map[string]any{
		"v": 1, "message_type": "lan_proposal", "device_id": "edge-01", "site_id": "site-a",
		"proposal_id": id, "operation": operation, "created_at_ms": expires - 30_000, "expires_at_ms": expires,
		"summary": summary, "authority_snapshot_digest": snapDigest,
	}
}

func (r *rig) project(t *testing.T, body map[string]any, secret string) {
	t.Helper()
	r.relay.HandleProposal("ori/edge-01/lan/proposal", signed(t, body, "lan_proposal", "edge-01", body["proposal_id"].(string), secret, r.wall()))
}

func ids(ps []Proposal) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.ProposalID
	}
	return out
}

// TestProjectionsAreHeldOnlyWhenVerifiedAndCurrent holds the proposal
// consumer: a verified upsert is held, a close removes it, and an unverified,
// mismatched, expired or oversized projection changes nothing.
func TestProjectionsAreHeldOnlyWhenVerifiedAndCurrent(t *testing.T) {
	r := newRig(t)
	future := r.wall() + 30_000
	r.project(t, projection("AB12CD34", "upsert", future, "Open protected circuit"), testSecret)
	if got := r.relay.Candidates(); len(got) != 1 || got[0].Summary != "Open protected circuit" || got[0].AuthoritySnapshotDigest != snapDigest || got[0].ExpiresAtMS != future {
		t.Fatalf("a verified upsert was not held: %+v", got)
	}

	drop := map[string]func() map[string]any{
		"wrong secret": func() map[string]any { return projection("AB12CD35", "upsert", future, "s") },
		"other site": func() map[string]any {
			p := projection("AB12CD35", "upsert", future, "s")
			p["site_id"] = "site-b"
			return p
		},
		"bad id":    func() map[string]any { return projection("ab12cd35", "upsert", future, "s") },
		"expired":   func() map[string]any { return projection("AB12CD35", "upsert", r.wall(), "s") },
		"summary":   func() map[string]any { return projection("AB12CD35", "upsert", future, strings.Repeat("é", 129)) },
		"operation": func() map[string]any { return projection("AB12CD35", "reopen", future, "s") },
		"v two": func() map[string]any {
			p := projection("AB12CD35", "upsert", future, "s")
			p["v"] = 2
			return p
		},
		"digest": func() map[string]any {
			p := projection("AB12CD35", "upsert", future, "s")
			p["authority_snapshot_digest"] = "sha256:ABC"
			return p
		},
		"created after expiry": func() map[string]any {
			p := projection("AB12CD35", "upsert", future, "s")
			p["created_at_ms"] = future
			return p
		},
	}
	for name, build := range drop {
		secret := testSecret
		if name == "wrong secret" {
			secret = otherSecret
		}
		r.advance(time.Millisecond)
		r.project(t, build(), secret)
		// Judged on the held state itself, before any read prunes it.
		r.relay.mu.Lock()
		held := len(r.relay.proposals)
		r.relay.mu.Unlock()
		if held != 1 {
			t.Fatalf("%s: %d projections held", name, held)
		}
		if got := ids(r.relay.Candidates()); !slices.Equal(got, []string{"AB12CD34"}) {
			t.Fatalf("%s: held %v", name, got)
		}
	}
	// A summary of exactly MaxSummaryBytes is held.
	r.advance(time.Millisecond)
	r.project(t, projection("AB12CD35", "upsert", future, strings.Repeat("é", 128)), testSecret)
	if got := ids(r.relay.Candidates()); !slices.Equal(got, []string{"AB12CD34", "AB12CD35"}) {
		t.Fatalf("a summary at the bound was not held: %v", got)
	}

	// A projection signed under another proposal_id than it carries is not
	// verified.
	body := projection("AB12CD36", "upsert", future, "s")
	r.relay.HandleProposal("ori/edge-01/lan/proposal", signed(t, body, "lan_proposal", "edge-01", "AB12CD99", testSecret, r.wall()))
	// One on another device's topic is not this device's.
	r.relay.HandleProposal("ori/edge-02/lan/proposal", signed(t, body, "lan_proposal", "edge-02", "AB12CD36", testSecret, r.wall()))
	if got := ids(r.relay.Candidates()); len(got) != 2 {
		t.Fatalf("held %v", got)
	}

	// A replay of a verified projection changes nothing a second time.
	r.advance(time.Millisecond)
	closeBody := projection("AB12CD34", "close", future, "")
	payload := signed(t, closeBody, "lan_proposal", "edge-01", "AB12CD34", testSecret, r.wall())
	r.relay.HandleProposal("ori/edge-01/lan/proposal", payload)
	if got := ids(r.relay.Candidates()); !slices.Equal(got, []string{"AB12CD35"}) {
		t.Fatalf("a close did not remove: %v", got)
	}
	r.advance(time.Millisecond)
	reopen := signed(t, projection("AB12CD34", "upsert", future, "s"), "lan_proposal", "edge-01", "AB12CD34", testSecret, r.wall())
	r.relay.HandleProposal("ori/edge-01/lan/proposal", reopen)
	r.relay.HandleProposal("ori/edge-01/lan/proposal", payload)
	if got := ids(r.relay.Candidates()); !slices.Equal(got, []string{"AB12CD34", "AB12CD35"}) {
		t.Fatalf("a replayed close was applied: %v", got)
	}

	// Expiry on the wall clock removes a held projection.
	r.advance(31 * time.Second)
	if got := r.relay.Candidates(); len(got) != 0 {
		t.Fatalf("expired projections are candidates: %v", ids(got))
	}
}

// TestHeldProjectionsAreBounded holds MaxProposals: an upsert naming a new
// proposal beyond it is dropped and counted, and one already held is
// updated.
func TestHeldProjectionsAreBounded(t *testing.T) {
	r := newRig(t)
	dropped := 0
	r.relay.opts.Dropped = func(int) { dropped++ }
	future := r.wall() + 60_000
	for i := range MaxProposals {
		id := fmt.Sprintf("%08d", i)
		r.project(t, projection(id, "upsert", future, "s"), testSecret)
	}
	if got := len(r.relay.Candidates()); got != MaxProposals {
		t.Fatalf("held %d, want %d", got, MaxProposals)
	}
	r.project(t, projection("ZZZZZZZZ", "upsert", future, "s"), testSecret)
	r.project(t, projection("00000001", "upsert", future, "updated"), testSecret)
	got := r.relay.Candidates()
	if len(got) != MaxProposals || dropped != 1 || got[1].Summary != "updated" {
		t.Fatalf("held %d, dropped %d, second %+v", len(got), dropped, got[1])
	}
}

// runtimeAnswer is the response a runtime gives req, for allowed.
func runtimeAnswer(req map[string]any, allowed []string) map[string]any {
	var epoch any
	if len(allowed) > 0 {
		epoch = testEpoch
	}
	return map[string]any{
		"v": 1, "message_type": "lan_disclosure_response", "device_id": req["device_id"], "site_id": req["site_id"],
		"proposal_ids": req["proposal_ids"], "app_spki_sha256": req["app_spki_sha256"], "request_id": req["request_id"],
		"allowed_proposal_ids": allowed, "identity_epoch": epoch,
	}
}

func (r *rig) answer(t *testing.T, body map[string]any, secret string) {
	t.Helper()
	id := body["request_id"].(string)
	unsigned := maps.Clone(body)
	auth, err := mqttauth.Sign(unsigned, "lan_disclosure_response", "edge-01", id, r.wall(), secret)
	if err != nil {
		t.Error(err)
		return
	}
	unsigned["auth"] = auth
	raw, _ := json.Marshal(unsigned)
	if err := contracts.AdmitPayload(contracts.FamilyLanDisclosureResponse, raw); err != nil {
		t.Errorf("response not admitted: %v", err)
	}
	r.relay.HandleDisclosureResponse("ori/edge-01/lan/disclosure/response/"+id, raw)
}

// TestDisclosureCorpus drives every disclosure case through the real
// exchange: the runtime's eligibility decides its answer, and each response
// event arrives at its time, verified or forged, matching or not. The wait is
// shortened tenfold and the event times with it.
func TestDisclosureCorpus(t *testing.T) {
	raw, err := specvectors.Read("lan-app-api/vectors/admission.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Cases []struct {
			Name    string         `json:"name"`
			Expect  string         `json:"expect"`
			Context map[string]any `json:"context"`
		} `json:"disclosure_cases"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil || len(corpus.Cases) == 0 {
		t.Fatalf("disclosure_cases: %v", err)
	}
	const scale = 10
	for _, c := range corpus.Cases {
		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()
			ctx := map[string]any{
				"response_events":    []any{map[string]any{"at_ms": 100.0, "verified": true, "matches": true}},
				"registry_available": true, "credential_active": true, "proposal_open": true,
				"credential_sequence": 1.0, "proposal_cutoff": 8.0,
			}
			maps.Copy(ctx, c.Context)
			eligible := ctx["registry_available"] == true && ctx["credential_active"] == true && ctx["proposal_open"] == true &&
				ctx["credential_sequence"].(float64) <= ctx["proposal_cutoff"].(float64)
			r := newRig(t)
			r.relay.wait = DisclosureWait / scale
			r.respond = func(req map[string]any) {
				allowed := []string{}
				if eligible {
					allowed = []string{"AB12CD34"}
				}
				start := time.Now()
				for _, e := range ctx["response_events"].([]any) {
					event := e.(map[string]any)
					time.Sleep(time.Until(start.Add(time.Duration(event["at_ms"].(float64)) * time.Millisecond / scale)))
					body := runtimeAnswer(req, allowed)
					if event["matches"] != true {
						body["app_spki_sha256"] = "sha256:" + strings.Repeat("f", 64)
					}
					secret := testSecret
					if event["verified"] != true {
						secret = otherSecret
					}
					r.answer(t, body, secret)
				}
			}
			decision, err := r.relay.Disclose(context.Background(), appDigest, []string{"AB12CD34"})
			got := "deny"
			if err == nil && slices.Equal(decision.Allowed, []string{"AB12CD34"}) && decision.IdentityEpoch == testEpoch {
				got = "allow"
			}
			if got != c.Expect {
				t.Fatalf("got %s (%+v, %v), want %s", got, decision, err, c.Expect)
			}
		})
	}
}

// TestDisclosureRequestIsTheContractsShape holds the published request:
// exactly its members, signed under its request_id from the shared clock,
// within its topic's maximum, on the device's request topic.
func TestDisclosureRequestIsTheContractsShape(t *testing.T) {
	r := newRig(t)
	r.relay.wait = 50 * time.Millisecond
	listed := make([]string, 0, MaxListed)
	for i := range MaxListed {
		listed = append(listed, fmt.Sprintf("P%07d", i))
	}
	if _, err := r.relay.Disclose(context.Background(), appDigest, listed); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("an unanswered request: %v", err)
	}
	sent := r.published()
	if len(sent) != 1 || sent[0].topic != "ori/edge-01/lan/disclosure/request" {
		t.Fatalf("published %+v", sent)
	}
	payload := sent[0].payload
	if len(payload) > contracts.PayloadMaxima[contracts.FamilyLanDisclosureRequest] {
		t.Fatalf("request of %d bytes", len(payload))
	}
	if err := contracts.AdmitPayload(contracts.FamilyLanDisclosureRequest, payload); err != nil {
		t.Fatal(err)
	}
	var req map[string]any
	d := json.NewDecoder(bytes.NewReader(payload))
	d.UseNumber()
	if err := d.Decode(&req); err != nil {
		t.Fatal(err)
	}
	want := []string{"app_spki_sha256", "auth", "device_id", "message_type", "proposal_ids", "request_id", "site_id", "v"}
	if got := slices.Sorted(maps.Keys(req)); !slices.Equal(got, want) {
		t.Fatalf("members %v", got)
	}
	id := req["request_id"].(string)
	if !contracts.ValidRoutingID(id) || req["v"] != json.Number("1") || req["app_spki_sha256"] != appDigest || req["site_id"] != "site-a" {
		t.Fatalf("request %s", payload)
	}
	verifier, _ := mqttauth.NewVerifier(mqttauth.Config{Credentials: mqttauthtest.One(t, "edge-01", testSecret, ""), Now: func() time.Time { return time.UnixMilli(r.wall()) }})
	if _, err := verifier.VerifyJSON(payload, "lan_disclosure_request", "edge-01", id); err != nil {
		t.Fatalf("the request does not verify under its request_id: %v", err)
	}

	// Each exchange mints its own request_id.
	r.advance(time.Millisecond)
	_, _ = r.relay.Disclose(context.Background(), appDigest, []string{"AB12CD34"})
	var second map[string]any
	_ = json.Unmarshal(r.published()[1].payload, &second)
	if second["request_id"] == id {
		t.Fatal("a request_id was reused")
	}
}

// TestDisclosureRefusesWhatItCannotAsk holds the request's own bounds: no
// IDs, more than MaxListed, unsorted or repeated IDs, a malformed digest, a
// publish that fails, and requests beyond the in-flight bound disclose
// nothing, and none of the refused ones is published.
func TestDisclosureRefusesWhatItCannotAsk(t *testing.T) {
	r := newRig(t)
	r.relay.wait = 50 * time.Millisecond
	tooMany := make([]string, MaxListed+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("P%07d", i)
	}
	for name, ask := range map[string]struct {
		digest string
		ids    []string
	}{
		"none":     {appDigest, nil},
		"too many": {appDigest, tooMany},
		"unsorted": {appDigest, []string{"AB12CD35", "AB12CD34"}},
		"repeated": {appDigest, []string{"AB12CD34", "AB12CD34"}},
		"bad id":   {appDigest, []string{"ab12cd34"}},
		"digest":   {"sha256:XYZ", []string{"AB12CD34"}},
	} {
		if _, err := r.relay.Disclose(context.Background(), ask.digest, ask.ids); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := len(r.published()); n != 0 {
		t.Fatalf("a refused request was published: %d", n)
	}
	r.mu.Lock()
	r.fail = errors.New("broker disconnected")
	r.mu.Unlock()
	if _, err := r.relay.Disclose(context.Background(), appDigest, []string{"AB12CD34"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a failed publish: %v", err)
	}
	r.mu.Lock()
	r.fail = nil
	r.mu.Unlock()

	// The in-flight bound: requests beyond it are not queued.
	r.relay.wait = time.Second
	var wg sync.WaitGroup
	results := make(chan error, MaxDisclosuresInFlight+2)
	for range MaxDisclosuresInFlight {
		wg.Go(func() {
			_, err := r.relay.Disclose(context.Background(), appDigest, []string{"AB12CD34"})
			results <- err
		})
	}
	deadline := time.Now().Add(time.Second)
	for len(r.relay.inFlight) < MaxDisclosuresInFlight && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	start := time.Now()
	if _, err := r.relay.Disclose(context.Background(), appDigest, []string{"AB12CD34"}); !errors.Is(err, ErrBound) || time.Since(start) > 100*time.Millisecond {
		t.Fatalf("a request beyond the in-flight bound: %v after %v", err, time.Since(start))
	}
	wg.Wait()
}

// TestDisclosureRateBound holds the request rate: beyond the burst, a request
// is refused without publishing until the bucket refills.
func TestDisclosureRateBound(t *testing.T) {
	r := newRig(t)
	r.respond = func(req map[string]any) { r.answer(t, runtimeAnswer(req, []string{}), testSecret) }
	for i := range DisclosureBurst {
		if _, err := r.relay.Disclose(context.Background(), appDigest, []string{"AB12CD34"}); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	sent := len(r.published())
	if _, err := r.relay.Disclose(context.Background(), appDigest, []string{"AB12CD34"}); !errors.Is(err, ErrBound) || len(r.published()) != sent {
		t.Fatalf("a request beyond the burst: %v, published %d", err, len(r.published())-sent)
	}
	r.advance(time.Second / DisclosuresPerSecond)
	if _, err := r.relay.Disclose(context.Background(), appDigest, []string{"AB12CD34"}); err != nil {
		t.Fatalf("after refill: %v", err)
	}
}

// TestDisclosureResponseMustMatchEveryEchoedField holds the matching rule:
// a verified response differing in any echoed field, an allowed ID outside the
// request, an unsorted or repeated allowed array, an epoch with no allowed ID
// or none with one, or an extra or missing member, does not end the wait, and
// the request then ends at its bound.
func TestDisclosureResponseMustMatchEveryEchoedField(t *testing.T) {
	variants := map[string]func(map[string]any){
		"device":       func(m map[string]any) { m["device_id"] = "edge-02" },
		"site":         func(m map[string]any) { m["site_id"] = "site-b" },
		"ids":          func(m map[string]any) { m["proposal_ids"] = []string{"AB12CD34", "AB12CD35"} },
		"digest":       func(m map[string]any) { m["app_spki_sha256"] = "sha256:" + strings.Repeat("0", 64) },
		"type":         func(m map[string]any) { m["message_type"] = "lan_disclosure_request" },
		"v":            func(m map[string]any) { m["v"] = 2 },
		"outside":      func(m map[string]any) { m["allowed_proposal_ids"] = []string{"ZZZZZZZZ"} },
		"repeated":     func(m map[string]any) { m["allowed_proposal_ids"] = []string{"AB12CD34", "AB12CD34"} },
		"epoch absent": func(m map[string]any) { m["identity_epoch"] = nil },
		"epoch short":  func(m map[string]any) { m["identity_epoch"] = "AAEC" },
		"epoch on deny": func(m map[string]any) {
			m["allowed_proposal_ids"] = []string{}
			m["identity_epoch"] = testEpoch
		},
		"extra":   func(m map[string]any) { m["note"] = "x" },
		"missing": func(m map[string]any) { delete(m, "identity_epoch") },
	}
	for name, change := range variants {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			r.relay.wait = 100 * time.Millisecond
			r.respond = func(req map[string]any) {
				body := runtimeAnswer(req, []string{"AB12CD34"})
				change(body)
				r.answer(t, body, testSecret)
			}
			if d, err := r.relay.Disclose(context.Background(), appDigest, []string{"AB12CD34"}); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("a mismatched response ended the exchange: %+v %v", d, err)
			}
		})
	}
}

// TestALateOrUnrequestedResponseAddsNothing holds that a response with no
// pending request, or one after the wait, is discarded.
func TestALateOrUnrequestedResponseAddsNothing(t *testing.T) {
	r := newRig(t)
	r.relay.wait = 20 * time.Millisecond
	requests := make(chan map[string]any, 1)
	r.respond = func(req map[string]any) { requests <- req }
	if _, err := r.relay.Disclose(context.Background(), appDigest, []string{"AB12CD34"}); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	r.answer(t, runtimeAnswer(<-requests, []string{"AB12CD34"}), testSecret)
	if n := r.relay.verifier.ReplayEntries(); n != 0 {
		t.Fatalf("a response with no pending request recorded %d replay keys", n)
	}
	r.relay.mu.Lock()
	pending := len(r.relay.pending)
	r.relay.mu.Unlock()
	if pending != 0 {
		t.Fatal("pending state outlived its request")
	}
}

// TestDisclosureEndsWithItsCaller holds that the caller's context ending
// ends the exchange with its error.
func TestDisclosureEndsWithItsCaller(t *testing.T) {
	r := newRig(t)
	ctx, cancel := context.WithCancel(context.Background())
	r.respond = func(map[string]any) { cancel() }
	if _, err := r.relay.Disclose(ctx, appDigest, []string{"AB12CD34"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want the caller's cancellation", err)
	}
}

// TestAMismatchedResponseRecordsNoReplayKey holds that a verified response
// that does not match its pending request answers nothing: it records no
// replay key, and the request goes on waiting for the matching one.
func TestAMismatchedResponseRecordsNoReplayKey(t *testing.T) {
	r := newRig(t)
	r.relay.wait = time.Second
	r.respond = func(req map[string]any) {
		wrong := runtimeAnswer(req, []string{"AB12CD34"})
		wrong["app_spki_sha256"] = "sha256:" + strings.Repeat("f", 64)
		r.answer(t, wrong, testSecret)
		if n := r.relay.verifier.ReplayEntries(); n != 0 {
			t.Errorf("a mismatched response recorded %d replay keys", n)
		}
		r.advance(time.Millisecond)
		r.answer(t, runtimeAnswer(req, []string{"AB12CD34"}), testSecret)
	}
	decision, err := r.relay.Disclose(context.Background(), appDigest, []string{"AB12CD34"})
	if err != nil || !slices.Equal(decision.Allowed, []string{"AB12CD34"}) {
		t.Fatalf("the matching response after a mismatched one: %+v %v", decision, err)
	}
	if n := r.relay.verifier.ReplayEntries(); n != 1 {
		t.Fatalf("the delivered response recorded %d replay keys, want 1", n)
	}
}

// TestAResponseAfterTheBoundIsRefused holds that nothing received extends
// the bound: a matching verified response for a request still registered
// whose wait has ended is not handed over, and records no replay key.
func TestAResponseAfterTheBoundIsRefused(t *testing.T) {
	r := newRig(t)
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	pending := &pendingDisclosure{ids: []string{"AB12CD34"}, digest: appDigest, wait: ended, ch: make(chan Decision, 1)}
	r.relay.mu.Lock()
	r.relay.pending["disclosure-late"] = pending
	r.relay.mu.Unlock()
	req := map[string]any{"device_id": "edge-01", "site_id": "site-a", "proposal_ids": []string{"AB12CD34"}, "app_spki_sha256": appDigest, "request_id": "disclosure-late"}
	r.answer(t, runtimeAnswer(req, []string{"AB12CD34"}), testSecret)
	select {
	case d := <-pending.ch:
		t.Fatalf("a response after the bound was handed over: %+v", d)
	default:
	}
	if n := r.relay.verifier.ReplayEntries(); n != 0 {
		t.Fatalf("a response after the bound recorded %d replay keys", n)
	}

	// Its deadline passed, though its timer has not yet fired, is the same:
	// the pending request itself, with a wait whose Err is still nil.
	expired := &pendingDisclosure{wait: pastDeadline{}, ch: make(chan Decision, 1)}
	r.relay.mu.Lock()
	r.relay.pending["disclosure-expired"] = expired
	r.relay.mu.Unlock()
	if r.relay.deliver("disclosure-expired", expired, Decision{}) {
		t.Fatal("a decision was handed to a request past its deadline")
	}
}

// pastDeadline is a wait whose deadline has passed before its timer fired:
// Err is still nil.
type pastDeadline struct{ context.Context }

func (pastDeadline) Deadline() (time.Time, bool) { return time.Now().Add(-time.Millisecond), true }
func (pastDeadline) Done() <-chan struct{}       { return nil }
func (pastDeadline) Err() error                  { return nil }
func (pastDeadline) Value(any) any               { return nil }

// TestASecondResponseAfterTheDecisionIsTakenAddsNothing holds that the first
// handover ends the request's pending state: a second verified response, read
// after the caller took the first decision but before its release, is not
// handed over and records no replay key.
func TestASecondResponseAfterTheDecisionIsTakenAddsNothing(t *testing.T) {
	r := newRig(t)
	p := &pendingDisclosure{ids: []string{"AB12CD34"}, digest: appDigest, wait: context.Background(), ch: make(chan Decision, 1)}
	r.relay.mu.Lock()
	r.relay.pending["disclosure-twice"] = p
	r.relay.mu.Unlock()
	req := map[string]any{"device_id": "edge-01", "site_id": "site-a", "proposal_ids": p.ids, "app_spki_sha256": appDigest, "request_id": "disclosure-twice"}
	r.answer(t, runtimeAnswer(req, p.ids), testSecret)
	<-p.ch // the caller took the first decision; its release has not run
	r.advance(time.Millisecond)
	r.answer(t, runtimeAnswer(req, []string{}), testSecret)
	select {
	case d := <-p.ch:
		t.Fatalf("a second response was handed over: %+v", d)
	default:
	}
	if n := r.relay.verifier.ReplayEntries(); n != 1 {
		t.Fatalf("replay entries %d, want only the first response's", n)
	}
}

// TestSettleTakesADecisionHandedOverBeforeIt holds the hand-off: a decision
// deliver handed over is taken by settle, never lost, and none is handed over
// once settle has released the request.
func TestSettleTakesADecisionHandedOverBeforeIt(t *testing.T) {
	r := newRig(t)
	pending := &pendingDisclosure{wait: context.Background(), ch: make(chan Decision, 1)}
	r.relay.mu.Lock()
	r.relay.pending["disclosure-1"] = pending
	r.relay.mu.Unlock()
	want := Decision{Allowed: []string{"AB12CD34"}, IdentityEpoch: testEpoch}
	if !r.relay.deliver("disclosure-1", pending, want) {
		t.Fatal("deliver refused a pending request")
	}
	got, ok := r.relay.settle("disclosure-1", pending.ch)
	if !ok || !slices.Equal(got.Allowed, want.Allowed) {
		t.Fatalf("settle lost the decision: %+v %v", got, ok)
	}
	if r.relay.deliver("disclosure-1", pending, want) {
		t.Fatal("a decision was handed over after settle released the request")
	}
}

// TestAnUnusableSigningClockIsAFault holds that a disclosure the gateway
// cannot sign, here at its signing clock's ceiling, is its own fault, and
// nothing is published.
func TestAnUnusableSigningClockIsAFault(t *testing.T) {
	r := newRig(t)
	r.mu.Lock()
	r.now = time.UnixMilli(mqttauth.SigningCeiling)
	r.mu.Unlock()
	if _, err := r.relay.Disclose(context.Background(), appDigest, []string{"AB12CD34"}); !errors.Is(err, ErrFault) {
		t.Fatalf("got %v, want ErrFault", err)
	}
	if n := len(r.published()); n != 0 {
		t.Fatalf("published %d", n)
	}
}
