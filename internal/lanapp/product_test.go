// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanapp

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/cloudhop"
	"github.com/ori-platform/ori-gateway/internal/lanpair"
	"github.com/ori-platform/ori-gateway/internal/site"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// corpusGrant is the admission corpus's fixture grant, whose redemption the
// product-session cases hold by default.
type corpusGrant struct {
	AppSPKISHA256 string `json:"app_spki_sha256"`
	CustomerID    string `json:"customer_id"`
	Role          string `json:"role"`
	IssuedAtMS    int64  `json:"issued_at_ms"`
}

func readCorpusGrant(t *testing.T) corpusGrant {
	t.Helper()
	raw, err := specvectors.Read(admissionCorpus)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Fixtures struct {
			Grant corpusGrant `json:"grant"`
		} `json:"fixtures"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Fixtures.Grant
}

// redemptionFor is a redemption of the gateway's own identities, as a
// committed pairing writes it.
func redemptionFor(s *Server, customerID, role string, issuedAtMS int64) lanpair.Redemption {
	return lanpair.Redemption{
		CustomerID: customerID, Role: role, IssuedAtMS: issuedAtMS,
		SiteID: s.opts.SiteID, GatewayID: s.opts.GatewayID, DeviceID: s.opts.DeviceID,
		GatewaySPKISHA256: s.opts.Identity.SPKISHA256,
	}
}

func holdRedemption(t *testing.T, store *lanpair.Store, key string, r lanpair.Redemption) {
	t.Helper()
	store.Lock()
	defer store.Unlock()
	if err := store.Redeem("grant-"+key, lanpair.Record{Redeemed: true, ExpiresAtMS: 1}, key, r, 0); err != nil {
		t.Fatal(err)
	}
}

// TestProductSessionCorpus runs every product-session case of the admission
// corpus through the gateway's seven steps, each in the checker's context:
// the session context of TestSessionCorpus, the fixture grant's redemption of
// its key, and a complete answer with no entries, each as the case replaces
// it.
func TestProductSessionCorpus(t *testing.T) {
	corpus := readAdmission(t)
	grant := readCorpusGrant(t)
	appKey, err := base64.StdEncoding.DecodeString(corpus.PublicKeys["app"])
	if err != nil || len(appKey) != ed25519.PublicKeySize {
		t.Fatal("the corpus app key is not an Ed25519 key")
	}
	if corpus.Fixtures.ProductSessionProof.text(t, "app_spki_sha256") != grant.AppSPKISHA256 {
		t.Fatal("the corpus product proof does not name the fixture grant's key")
	}
	if len(corpus.ProductSessionCases) == 0 {
		t.Fatal("no product session cases")
	}
	for _, c := range corpus.ProductSessionCases {
		t.Run(c.Name, func(t *testing.T) {
			ctx := map[string]any{
				"challenge": "MDEyMzQ1Njc4OTo7PD0+Pw==", "age_ms": 100.0, "used": false, "restarted": false,
				"redemptions":          map[string]any{grant.AppSPKISHA256: true},
				"revocations":          []any{},
				"revocations_complete": true,
			}
			maps.Copy(ctx, c.Context)
			raw, _ := hex.DecodeString(strings.TrimPrefix(grant.AppSPKISHA256, "sha256:"))
			var presenter [sha256.Size]byte
			copy(presenter[:], raw)

			start := time.Unix(1_787_000_000, 0)
			now := start
			store := lanpair.NewStore(&memoryBacking{})
			s, err := newServer(Options{
				ListenAddr: "127.0.0.1:0", SiteID: "site-a", DeviceID: "edge-01", GatewayID: "gateway-a",
				Identity: testIdentity(t), Now: func() time.Time { return now }, Pairing: store,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, held := ctx["redemptions"].(map[string]any)[grant.AppSPKISHA256]; held {
				holdRedemption(t, store, grant.AppSPKISHA256, redemptionFor(s, grant.CustomerID, grant.Role, grant.IssuedAtMS))
			}
			var entries []cloudhop.Revocation
			for _, e := range ctx["revocations"].([]any) {
				entry := e.(map[string]any)
				entries = append(entries, cloudhop.Revocation{CustomerID: entry["customer_id"].(string), IssuedBeforeMS: int64(entry["issued_before_ms"].(float64))})
			}
			if err := store.ApplyAnswer(entries, ctx["revocations_complete"].(bool)); err != nil {
				t.Fatal(err)
			}
			if ctx["restarted"] != true {
				if !s.challenges.issue(ctx["challenge"].(string), presenter, start) {
					t.Fatal("issue")
				}
				if ctx["used"] == true {
					s.challenges.byValue[ctx["challenge"].(string)].used = true
				}
			}
			now = start.Add(time.Duration(ctx["age_ms"].(float64)) * time.Millisecond)
			proof := c.Proof
			if proof == nil {
				proof = corpus.Fixtures.ProductSessionProof
			}
			got := outcomeName(s.admitProduct(sessionBody(t, proof), presenter, appKey, now))
			if got == "accept" {
				got = "session"
			}
			if got != c.Expect {
				t.Fatalf("got %s, want %s", got, c.Expect)
			}
		})
	}
}

// productServer is a TLS server over backing whose store holds a complete
// answer with entries.
func productServer(t *testing.T, signer grantSigner, nowMS int64, backing lanpair.Backing, entries ...cloudhop.Revocation) running {
	t.Helper()
	return pairingServer(t, signer, nowMS, completeOn(t, backing, entries...))
}

// reopenSession runs the local challenge and presents a product-session
// proof, returning the answer.
func (a appClient) reopenSession(t *testing.T, r running) (int, map[string]any) {
	t.Helper()
	_, _, challenge := a.do(t, r, http.MethodGet, PathProposalChallenge, nil)
	status, _, body := a.do(t, r, http.MethodPost, PathProductSession,
		a.proveUnder(t, productProofDomain, "site-a", "edge-01", challenge["challenge"].(string)))
	return status, body
}

// TestAPairedKeyReopensAfterARestart: a key paired before a restart reopens a
// product session after it with no grant, backend contact or trusted time,
// and the session reads site health; a key never paired does not.
func TestAPairedKeyReopensAfterARestart(t *testing.T) {
	signer := newGrantSigner(t)
	const nowMS = 1_787_000_000_000
	backing := &memoryBacking{}
	identity := testIdentity(t)
	before := startServer(t, Options{
		Identity: identity, GatewayID: "gateway-a", PairingGrantKey: signer.anchor,
		Clock: &fixedClock{ms: nowMS, trusted: true}, Pairing: completeOn(t, backing),
	})
	app := newApp(t, before, nil)
	grant := signer.grant(t, "grant-1", "customer-a", app.digest(), before.pin, nowMS, nil)
	if status, _, body := app.do(t, before, http.MethodPost, PathPair, pairBodyFor(grant, testCode)); status != http.StatusOK {
		t.Fatalf("pairing: %d %v", status, body)
	}
	before.stop()

	// The restarted gateway has no qualified clock and no answer of its
	// run: only the held answer and redemption.
	after := startServer(t, Options{
		Identity: identity, GatewayID: "gateway-a", Pairing: lanpair.NewStore(backing),
		SiteHealth: func() ([]site.DeviceHealth, bool) { return nil, true },
	})
	status, body := app.reopenSession(t, after)
	if status != http.StatusOK || body["expires_in_ms"] != float64(SessionLifetime.Milliseconds()) || len(body) != 2 {
		t.Fatalf("reopening: %d %v", status, body)
	}
	if got := app.read(t, after, PathSiteHealth, body["session_id"].(string)); got != http.StatusOK {
		t.Fatalf("the reopened session reads site health: %d", got)
	}
	stranger := newApp(t, after, nil)
	if status, body := stranger.reopenSession(t, after); status != http.StatusUnauthorized || body["refusal"] != ReasonUnauthenticated {
		t.Fatalf("a key never paired: %d %v", status, body)
	}
	// A product-session proof never opens a proposal session.
	_, _, challenge := app.do(t, after, http.MethodGet, PathProposalChallenge, nil)
	if status, _, body := app.do(t, after, http.MethodPost, PathProposalSession,
		app.proveUnder(t, productProofDomain, "site-a", "edge-01", challenge["challenge"].(string))); status != http.StatusUnauthorized || body["refusal"] != ReasonUnauthenticated {
		t.Fatalf("a product proof at the proposal endpoint: %d %v", status, body)
	}
}

// TestAChallengeIsUsedOnceAcrossBothSessions: a challenge presented at one
// session endpoint, a failed presentation included, opens nothing at the
// other.
func TestAChallengeIsUsedOnceAcrossBothSessions(t *testing.T) {
	signer := newGrantSigner(t)
	const nowMS = 1_787_000_000_000
	backing := &memoryBacking{}
	r := productServer(t, signer, nowMS, backing)
	app := newApp(t, r, nil)
	holdRedemption(t, r.server.opts.Pairing, app.digest(), redemptionFor(r.server, "customer-a", "owner", nowMS))

	_, _, challenge := app.do(t, r, http.MethodGet, PathProposalChallenge, nil)
	value := challenge["challenge"].(string)
	if status, _, _ := app.do(t, r, http.MethodPost, PathProposalSession, app.prove(t, "site-a", "edge-01", value)); status != http.StatusOK {
		t.Fatalf("proposal session: %d", status)
	}
	if status, _, body := app.do(t, r, http.MethodPost, PathProductSession,
		app.proveUnder(t, productProofDomain, "site-a", "edge-01", value)); status != http.StatusConflict || body["refusal"] != ReasonNonceReused {
		t.Fatalf("the same challenge at the product endpoint: %d %v", status, body)
	}

	_, _, challenge = app.do(t, r, http.MethodGet, PathProposalChallenge, nil)
	value = challenge["challenge"].(string)
	if status, _, _ := app.do(t, r, http.MethodPost, PathProductSession,
		app.proveUnder(t, sessionProofDomain, "site-a", "edge-01", value)); status != http.StatusUnauthorized {
		t.Fatalf("a proposal proof at the product endpoint: %d", status)
	}
	if status, _, body := app.do(t, r, http.MethodPost, PathProposalSession, app.prove(t, "site-a", "edge-01", value)); status != http.StatusConflict || body["refusal"] != ReasonNonceReused {
		t.Fatalf("a challenge a failed product presentation used: %d %v", status, body)
	}
}

// TestAReopenedSessionFollowsRevocation: a complete set covering the
// redemption refuses a reopening and destroys the session it opened, and
// keeps refusing under a later answer without the entry; an incomplete
// answer refuses every reopening; a redemption under another gateway identity
// binds nothing.
func TestAReopenedSessionFollowsRevocation(t *testing.T) {
	signer := newGrantSigner(t)
	const nowMS = 1_787_000_000_000
	r := productServer(t, signer, nowMS, &memoryBacking{})
	store := r.server.opts.Pairing
	app := newApp(t, r, nil)
	holdRedemption(t, store, app.digest(), redemptionFor(r.server, "customer-a", "owner", nowMS))

	status, body := app.reopenSession(t, r)
	if status != http.StatusOK {
		t.Fatalf("reopening: %d %v", status, body)
	}
	session := body["session_id"].(string)
	if err := store.ApplyAnswer(nil, false); err != nil {
		t.Fatal(err)
	}
	r.server.DestroyRevokedSessions()
	if got := app.read(t, r, PathSiteHealth, session); got != http.StatusUnauthorized {
		t.Fatalf("a session under an incomplete answer reads %d", got)
	}
	if status, body := app.reopenSession(t, r); status != http.StatusForbidden || body["refusal"] != ReasonRevoked {
		t.Fatalf("an incomplete answer: %d %v", status, body)
	}
	if err := store.ApplyAnswer(nil, true); err != nil {
		t.Fatal(err)
	}
	if status, _ := app.reopenSession(t, r); status != http.StatusOK {
		t.Fatalf("a complete answer again: %d", status)
	}
	if err := store.ApplyAnswer([]cloudhop.Revocation{{CustomerID: "customer-a", IssuedBeforeMS: nowMS + 1}}, true); err != nil {
		t.Fatal(err)
	}
	if err := store.ApplyAnswer(nil, true); err != nil {
		t.Fatal(err)
	}
	if status, body := app.reopenSession(t, r); status != http.StatusForbidden || body["refusal"] != ReasonRevoked {
		t.Fatalf("an ended redemption under a later answer: %d %v", status, body)
	}

	moved := newApp(t, r, nil)
	other := redemptionFor(r.server, "customer-b", "owner", nowMS)
	other.GatewaySPKISHA256 = "sha256:" + strings.Repeat("0", 64)
	holdRedemption(t, store, moved.digest(), other)
	if status, body := moved.reopenSession(t, r); status != http.StatusUnauthorized || body["refusal"] != ReasonUnauthenticated {
		t.Fatalf("a redemption under another gateway key: %d %v", status, body)
	}
}

// TestAnUnavailableStoreReopensNothing: with no store, or one that cannot be
// read, a reopening that passes the proof answers a bare 503.
func TestAnUnavailableStoreReopensNothing(t *testing.T) {
	for name, store := range map[string]*lanpair.Store{
		"none":       nil,
		"unreadable": lanpair.NewStore(&memoryBacking{data: []byte("{")}),
	} {
		t.Run(name, func(t *testing.T) {
			r := startServer(t, Options{GatewayID: "gateway-a", Pairing: store})
			app := newApp(t, r, nil)
			if status, body := app.reopenSession(t, r); status != http.StatusServiceUnavailable || body != nil {
				t.Fatalf("%d %v", status, body)
			}
		})
	}
}

// TestARedemptionBindsOnlyItsGrantsIdentities: a redemption whose site,
// gateway, device or gateway key is not the gateway's binds nothing.
func TestARedemptionBindsOnlyItsGrantsIdentities(t *testing.T) {
	signer := newGrantSigner(t)
	const nowMS = 1_787_000_000_000
	r := productServer(t, signer, nowMS, &memoryBacking{})
	for name, change := range map[string]func(*lanpair.Redemption){
		"site":        func(x *lanpair.Redemption) { x.SiteID = "site-b" },
		"gateway":     func(x *lanpair.Redemption) { x.GatewayID = "gateway-b" },
		"device":      func(x *lanpair.Redemption) { x.DeviceID = "edge-02" },
		"gateway key": func(x *lanpair.Redemption) { x.GatewaySPKISHA256 = "sha256:" + strings.Repeat("0", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			app := newApp(t, r, nil)
			held := redemptionFor(r.server, "customer-a", "owner", nowMS)
			change(&held)
			holdRedemption(t, r.server.opts.Pairing, app.digest(), held)
			if status, body := app.reopenSession(t, r); status != http.StatusUnauthorized || body["refusal"] != ReasonUnauthenticated {
				t.Fatalf("%d %v", status, body)
			}
		})
	}
}

// armedRandom starts apply at the first 32-byte read, the session
// identifier, drawn after step 7 and before the session opens, and gives it
// up to raceWait to finish before the reopening goes on: an answer that can
// apply there does, and one that waits for the store's lock does not.
type armedRandom struct {
	apply func()
	done  chan struct{}
}

const raceWait = 200 * time.Millisecond

func (a *armedRandom) Read(p []byte) (int, error) {
	if len(p) == 32 && a.apply != nil {
		apply := a.apply
		a.apply = nil
		go func() {
			defer close(a.done)
			apply()
		}()
		select {
		case <-a.done:
		case <-time.After(raceWait):
		}
	}
	for i := range p {
		p[i] = byte(i)
	}
	return len(p), nil
}

// TestAnswersRacingAReopeningEndIt: answers that arrive after step 7 passes
// and before the session opens wait for it. A complete answer covering the
// redemption, then one without the entry, each followed by the destruction
// the hop runs, leave no session open and the redemption ended, so the key
// reopens nothing.
func TestAnswersRacingAReopeningEndIt(t *testing.T) {
	corpus := readAdmission(t)
	grant := readCorpusGrant(t)
	appKey, _ := base64.StdEncoding.DecodeString(corpus.PublicKeys["app"])
	raw, _ := hex.DecodeString(strings.TrimPrefix(grant.AppSPKISHA256, "sha256:"))
	var presenter [sha256.Size]byte
	copy(presenter[:], raw)
	now := time.Unix(1_787_000_000, 0)
	store := completeOn(t, &memoryBacking{})
	random := &armedRandom{done: make(chan struct{})}
	s, err := newServer(Options{
		ListenAddr: "127.0.0.1:0", SiteID: "site-a", DeviceID: "edge-01", GatewayID: "gateway-a",
		Identity: testIdentity(t), Now: func() time.Time { return now }, Pairing: store, Random: random,
	})
	if err != nil {
		t.Fatal(err)
	}
	holdRedemption(t, store, grant.AppSPKISHA256, redemptionFor(s, grant.CustomerID, grant.Role, grant.IssuedAtMS))
	random.apply = func() {
		for _, entries := range [][]cloudhop.Revocation{{{CustomerID: grant.CustomerID, IssuedBeforeMS: grant.IssuedAtMS + 1}}, nil} {
			if err := store.ApplyAnswer(entries, true); err != nil {
				t.Error(err)
			}
			s.DestroyRevokedSessions()
		}
	}
	for _, challenge := range []string{"MDEyMzQ1Njc4OTo7PD0+Pw==", "AAECAwQFBgcICQoLDA0ODw=="} {
		if !s.challenges.issue(challenge, presenter, now) {
			t.Fatal("issue")
		}
	}
	// The answers wait for the reopening, which opens its session; were they
	// applied first, the reopening would open a session from an ended
	// redemption that neither answer destroys.
	got := outcomeName(s.admitProduct(sessionBody(t, corpus.Fixtures.ProductSessionProof), presenter, appKey, now))
	if got != "accept" {
		t.Fatalf("got %s", got)
	}
	select {
	case <-random.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the answers never applied")
	}
	if s.sessions.live(now) != 0 || s.sessions.reserved != 0 {
		t.Fatalf("%d live, %d reserved after the answers", s.sessions.live(now), s.sessions.reserved)
	}
	store.Lock()
	held, _, _ := store.Redemption(grant.AppSPKISHA256)
	store.Unlock()
	if !held.Ended {
		t.Fatal("the covered redemption was not ended")
	}
	if got := outcomeName(s.reopen(presenter, now)); got != ReasonRevoked {
		t.Fatalf("an ended redemption reopened: %s", got)
	}
}

// TestNoRedemptionIsJudgedBeforeTheAnswer: a key no redemption binds, while
// no complete answer is held, is refused at step 6 (unauthenticated), not 7.
func TestNoRedemptionIsJudgedBeforeTheAnswer(t *testing.T) {
	signer := newGrantSigner(t)
	const nowMS = 1_787_000_000_000
	r := pairingServer(t, signer, nowMS, lanpair.NewStore(&memoryBacking{}))
	app := newApp(t, r, nil)
	if status, body := app.reopenSession(t, r); status != http.StatusUnauthorized || body["refusal"] != ReasonUnauthenticated {
		t.Fatalf("%d %v", status, body)
	}
	holdRedemption(t, r.server.opts.Pairing, app.digest(), redemptionFor(r.server, "customer-a", "owner", nowMS))
	if status, body := app.reopenSession(t, r); status != http.StatusForbidden || body["refusal"] != ReasonRevoked {
		t.Fatalf("a held redemption with no answer: %d %v", status, body)
	}
}

// TestAHeldAnswerAdmitsNoPairingAfterARestart: an answer that survived a
// restart reopens product sessions but admits no pairing until an answer is
// stored in the new run (lan-app-api/v1's pairing rule, kept by v2).
func TestAHeldAnswerAdmitsNoPairingAfterARestart(t *testing.T) {
	signer := newGrantSigner(t)
	const nowMS = 1_787_000_000_000
	digest := sha256.Sum256([]byte("app"))
	backing := &memoryBacking{}
	completeOn(t, backing)
	restarted := lanpair.NewStore(backing)
	s := pairingAt(t, signer, nowMS, restarted)
	body := pairBodyFor(signer.grant(t, "grant-1", "customer-a", "sha256:"+hex.EncodeToString(digest[:]), s.opts.Identity.SPKISHA256, nowMS, nil), testCode)
	if got := outcomeName(s.admitPairing(context.Background(), body, digest)); got != ReasonRevoked {
		t.Fatalf("before an answer in this run: %s", got)
	}
	if err := restarted.ApplyAnswer(nil, true); err != nil {
		t.Fatal(err)
	}
	if got := outcomeName(s.admitPairing(context.Background(), body, digest)); got != "accept" {
		t.Fatalf("after an answer in this run: %s", got)
	}
}
