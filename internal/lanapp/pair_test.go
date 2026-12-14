// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanapp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"

	"github.com/ori-platform/ori-gateway/internal/cloudhop"
	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/lanpair"
	"github.com/ori-platform/ori-gateway/internal/posture"
	"github.com/ori-platform/ori-gateway/internal/site"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// memoryBacking is a pairing store's file in memory; failWrites makes every
// write fail, as an unavailable durable store does.
type memoryBacking struct {
	mu         sync.Mutex
	data       []byte
	failWrites bool
	writes     int
	// onWrite, when set, runs before each write is taken.
	onWrite func()
}

func (m *memoryBacking) Read() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.data, nil
}

func (m *memoryBacking) Write(data []byte) error {
	if m.onWrite != nil {
		m.onWrite()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failWrites {
		return errors.New("write refused")
	}
	m.data = append([]byte(nil), data...)
	m.writes++
	return nil
}

// fixedClock is qualified time at ms, or none.
type fixedClock struct {
	ms      int64
	trusted bool
}

func (c *fixedClock) Now(context.Context) (int64, string, error) {
	if !c.trusted {
		return 0, "", lanpair.ErrNoTrustedTime
	}
	return c.ms, "sha256:" + strings.Repeat("0", 64), nil
}

type pairingCorpus struct {
	PublicKeys map[string]string `json:"public_keys"`
	Fixtures   struct {
		Grant json.RawMessage `json:"grant"`
	} `json:"fixtures"`
	Context map[string]any `json:"pairing_context"`
	Cases   []struct {
		Name          string          `json:"name"`
		Expect        string          `json:"expect"`
		Context       map[string]any  `json:"context"`
		Grant         json.RawMessage `json:"grant"`
		TimeAssertion json.RawMessage `json:"time_assertion"`
	} `json:"pairing_cases"`
}

func readPairingCorpus(t *testing.T) pairingCorpus {
	t.Helper()
	raw, err := specvectors.Read(admissionCorpus)
	if err != nil {
		t.Fatalf("the lan-app-api admission vectors are required: %v", err)
	}
	var corpus pairingCorpus
	if err := json.Unmarshal(raw, &corpus); err != nil || len(corpus.Cases) == 0 {
		t.Fatalf("pairing_cases: %v", err)
	}
	return corpus
}

func corpusAnchor(t *testing.T, corpus pairingCorpus, name, keyID string) *config.LanAppAnchor {
	t.Helper()
	public, err := base64.StdEncoding.DecodeString(corpus.PublicKeys[name])
	if err != nil || len(public) != ed25519.PublicKeySize {
		t.Fatalf("the corpus %s key: %v", name, err)
	}
	var key posture.Key
	copy(key[:], public)
	return &config.LanAppAnchor{KeyID: keyID, PublicKey: key}
}

func digestBytes(t *testing.T, text string) [sha256.Size]byte {
	t.Helper()
	raw, err := hex.DecodeString(strings.TrimPrefix(text, "sha256:"))
	if err != nil || len(raw) != sha256.Size {
		t.Fatalf("digest %q", text)
	}
	var out [sha256.Size]byte
	copy(out[:], raw)
	return out
}

// pairBodyFor is the HTTP body pairing a grant's exact bytes with code.
func pairBodyFor(grant []byte, code string) []byte {
	body, _ := json.Marshal(map[string]string{"grant_b64": base64.StdEncoding.EncodeToString(grant), "code": code})
	return body
}

// outcomeName names an admission outcome as the corpus does; a fault of the
// gateway's own store is the corpus's storage_unavailable, which the HTTP
// surface answers with a bare 503.
func outcomeName(o pairOutcome) string {
	switch {
	case o.unavailable:
		return "storage_unavailable"
	case o.bounded:
		return "bounded"
	case o.reason != "":
		return o.reason
	}
	return "accept"
}

// pairingCasePin records a pairing case the gateway does not meet: its
// missing requirement, the issue that owns it, and the exact deviation.
type pairingCasePin struct {
	Requirement string
	Issue       string
	Observed    string
}

// pairingCasePins are the pairing cases the gateway does not meet, by name.
// A malformed time assertion reaches the gateway over the cloud hop, never in
// the app's request, so pairing answers no_trusted_time where the case expects
// malformed.
var pairingCasePins = map[string]pairingCasePin{
	"malformed_time_assertion": {Requirement: "missing_requirement:pairing-time-assertion-verdict", Issue: "https://github.com/ori-platform/ori-gateway/issues/307", Observed: "no_trusted_time, want malformed"},
}

// TestPairingCorpus runs every pairing case of the admission corpus through
// the gateway's admission order, each in its context: the gateway's
// identities, the presented client key and code, qualified time, the grant's
// durable records, the revocation set and whether the store can write.
//
// The two time-assertion cases judge the document qualified time rests on.
// It never arrives in a pairing request: the gateway asks the backend for it
// over the cloud hop. So VerifyTimeAssertion must refuse the document, and the
// pairing then runs on a clock whose only assertion is that document. A case
// the gateway does not meet is pinned in pairingCasePins.
func TestPairingCorpus(t *testing.T) {
	corpus := readPairingCorpus(t)
	grantAnchor := corpusAnchor(t, corpus, "grant", "test-grant-key")
	timeAnchor := corpusAnchor(t, corpus, "time", "test-time-key")
	var fixture lanpair.Grant
	if g, err := lanpair.VerifyGrant(corpus.Fixtures.Grant, grantAnchor); err != nil {
		t.Fatalf("the corpus grant does not verify: %v", err)
	} else {
		fixture = g
	}
	ran := map[string]bool{}
	for _, c := range corpus.Cases {
		ran[c.Name] = true
		t.Run(c.Name, func(t *testing.T) {
			ctx := maps.Clone(corpus.Context)
			maps.Copy(ctx, c.Context)
			now := time.Unix(1_787_000_000, 0)
			identity := testIdentity(t)
			identity.SPKISHA256 = ctx["gateway_spki_sha256"].(string)
			backing := &memoryBacking{}
			store := lanpair.NewStore(backing)
			revocations := &lanpair.Revocations{}
			var entries []cloudhop.Revocation
			for _, e := range ctx["revocations"].([]any) {
				entry := e.(map[string]any)
				entries = append(entries, cloudhop.Revocation{CustomerID: entry["customer_id"].(string), IssuedBeforeMS: int64(entry["issued_before_ms"].(float64))})
			}
			revocations.Apply(entries, ctx["revocations_complete"].(bool))
			nowMS := int64(ctx["now_ms"].(float64))
			var clock TrustedClock = &fixedClock{ms: nowMS, trusted: ctx["trusted_time"].(bool)}
			if c.TimeAssertion != nil {
				if _, err := lanpair.VerifyTimeAssertion(c.TimeAssertion, timeAnchor, "site-a", "gateway-a", "ABEiM0RVZneImaq7zN3u/w=="); err == nil {
					t.Fatal("the corpus's refused time assertion verifies")
				}
				document := c.TimeAssertion
				clock = lanpair.NewClock(timeAnchor, "site-a", "gateway-a", func(context.Context, string) ([]byte, error) { return document, nil })
			}
			s, err := New(Options{
				ListenAddr: "127.0.0.1:0", SiteID: ctx["site_id"].(string), DeviceID: ctx["device_id"].(string),
				GatewayID: ctx["gateway_id"].(string), Identity: identity, Now: func() time.Time { return now },
				PairingGrantKey: grantAnchor, Clock: clock, Pairing: store, Revoked: revocations.Revoked,
			})
			if err != nil {
				t.Fatal(err)
			}
			attempts := int(ctx["wrong_attempts"].(float64))
			if redeemed := ctx["redeemed"].(bool); attempts > 0 || redeemed {
				store.Lock()
				err := store.Put(fixture.GrantID, lanpair.Record{WrongCodes: attempts, Redeemed: redeemed, ExpiresAtMS: fixture.ExpiresAtMS}, nowMS)
				store.Unlock()
				if err != nil {
					t.Fatal(err)
				}
			}
			backing.failWrites = !ctx["storage_ok"].(bool)
			grant := corpus.Fixtures.Grant
			if c.Grant != nil {
				grant = c.Grant
			}
			got := outcomeName(s.admitPairing(context.Background(), pairBodyFor(grant, ctx["code"].(string)), digestBytes(t, ctx["app_spki_sha256"].(string))))
			if pin, ok := pairingCasePins[c.Name]; ok {
				if observed := got + ", want " + c.Expect; observed != pin.Observed {
					t.Fatalf("pinned under %s: observed %q, pinned %q (a case that now conforms fails until its pin is removed)", pin.Requirement, observed, pin.Observed)
				}
				return
			}
			if got != c.Expect {
				t.Fatalf("got %s, want %s", got, c.Expect)
			}
		})
	}
	for name := range pairingCasePins {
		if !ran[name] {
			t.Errorf("pin %s names no case of the corpus", name)
		}
	}
}

// grantSigner issues grants under a test key, for a gateway and app of the
// test's own.
type grantSigner struct {
	key    ed25519.PrivateKey
	anchor *config.LanAppAnchor
}

func newGrantSigner(t *testing.T) grantSigner {
	t.Helper()
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	var key posture.Key
	copy(key[:], public)
	return grantSigner{key: private, anchor: &config.LanAppAnchor{KeyID: "grant-key", PublicKey: key}}
}

const testCode = "ABCDEFGHJKMN"

// grant issues a grant for the app at the gateway pin, valid from nowMS for
// ten minutes, after applying change to its fields.
func (g grantSigner) grant(t *testing.T, grantID, customerID, appDigest, gatewayPin string, nowMS int64, change func(map[string]any)) []byte {
	t.Helper()
	code := sha256.Sum256([]byte("ori.lan.code.v1\x00" + grantID + "\x00" + testCode))
	fields := map[string]any{
		"v": json.Number("1"), "grant_id": grantID, "tenant_id": "tenant-a", "site_id": "site-a",
		"gateway_id": "gateway-a", "device_id": "edge-01", "customer_id": customerID, "role": "owner",
		"app_spki_sha256": appDigest, "gateway_spki_sha256": gatewayPin,
		"code_sha256":  "sha256:" + hex.EncodeToString(code[:]),
		"issued_at_ms": json.Number(itoa(nowMS)), "not_before_ms": json.Number(itoa(nowMS)),
		"expires_at_ms": json.Number(itoa(nowMS + lanpair.MaxGrantValidityMS)), "signing_key_id": "grant-key",
	}
	if change != nil {
		change(fields)
	}
	canonical, err := canonicaljson.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	fields["signature"] = base64.StdEncoding.EncodeToString(ed25519.Sign(g.key, append([]byte("ori.lan.pairing-grant.v1\x00"), canonical...)))
	out, err := canonicaljson.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// pairingServer is a TLS server that admits pairing at nowMS.
func pairingServer(t *testing.T, signer grantSigner, nowMS int64, backing lanpair.Backing, revocations *lanpair.Revocations) running {
	t.Helper()
	return startServer(t, Options{
		GatewayID: "gateway-a", PairingGrantKey: signer.anchor, Clock: &fixedClock{ms: nowMS, trusted: true},
		Pairing: lanpair.NewStore(backing), Revoked: revocations.Revoked,
		SiteHealth: func() ([]site.DeviceHealth, bool) { return nil, true },
	})
}

func complete(entries ...cloudhop.Revocation) *lanpair.Revocations {
	r := &lanpair.Revocations{}
	r.Apply(entries, true)
	return r
}

// TestPairingOverTLS: a pairing opens a product session that reads site
// health; the grant is then redeemed, and a second presentation is refused.
func TestPairingOverTLS(t *testing.T) {
	signer := newGrantSigner(t)
	const nowMS = 1_787_000_000_000
	backing := &memoryBacking{}
	r := pairingServer(t, signer, nowMS, backing, complete())
	app := newApp(t, r, nil)
	grant := signer.grant(t, "grant-1", "customer-a", app.digest(), r.pin, nowMS, nil)

	status, header, body := app.do(t, r, http.MethodPost, PathPair, pairBodyFor(grant, testCode))
	if status != http.StatusOK || header.Get("Content-Type") != "application/json" || header.Get("Cache-Control") != "no-store" {
		t.Fatalf("pair: %d %v", status, body)
	}
	if len(body) != 2 || body["expires_in_ms"] != float64(SessionLifetime.Milliseconds()) {
		t.Fatalf("pair body %v", body)
	}
	if id, err := base64.StdEncoding.DecodeString(body["session_id"].(string)); err != nil || len(id) != 32 {
		t.Fatalf("session_id %v", body["session_id"])
	}
	if status := app.read(t, r, PathSiteHealth, body["session_id"].(string)); status != http.StatusOK {
		t.Fatalf("site health under the product session: %d", status)
	}
	if status, _, body := app.do(t, r, http.MethodPost, PathPair, pairBodyFor(grant, testCode)); status != http.StatusForbidden || body["refusal"] != ReasonAlreadyRedeemed {
		t.Fatalf("second presentation: %d %v", status, body)
	}
	// Another key presenting the grant is refused before its records are read.
	other := newApp(t, r, nil)
	if status, _, body := other.do(t, r, http.MethodPost, PathPair, pairBodyFor(grant, testCode)); status != http.StatusForbidden || body["refusal"] != ReasonWrongApplicationKey {
		t.Fatalf("another key: %d %v", status, body)
	}
}

// read is a GET under the session, answered with its status.
func (a appClient) read(t *testing.T, r running, path, session string) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, "https://"+r.addr+path, nil)
	req.Header.Set("Authorization", "Bearer "+session)
	resp, err := a.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// TestRevocationDestroysProductSessions: a revocation applied after pairing
// destroys the revoked customer's product session and no other, an
// incomplete set destroys every product session, and a proposal session
// survives both.
func TestRevocationDestroysProductSessions(t *testing.T) {
	signer := newGrantSigner(t)
	const nowMS = 1_787_000_000_000
	revocations := complete()
	r := pairingServer(t, signer, nowMS, &memoryBacking{}, revocations)
	appA, appB := newApp(t, r, nil), newApp(t, r, nil)
	pair := func(app appClient, grantID, customer string) string {
		_, _, body := app.do(t, r, http.MethodPost, PathPair, pairBodyFor(signer.grant(t, grantID, customer, app.digest(), r.pin, nowMS, nil), testCode))
		id, ok := body["session_id"].(string)
		if !ok {
			t.Fatalf("pair %s: %v", grantID, body)
		}
		return id
	}
	sessionA, sessionB := pair(appA, "grant-a", "customer-a"), pair(appB, "grant-b", "customer-b")
	_, _, ch := appA.do(t, r, http.MethodGet, PathProposalChallenge, nil)
	_, _, proposal := appA.do(t, r, http.MethodPost, PathProposalSession, appA.prove(t, "site-a", "edge-01", ch["challenge"].(string)))
	if _, ok := proposal["session_id"].(string); !ok {
		t.Fatalf("proposal session: %v", proposal)
	}

	revocations.Apply([]cloudhop.Revocation{{CustomerID: "customer-a", IssuedBeforeMS: nowMS + 1}}, true)
	r.server.DestroyRevokedSessions()
	if status := appA.read(t, r, PathSiteHealth, sessionA); status != http.StatusUnauthorized {
		t.Fatalf("the revoked customer's session reads %d", status)
	}
	if status := appB.read(t, r, PathSiteHealth, sessionB); status != http.StatusOK {
		t.Fatalf("another customer's session reads %d", status)
	}
	revocations.Apply(nil, false)
	r.server.DestroyRevokedSessions()
	if status := appB.read(t, r, PathSiteHealth, sessionB); status != http.StatusUnauthorized {
		t.Fatalf("an incomplete set left a product session: %d", status)
	}
	if r.server.sessions.live(time.Now()) != 1 {
		t.Fatalf("the proposal session did not survive: %d live", r.server.sessions.live(time.Now()))
	}
}

// TestARevocationAppliedDuringPairingIsNotEscaped: openProduct reads the
// revocation set itself, under the sessions' lock, so a set applied after
// admission's own check revokes the grant before its session opens.
func TestARevocationAppliedDuringPairingIsNotEscaped(t *testing.T) {
	now := time.Unix(1_787_000_000, 0)
	s := testServer(t, &now)
	revoked := func(string, int64) bool { return true } // applied since admission's check
	if !s.sessions.reserve(now) {
		t.Fatal("reserve")
	}
	if s.sessions.openProduct([]byte("id"), "site-a", [sha256.Size]byte{}, now, productGrant{customerID: "c"}, revoked) || s.sessions.live(now) != 0 {
		t.Fatalf("openProduct opened a revoked grant's session: %d live", s.sessions.live(now))
	}
	if s.sessions.reserved != 0 {
		t.Fatalf("the refused session kept its slot: %d reserved", s.sessions.reserved)
	}
}

// TestWrongCodesBurnTheGrantDurably: five wrong codes burn a grant, and the
// count survives a restart, read from the same file; a correct code after the
// burn is refused code_attempts_exhausted. A failed count write refuses the
// attempt with a bare 503.
func TestWrongCodesBurnTheGrantDurably(t *testing.T) {
	signer := newGrantSigner(t)
	const nowMS = 1_787_000_000_000
	backing := &memoryBacking{}
	digest := sha256.Sum256([]byte("app"))
	appDigest := "sha256:" + hex.EncodeToString(digest[:])
	now := time.Unix(1_787_000_000, 0)
	server := func() *Server {
		identity := testIdentity(t)
		s, err := New(Options{
			ListenAddr: "127.0.0.1:0", SiteID: "site-a", DeviceID: "edge-01", GatewayID: "gateway-a",
			Identity: identity, Now: func() time.Time { return now }, PairingGrantKey: signer.anchor,
			Clock: &fixedClock{ms: nowMS, trusted: true}, Pairing: lanpair.NewStore(backing), Revoked: complete().Revoked,
		})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := server()
	grant := signer.grant(t, "grant-1", "customer-a", appDigest, s.opts.Identity.SPKISHA256, nowMS, nil)
	for i := range lanpair.MaxCodeAttempts - 1 {
		if got := outcomeName(s.admitPairing(context.Background(), pairBodyFor(grant, "ZZZZZZZZZZZZ"), digest)); got != ReasonCodeMismatch {
			t.Fatalf("wrong code %d: %s", i+1, got)
		}
	}
	// A restart: a new store over the same file. The pin is the new
	// identity's, so the grant is issued again for it, under the same ID.
	s = server()
	grant = signer.grant(t, "grant-1", "customer-a", appDigest, s.opts.Identity.SPKISHA256, nowMS, nil)
	backing.failWrites = true
	if got := outcomeName(s.admitPairing(context.Background(), pairBodyFor(grant, "ZZZZZZZZZZZZ"), digest)); got != "storage_unavailable" {
		t.Fatalf("a failed count write: %s", got)
	}
	backing.failWrites = false
	if got := outcomeName(s.admitPairing(context.Background(), pairBodyFor(grant, "ZZZZZZZZZZZZ"), digest)); got != ReasonCodeMismatch {
		t.Fatalf("fifth wrong code: %s", got)
	}
	if got := outcomeName(s.admitPairing(context.Background(), pairBodyFor(grant, testCode), digest)); got != ReasonCodeAttemptsExhausted {
		t.Fatalf("the right code after the burn: %s", got)
	}
}

// TestRedemptionIsCommittedBeforeTheSession: with the store unable to write,
// a correct pairing opens no session and answers a bare 503; the grant is
// not redeemed, so it pairs once the store writes again.
func TestRedemptionIsCommittedBeforeTheSession(t *testing.T) {
	signer := newGrantSigner(t)
	const nowMS = 1_787_000_000_000
	backing := &memoryBacking{failWrites: true}
	r := pairingServer(t, signer, nowMS, backing, complete())
	app := newApp(t, r, nil)
	grant := signer.grant(t, "grant-1", "customer-a", app.digest(), r.pin, nowMS, nil)
	if status, _, body := app.do(t, r, http.MethodPost, PathPair, pairBodyFor(grant, testCode)); status != http.StatusServiceUnavailable || body != nil {
		t.Fatalf("pair with the store down: %d %v", status, body)
	}
	if live := r.server.sessions.live(time.Now()); live != 0 {
		t.Fatalf("%d sessions opened before the redemption commit", live)
	}
	backing.mu.Lock()
	backing.failWrites = false
	backing.mu.Unlock()
	if status, _, body := app.do(t, r, http.MethodPost, PathPair, pairBodyFor(grant, testCode)); status != http.StatusOK {
		t.Fatalf("pair once the store writes: %d %v", status, body)
	}
}

// TestPairingRefusalsByOrder: each admission step refuses as the contract
// orders them, including what the corpus does not exercise.
func TestPairingRefusalsByOrder(t *testing.T) {
	signer := newGrantSigner(t)
	const nowMS = 1_787_000_000_000
	digest := sha256.Sum256([]byte("app"))
	appDigest := "sha256:" + hex.EncodeToString(digest[:])
	now := time.Unix(1_787_000_000, 0)
	build := func(clock TrustedClock, revoked *lanpair.Revocations, key *config.LanAppAnchor) *Server {
		s, err := New(Options{
			ListenAddr: "127.0.0.1:0", SiteID: "site-a", DeviceID: "edge-01", GatewayID: "gateway-a",
			Identity: testIdentity(t), Now: func() time.Time { return now }, PairingGrantKey: key,
			Clock: clock, Pairing: lanpair.NewStore(&memoryBacking{}), Revoked: revoked.Revoked,
		})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	trusted := &fixedClock{ms: nowMS, trusted: true}
	cases := []struct {
		name string
		// noAnchor and noClock install neither; clock replaces trusted.
		noAnchor, noClock bool
		clock             TrustedClock
		change            func(map[string]any)
		body              func(grant []byte) []byte
		want              string
	}{
		{name: "no anchor", noAnchor: true, want: ReasonSignatureInvalid},
		{name: "role outside the vocabulary", change: func(f map[string]any) { f["role"] = "admin" }, want: ReasonMalformed},
		{name: "v 2", change: func(f map[string]any) { f["v"] = json.Number("2") }, want: ReasonMalformed},
		{name: "validity over ten minutes", change: func(f map[string]any) {
			f["expires_at_ms"] = json.Number(itoa(nowMS + lanpair.MaxGrantValidityMS + 1))
		}, want: ReasonMalformed},
		{name: "empty identifier", change: func(f map[string]any) { f["tenant_id"] = "" }, want: ReasonMalformed},
		{name: "other site", change: func(f map[string]any) { f["site_id"] = "site-b" }, want: ReasonBindingMismatch},
		{name: "other device", change: func(f map[string]any) { f["device_id"] = "edge-02" }, want: ReasonBindingMismatch},
		{name: "other gateway pin", change: func(f map[string]any) { f["gateway_spki_sha256"] = "sha256:" + strings.Repeat("a", 64) }, want: ReasonBindingMismatch},
		{name: "binding before the client key", change: func(f map[string]any) {
			f["site_id"] = "site-b"
			f["app_spki_sha256"] = "sha256:" + strings.Repeat("b", 64)
		}, want: ReasonBindingMismatch},
		{name: "no clock", noClock: true, want: ReasonNoTrustedTime},
		{name: "at the start tolerance", clock: &fixedClock{ms: nowMS - ClockToleranceMS, trusted: true}, want: "accept"},
		{name: "past the start tolerance", clock: &fixedClock{ms: nowMS - ClockToleranceMS - 1, trusted: true}, want: ReasonNotYetValid},
		{name: "at the end tolerance", clock: &fixedClock{ms: nowMS + lanpair.MaxGrantValidityMS + ClockToleranceMS, trusted: true}, want: "accept"},
		{name: "code in lower case", body: func(g []byte) []byte { return pairBodyFor(g, strings.ToLower(testCode)) }, want: ReasonMalformed},
		{name: "code with an I", body: func(g []byte) []byte { return pairBodyFor(g, "ABCDEFGHIKMN") }, want: ReasonMalformed},
		{name: "grant_b64 with a line break", body: func(g []byte) []byte {
			text := base64.StdEncoding.EncodeToString(g)
			b, _ := json.Marshal(map[string]string{"grant_b64": text[:8] + "\n" + text[8:], "code": testCode})
			return b
		}, want: ReasonMalformed},
		{name: "an extra member", body: func(g []byte) []byte {
			b, _ := json.Marshal(map[string]string{"grant_b64": base64.StdEncoding.EncodeToString(g), "code": testCode, "x": ""})
			return b
		}, want: ReasonMalformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			key := signer.anchor
			if c.noAnchor {
				key = nil
			}
			clock := TrustedClock(trusted)
			switch {
			case c.noClock:
				clock = nil
			case c.clock != nil:
				clock = c.clock
			}
			s := build(clock, complete(), key)
			grant := signer.grant(t, "grant-1", "customer-a", appDigest, s.opts.Identity.SPKISHA256, nowMS, c.change)
			body := pairBodyFor(grant, testCode)
			if c.body != nil {
				body = c.body(grant)
			}
			if got := outcomeName(s.admitPairing(context.Background(), body, digest)); got != c.want {
				t.Fatalf("got %s, want %s", got, c.want)
			}
		})
	}
}

// TestPairingAttemptsAreBoundedPerSource: past the source's burst, pairing is
// answered a bare 429 before the body is read.
func TestPairingAttemptsAreBoundedPerSource(t *testing.T) {
	r := startServer(t, Options{GatewayID: "gateway-a"})
	app := newApp(t, r, nil)
	for i := range SourcePairBurst {
		if status, _, _ := app.do(t, r, http.MethodPost, PathPair, []byte("{}")); status != http.StatusBadRequest {
			t.Fatalf("attempt %d: %d", i+1, status)
		}
	}
	if status, _, body := app.do(t, r, http.MethodPost, PathPair, []byte("{}")); status != http.StatusTooManyRequests || body != nil {
		t.Fatalf("past the burst: %d %v", status, body)
	}
}

// pairingAt is an admission-level server with revocations and a store of the
// test's own.
func pairingAt(t *testing.T, signer grantSigner, nowMS int64, revoked func(string, int64) bool) *Server {
	t.Helper()
	now := time.Unix(nowMS/1000, 0)
	s, err := New(Options{
		ListenAddr: "127.0.0.1:0", SiteID: "site-a", DeviceID: "edge-01", GatewayID: "gateway-a",
		Identity: testIdentity(t), Now: func() time.Time { return now }, PairingGrantKey: signer.anchor,
		Clock: &fixedClock{ms: nowMS, trusted: true}, Pairing: lanpair.NewStore(&memoryBacking{}), Revoked: revoked,
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestARefusedPairingRedeemsNothing: a grant refused revoked while the set is
// incomplete, or refused at the session bound, is not redeemed, so it pairs
// once the set is complete or a session ends.
func TestARefusedPairingRedeemsNothing(t *testing.T) {
	signer := newGrantSigner(t)
	const nowMS = 1_787_000_000_000
	digest := sha256.Sum256([]byte("app"))
	appDigest := "sha256:" + hex.EncodeToString(digest[:])

	revocations := &lanpair.Revocations{}
	s := pairingAt(t, signer, nowMS, revocations.Revoked)
	body := pairBodyFor(signer.grant(t, "grant-1", "customer-a", appDigest, s.opts.Identity.SPKISHA256, nowMS, nil), testCode)
	if got := outcomeName(s.admitPairing(context.Background(), body, digest)); got != ReasonRevoked {
		t.Fatalf("with no complete set: %s", got)
	}
	revocations.Apply(nil, true)
	if got := outcomeName(s.admitPairing(context.Background(), body, digest)); got != "accept" {
		t.Fatalf("once the set is complete: %s", got)
	}

	s = pairingAt(t, signer, nowMS, complete().Revoked)
	for i := range MaxSessions {
		if !s.sessions.open([]byte{byte(i), byte(i >> 8)}, SessionProposal, "site-a", [sha256.Size]byte{}, s.now()) {
			t.Fatal("filling the sessions")
		}
	}
	body = pairBodyFor(signer.grant(t, "grant-2", "customer-a", appDigest, s.opts.Identity.SPKISHA256, nowMS, nil), testCode)
	if got := outcomeName(s.admitPairing(context.Background(), body, digest)); got != "bounded" {
		t.Fatalf("at the session bound: %s", got)
	}
	s.sessions.mu.Lock()
	for id := range s.sessions.byID {
		delete(s.sessions.byID, id)
		break
	}
	s.sessions.mu.Unlock()
	if got := outcomeName(s.admitPairing(context.Background(), body, digest)); got != "accept" {
		t.Fatalf("once a session ends: %s", got)
	}
}

// TestTheSessionSlotIsHeldThroughTheRedemptionCommit: pairing reserves its
// session's slot before it commits the redemption, so a session opened while
// the commit is written takes the slot only if one is left, and the redeemed
// grant's session always opens. A refusal after the reservation gives the slot
// back.
func TestTheSessionSlotIsHeldThroughTheRedemptionCommit(t *testing.T) {
	signer := newGrantSigner(t)
	const nowMS = 1_787_000_000_000
	digest := sha256.Sum256([]byte("app"))
	appDigest := "sha256:" + hex.EncodeToString(digest[:])
	s := pairingAt(t, signer, nowMS, complete().Revoked)
	backing := &memoryBacking{}
	s.opts.Pairing = lanpair.NewStore(backing)
	for i := range MaxSessions - 1 {
		if !s.sessions.open([]byte{byte(i), byte(i >> 8)}, SessionProposal, "site-a", [sha256.Size]byte{}, s.now()) {
			t.Fatal("filling the sessions")
		}
	}
	var lateOpened bool
	backing.onWrite = func() {
		lateOpened = s.sessions.open([]byte("late"), SessionProposal, "site-a", [sha256.Size]byte{}, s.now())
	}
	body := pairBodyFor(signer.grant(t, "grant-1", "customer-a", appDigest, s.opts.Identity.SPKISHA256, nowMS, nil), testCode)
	if got := outcomeName(s.admitPairing(context.Background(), body, digest)); got != "accept" {
		t.Fatalf("with one slot left: %s", got)
	}
	if lateOpened {
		t.Fatal("a session opened during the redemption commit took the reserved slot")
	}
	if live := s.sessions.live(s.now()); live != MaxSessions || s.sessions.reserved != 0 {
		t.Fatalf("%d live, %d reserved", live, s.sessions.reserved)
	}

	backing.onWrite = nil
	s.sessions.mu.Lock()
	for id := range s.sessions.byID {
		delete(s.sessions.byID, id)
		break
	}
	s.sessions.mu.Unlock()
	backing.mu.Lock()
	backing.failWrites = true
	backing.mu.Unlock()
	body = pairBodyFor(signer.grant(t, "grant-2", "customer-a", appDigest, s.opts.Identity.SPKISHA256, nowMS, nil), testCode)
	if got := outcomeName(s.admitPairing(context.Background(), body, digest)); got != "storage_unavailable" {
		t.Fatalf("with the store down: %s", got)
	}
	if s.sessions.reserved != 0 || !s.sessions.open([]byte("after"), SessionProposal, "site-a", [sha256.Size]byte{}, s.now()) {
		t.Fatalf("a failed commit kept its slot: %d reserved", s.sessions.reserved)
	}
}

// TestAReservedSlotIsCounted: a reserved slot counts against MaxSessions for
// a later reservation and a later session alike.
func TestAReservedSlotIsCounted(t *testing.T) {
	now := time.Unix(1_787_000_000, 0)
	s := testServer(t, &now)
	for i := range MaxSessions - 1 {
		if !s.sessions.open([]byte{byte(i), byte(i >> 8)}, SessionProposal, "site-a", [sha256.Size]byte{}, now) {
			t.Fatal("filling the sessions")
		}
	}
	if !s.sessions.reserve(now) {
		t.Fatal("the last slot")
	}
	if s.sessions.reserve(now) || s.sessions.open([]byte("late"), SessionProposal, "site-a", [sha256.Size]byte{}, now) {
		t.Fatal("the reserved slot was taken again")
	}
	s.sessions.release()
	if !s.sessions.reserve(now) {
		t.Fatal("a released slot")
	}
}

// TestNoRevocationSourceRevokesEveryGrant: a server given no revocation set
// reads every grant revoked.
func TestNoRevocationSourceRevokesEveryGrant(t *testing.T) {
	signer := newGrantSigner(t)
	const nowMS = 1_787_000_000_000
	digest := sha256.Sum256([]byte("app"))
	s := pairingAt(t, signer, nowMS, nil)
	body := pairBodyFor(signer.grant(t, "grant-1", "customer-a", "sha256:"+hex.EncodeToString(digest[:]), s.opts.Identity.SPKISHA256, nowMS, nil), testCode)
	if got := outcomeName(s.admitPairing(context.Background(), body, digest)); got != ReasonRevoked {
		t.Fatalf("got %s", got)
	}
}
