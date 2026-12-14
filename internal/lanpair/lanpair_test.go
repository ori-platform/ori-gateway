// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanpair

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"

	"github.com/ori-platform/ori-gateway/internal/cloudhop"
	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/posture"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// fixture is lan-app-api/v1's deterministic time assertion and its key.
func fixture(t *testing.T) ([]byte, *config.LanAppAnchor, map[string]any) {
	t.Helper()
	raw, err := specvectors.Read("lan-app-api/vectors/admission.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		PublicKeys map[string]string `json:"public_keys"`
		Fixtures   struct {
			TimeAssertion json.RawMessage `json:"time_assertion"`
		} `json:"fixtures"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	public, err := base64.StdEncoding.DecodeString(corpus.PublicKeys["time"])
	if err != nil || len(public) != ed25519.PublicKeySize {
		t.Fatalf("time key: %v", err)
	}
	var key posture.Key
	copy(key[:], public)
	var fields map[string]any
	decoder := json.NewDecoder(strings.NewReader(string(corpus.Fixtures.TimeAssertion)))
	decoder.UseNumber()
	if err := decoder.Decode(&fields); err != nil {
		t.Fatal(err)
	}
	return corpus.Fixtures.TimeAssertion, &config.LanAppAnchor{KeyID: fields["signing_key_id"].(string), PublicKey: key}, fields
}

// TestTheCorpusTimeAssertionVerifies: the contract's fixture verifies under
// its key, for its site, gateway and nonce.
func TestTheCorpusTimeAssertionVerifies(t *testing.T) {
	document, anchor, fields := fixture(t)
	utc, err := VerifyTimeAssertion(document, anchor, fields["site_id"].(string), fields["gateway_id"].(string), fields["nonce"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if want, _ := fields["utc_ms"].(json.Number).Int64(); utc != want {
		t.Fatalf("utc_ms %d, fixture %d", utc, want)
	}
}

// signer makes time assertions under a test key.
type signer struct {
	key    ed25519.PrivateKey
	anchor *config.LanAppAnchor
}

func newSigner(t *testing.T) signer {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var key posture.Key
	copy(key[:], public)
	return signer{key: private, anchor: &config.LanAppAnchor{KeyID: "time-key", PublicKey: key}}
}

// sign returns a document over fields, signed under the purpose.
func (s signer) sign(t *testing.T, fields map[string]any) []byte {
	t.Helper()
	fields = numbers(fields)
	canonical, err := canonicaljson.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(s.key, append([]byte(timeAssertionDomain+"\x00"), canonical...))
	signedFields := maps.Clone(fields)
	signedFields["signature"] = base64.StdEncoding.EncodeToString(signature)
	out, err := canonicaljson.Marshal(signedFields)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// numbers writes each integer as the json.Number canonicaljson takes.
func numbers(fields map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range fields {
		switch n := v.(type) {
		case int:
			out[k] = json.Number(strconv.Itoa(n))
		case int64:
			out[k] = json.Number(strconv.FormatInt(n, 10))
		default:
			out[k] = v
		}
	}
	return out
}

func timeFields(nonce string) map[string]any {
	return map[string]any{
		"v": 1, "site_id": "site-a", "gateway_id": "gateway-a", "nonce": nonce,
		"utc_ms": int64(1787000001000), "signing_key_id": "time-key",
	}
}

const testNonce = "ABEiM0RVZneImaq7zN3u/w=="

// TestTimeAssertionRefusals: each broken rule refuses the document.
func TestTimeAssertionRefusals(t *testing.T) {
	s := newSigner(t)
	other := newSigner(t)
	good := s.sign(t, timeFields(testNonce))
	if _, err := VerifyTimeAssertion(good, s.anchor, "site-a", "gateway-a", testNonce); err != nil {
		t.Fatalf("the well-formed document: %v", err)
	}
	with := func(name string, value any) []byte {
		f := timeFields(testNonce)
		if value == nil {
			delete(f, name)
		} else {
			f[name] = value
		}
		return s.sign(t, f)
	}
	tampered := []byte(strings.Replace(string(good), `"utc_ms":1787000001000`, `"utc_ms":1787000002000`, 1))
	cases := map[string][]byte{
		"v 2":                   with("v", 2),
		"v a string":            with("v", "1"),
		"utc_ms zero":           with("utc_ms", 0),
		"utc_ms a string":       with("utc_ms", "1787000001000"),
		"utc_ms a fraction":     []byte(strings.Replace(string(good), `"utc_ms":1787000001000`, `"utc_ms":1787000001000.0`, 1)),
		"utc_ms past 2^53-1":    with("utc_ms", int64(9007199254740992)),
		"site_id absent":        with("site_id", nil),
		"an extra member":       with("extra", "x"),
		"site_id a number":      with("site_id", 7),
		"another site":          with("site_id", "site-b"),
		"another gateway":       with("gateway_id", "gateway-b"),
		"another nonce":         with("nonce", "AAAAAAAAAAAAAAAAAAAAAA=="),
		"another signing key":   with("signing_key_id", "other-key"),
		"signed by another key": other.sign(t, timeFields(testNonce)),
		"a changed member":      tampered,
		"a member twice":        []byte(strings.Replace(string(good), `"v":1`, `"v":1,"v":1`, 1)),
		"not an object":         []byte(`[1]`),
		"signature unpadded":    []byte(strings.Replace(string(good), `=="`, `"`, 1)),
	}
	for name, document := range cases {
		if _, err := VerifyTimeAssertion(document, s.anchor, "site-a", "gateway-a", testNonce); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
	if _, err := VerifyTimeAssertion(good, nil, "site-a", "gateway-a", testNonce); err == nil {
		t.Error("verified with no anchor")
	}
}

// fakeClock is a settable monotonic clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (f *fakeClock) now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.t
}

func (f *fakeClock) advance(d time.Duration) {
	f.mu.Lock()
	f.t = f.t.Add(d)
	f.mu.Unlock()
}

// answering returns an exchange that signs the nonce it is sent, after
// delay on the fake clock, and counts its calls.
func answering(t *testing.T, s signer, clock *fakeClock, delay time.Duration, calls *int) Exchange {
	return func(_ context.Context, nonce string) ([]byte, error) {
		*calls++
		clock.advance(delay)
		return s.sign(t, timeFields(nonce)), nil
	}
}

func newClock(s signer, exchange Exchange, clock *fakeClock) *Clock {
	c := NewClock(s.anchor, "site-a", "gateway-a", exchange)
	c.now = clock.now
	return c
}

// TestTheClockQualifiesOnAnAnsweredChallenge: the estimate is utc_ms plus
// the monotonic time since receipt, names its assertion, and is reused until
// it lapses.
func TestTheClockQualifiesOnAnAnsweredChallenge(t *testing.T) {
	s := newSigner(t)
	clock := &fakeClock{t: time.Unix(0, 0)}
	calls := 0
	c := newClock(s, answering(t, s, clock, time.Second, &calls), clock)
	ms, assertion, err := c.Now(context.Background())
	if err != nil || ms != 1787000001000 || !strings.HasPrefix(assertion, "sha256:") || len(assertion) != 71 {
		t.Fatalf("Now: %d %q %v", ms, assertion, err)
	}
	clock.advance(90 * time.Second)
	if ms2, assertion2, err := c.Now(context.Background()); err != nil || ms2 != ms+90000 || assertion2 != assertion || calls != 1 {
		t.Fatalf("later: %d %q %v, %d challenges", ms2, assertion2, err, calls)
	}
	// At QualifiedFor of age it is still qualified; past it, a new
	// challenge is made.
	clock.advance(QualifiedFor - 90*time.Second)
	if _, _, err := c.Now(context.Background()); err != nil || calls != 1 {
		t.Fatalf("at the bound: %v, %d challenges", err, calls)
	}
	clock.advance(time.Millisecond)
	if _, _, err := c.Now(context.Background()); err != nil || calls != 2 {
		t.Fatalf("past the bound: %v, %d challenges", err, calls)
	}
}

// TestTheClockRefusesWhatItCannotTrust: no anchor, no exchange, a failed
// exchange, a late answer, an answer to another nonce, and a restart.
func TestTheClockRefusesWhatItCannotTrust(t *testing.T) {
	s := newSigner(t)
	clock := &fakeClock{t: time.Unix(0, 0)}
	calls := 0
	for name, c := range map[string]*Clock{
		"no anchor":   func() *Clock { c := newClock(s, answering(t, s, clock, 0, &calls), clock); c.anchor = nil; return c }(),
		"no exchange": newClock(s, nil, clock),
		"a failed exchange": newClock(s, func(context.Context, string) ([]byte, error) {
			return nil, errors.New("not answered")
		}, clock),
		"an answer after the nonce's life": newClock(s, answering(t, s, clock, NonceLife+time.Millisecond, &calls), clock),
		"an answer to another nonce": newClock(s, func(context.Context, string) ([]byte, error) {
			return s.sign(t, timeFields(testNonce)), nil
		}, clock),
		"an answer under another key": newClock(s, func(_ context.Context, nonce string) ([]byte, error) {
			return newSigner(t).sign(t, timeFields(nonce)), nil
		}, clock),
	} {
		if _, _, err := c.Now(context.Background()); !errors.Is(err, ErrNoTrustedTime) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// An answer at exactly the nonce's life is in time.
	if _, _, err := newClock(s, answering(t, s, clock, NonceLife, &calls), clock).Now(context.Background()); err != nil {
		t.Errorf("an answer at the nonce's life: %v", err)
	}
	// A restart is a new clock: unqualified, whatever the last one held.
	calls = 0
	fresh := newClock(s, answering(t, s, clock, 0, &calls), clock)
	if _, _, err := fresh.Now(context.Background()); err != nil || calls != 1 {
		t.Errorf("after a restart: %v, %d challenges", err, calls)
	}
}

// TestEachChallengeSendsAFreshNonce: no nonce is sent twice.
func TestEachChallengeSendsAFreshNonce(t *testing.T) {
	clock := &fakeClock{t: time.Unix(0, 0)}
	seen := map[string]bool{}
	c := newClock(newSigner(t), func(_ context.Context, nonce string) ([]byte, error) {
		raw, err := base64.StdEncoding.Strict().DecodeString(nonce)
		if err != nil || len(raw) != 16 || seen[nonce] {
			t.Errorf("nonce %q", nonce)
		}
		seen[nonce] = true
		return nil, errors.New("not answered")
	}, clock)
	for range 5 {
		_, _, _ = c.Now(context.Background())
	}
	if len(seen) != 5 {
		t.Fatalf("%d nonces", len(seen))
	}
}

// TestRevocations: no complete set revokes every grant; a complete set
// revokes only a customer's grants issued before its cutoff; each answer
// replaces the set.
func TestRevocations(t *testing.T) {
	var r Revocations
	if !r.Revoked("customer-a", 1) {
		t.Fatal("revoked nothing before any answer")
	}
	r.Apply(nil, true)
	if r.Revoked("customer-a", 1) {
		t.Fatal("an empty complete set revoked a grant")
	}
	r.Apply([]cloudhop.Revocation{{CustomerID: "customer-a", IssuedBeforeMS: 1000}}, true)
	for issued, want := range map[int64]bool{999: true, 1000: false, 1001: false} {
		if got := r.Revoked("customer-a", issued); got != want {
			t.Errorf("issued at %d: revoked %t", issued, got)
		}
	}
	if r.Revoked("customer-b", 1) {
		t.Error("another customer's grant revoked")
	}
	r.Apply([]cloudhop.Revocation{{CustomerID: "customer-a", IssuedBeforeMS: 1000}}, false)
	if !r.Revoked("customer-b", 1) {
		t.Error("an incomplete set did not revoke every grant")
	}
	r.Apply(nil, true)
	if r.Revoked("customer-a", 999) {
		t.Error("an answer did not replace the set")
	}
}
