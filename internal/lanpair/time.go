// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package lanpair holds what lan-app-api/v1 pairing admission reads apart from
// the HTTP surface: the gateway's qualified time and the site's revocations.
// Neither confers authority; both only narrow what pairing admits.
package lanpair

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"sync"
	"time"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"

	"github.com/ori-platform/ori-gateway/internal/config"
)

// The time rules of lan-app-api/v1 *Trusted time and pairing admission*.
const (
	// NonceLife is the longest a time assertion's nonce is valid, on the
	// gateway's monotonic clock from its request.
	NonceLife = 10 * time.Second
	// QualifiedFor is the longest a qualified estimate stays qualified, in
	// monotonic age from the assertion's receipt.
	QualifiedFor = 5 * time.Minute
	// timeAssertionDomain is the signing purpose of a time assertion.
	timeAssertionDomain = "ori.lan.time-assertion.v1"
	// maxSafeInteger is the largest utc_ms.
	maxSafeInteger = 9007199254740991
)

// ErrNoTrustedTime is time the gateway cannot trust: none is qualified and
// none could be qualified now.
var ErrNoTrustedTime = errors.New("lanpair: no trusted time")

// Exchange sends one time_assertion request carrying nonce and returns the
// answered document's exact bytes: gateway-cloud-hop/v1's, which judges
// nothing of the document.
type Exchange func(ctx context.Context, nonce string) ([]byte, error)

// Clock is the gateway's qualified wall time. It starts unqualified, so a
// restart is unqualified until a new challenge is answered. It is
// qualified only by a time-assertion/v1 document answering a nonce it made,
// received within NonceLife of the request, verified under the installed
// time anchor and naming the gateway's own site and gateway; it then stays
// qualified for QualifiedFor of monotonic age.
type Clock struct {
	anchor    *config.LanAppAnchor
	siteID    string
	gatewayID string
	exchange  Exchange
	// now is the monotonic clock; tests replace it.
	now func() time.Time

	// fetch serialises qualification: one challenge at a time.
	fetch sync.Mutex

	mu        sync.Mutex
	qualified bool
	utcMS     int64
	at        time.Time
	assertion string
}

// NewClock returns an unqualified clock. With no anchor or no exchange it
// never qualifies: pairing then admits nothing.
func NewClock(anchor *config.LanAppAnchor, siteID, gatewayID string, exchange Exchange) *Clock {
	return &Clock{anchor: anchor, siteID: siteID, gatewayID: gatewayID, exchange: exchange, now: time.Now}
}

// Now returns the trusted wall time in Unix milliseconds and the assertion
// that qualified it, sha256: and the hex digest of its exact bytes. When no
// estimate is qualified it challenges once, bounded by NonceLife, and
// returns ErrNoTrustedTime if that does not qualify one.
func (c *Clock) Now(ctx context.Context) (int64, string, error) {
	if ms, assertion, ok := c.current(); ok {
		return ms, assertion, nil
	}
	if c.anchor == nil || c.exchange == nil {
		return 0, "", ErrNoTrustedTime
	}
	c.fetch.Lock()
	defer c.fetch.Unlock()
	// Another caller may have qualified the clock meanwhile.
	if ms, assertion, ok := c.current(); ok {
		return ms, assertion, nil
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return 0, "", ErrNoTrustedTime
	}
	nonce := base64.StdEncoding.EncodeToString(raw)
	sent := c.now()
	ctx, cancel := context.WithTimeout(ctx, NonceLife)
	defer cancel()
	document, err := c.exchange(ctx, nonce)
	received := c.now()
	if err != nil || received.Sub(sent) > NonceLife {
		return 0, "", ErrNoTrustedTime
	}
	utcMS, err := VerifyTimeAssertion(document, c.anchor, c.siteID, c.gatewayID, nonce)
	if err != nil {
		return 0, "", ErrNoTrustedTime
	}
	sum := sha256.Sum256(document)
	c.mu.Lock()
	c.qualified, c.utcMS, c.at, c.assertion = true, utcMS, received, "sha256:"+hex.EncodeToString(sum[:])
	c.mu.Unlock()
	if ms, assertion, ok := c.current(); ok {
		return ms, assertion, nil
	}
	return 0, "", ErrNoTrustedTime
}

// current returns the qualified estimate, utc_ms plus the monotonic time
// elapsed since receipt, while it is qualified.
func (c *Clock) current() (int64, string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.qualified {
		return 0, "", false
	}
	age := c.now().Sub(c.at)
	if age < 0 || age > QualifiedFor {
		c.qualified = false
		return 0, "", false
	}
	return c.utcMS + age.Milliseconds(), c.assertion, true
}

var (
	timeAssertionMembers = []string{"gateway_id", "nonce", "signature", "signing_key_id", "site_id", "utc_ms", "v"}
	positiveInteger      = regexp.MustCompile(`^[1-9][0-9]{0,15}$`)
)

// errTimeAssertion refuses a document; it names nothing of it.
var errTimeAssertion = errors.New("lanpair: time assertion refused")

// VerifyTimeAssertion judges a time-assertion/v1 document under
// lan-app-api/v1: exactly its members, each of its type, refused before the
// signature is checked; v 1; signing_key_id the anchor's; the Ed25519
// signature under the anchor over the purpose, one NUL byte and the Profile 2
// canonical bytes of the document without signature; then site_id, gateway_id
// and nonce the gateway's own. It returns utc_ms.
func VerifyTimeAssertion(document []byte, anchor *config.LanAppAnchor, siteID, gatewayID, nonce string) (int64, error) {
	if anchor == nil {
		return 0, errTimeAssertion
	}
	shape := &canonicaljson.Shape{Members: timeAssertionMembers, Required: timeAssertionMembers}
	members, err := canonicaljson.DecodeStrict(document, shape)
	if err != nil || len(members) != len(timeAssertionMembers) {
		return 0, errTimeAssertion
	}
	text := map[string]string{}
	for _, name := range []string{"gateway_id", "nonce", "signature", "signing_key_id", "site_id"} {
		raw := members[name]
		var value string
		if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &value) != nil {
			return 0, errTimeAssertion
		}
		text[name] = value
	}
	utc := string(members["utc_ms"])
	if string(members["v"]) != "1" || !positiveInteger.MatchString(utc) {
		return 0, errTimeAssertion
	}
	utcMS, err := strconv.ParseInt(utc, 10, 64)
	if err != nil || utcMS > maxSafeInteger {
		return 0, errTimeAssertion
	}
	if text["signing_key_id"] != anchor.KeyID {
		return 0, errTimeAssertion
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(text["signature"])
	if err != nil || len(signature) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(signature) != text["signature"] {
		return 0, errTimeAssertion
	}
	unsigned := make(map[string]json.RawMessage, len(members)-1)
	for name, raw := range members {
		if name != "signature" {
			unsigned[name] = raw
		}
	}
	wire, err := json.Marshal(unsigned)
	if err != nil {
		return 0, errTimeAssertion
	}
	canonical, err := canonicaljson.MarshalWire(wire)
	if err != nil {
		return 0, errTimeAssertion
	}
	signed := append([]byte(timeAssertionDomain+"\x00"), canonical...)
	if !ed25519.Verify(ed25519.PublicKey(anchor.PublicKey[:]), signed, signature) {
		return 0, errTimeAssertion
	}
	if text["site_id"] != siteID || text["gateway_id"] != gatewayID || text["nonce"] != nonce {
		return 0, errTimeAssertion
	}
	return utcMS, nil
}
