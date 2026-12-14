// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanpair

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"

	"github.com/ori-platform/ori-gateway/internal/canonb64"
	"github.com/ori-platform/ori-gateway/internal/config"
)

// The pairing grant rules of lan-app-api/v1 *Pairing grant*.
const (
	// grantDomain is the pairing grant's signing purpose.
	grantDomain = "ori.lan.pairing-grant.v1"
	// codeDomain prefixes the code digest's input.
	codeDomain = "ori.lan.code.v1"
	// MaxGrantValidityMS is the longest a grant's validity interval may be.
	MaxGrantValidityMS = 10 * 60 * 1000
)

// Roles are the closed product site-role vocabulary.
var roles = map[string]bool{"owner": true, "manager": true, "viewer": true}

var (
	grantMembers = []string{
		"app_spki_sha256", "code_sha256", "customer_id", "device_id", "expires_at_ms", "gateway_id",
		"gateway_spki_sha256", "grant_id", "issued_at_ms", "not_before_ms", "role", "signature",
		"signing_key_id", "site_id", "tenant_id", "v",
	}
	grantStrings = []string{
		"app_spki_sha256", "code_sha256", "customer_id", "device_id", "gateway_id", "gateway_spki_sha256",
		"grant_id", "role", "signature", "signing_key_id", "site_id", "tenant_id",
	}
	grantTimes  = []string{"expires_at_ms", "issued_at_ms", "not_before_ms"}
	digestForm  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	pairingCode = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{12}$`)
)

// ErrGrantMalformed is a grant whose members, types or forms are not
// lan-app-api/v1's, judged before its signature; ErrGrantSignature is a
// well-formed grant that does not verify under the installed anchor, or that
// names another key.
var (
	ErrGrantMalformed = errors.New("lanpair: grant malformed")
	ErrGrantSignature = errors.New("lanpair: grant signature invalid")
)

// Grant is a pairing grant that verified under the installed anchor. Nothing
// of it is bound to this gateway yet: the caller judges the binding.
type Grant struct {
	GrantID, TenantID, SiteID, GatewayID, DeviceID, CustomerID, Role string
	AppSPKISHA256, GatewaySPKISHA256, CodeSHA256                     string
	IssuedAtMS, NotBeforeMS, ExpiresAtMS                             int64
}

// VerifyGrant judges a pairing grant's exact signed bytes under lan-app-api/v1:
// exactly its members, each of its type and form, v 1, and a validity
// interval no longer than MaxGrantValidityMS, all refused ErrGrantMalformed
// before the signature is checked; then signing_key_id the anchor's and the
// Ed25519 signature under the anchor over the purpose, one NUL byte and the
// Profile 2 canonical bytes of the grant without signature, refused
// ErrGrantSignature. With no anchor no grant verifies.
func VerifyGrant(document []byte, anchor *config.LanAppAnchor) (Grant, error) {
	var g Grant
	shape := &canonicaljson.Shape{Members: grantMembers, Required: grantMembers}
	members, err := canonicaljson.DecodeStrict(document, shape)
	if err != nil || len(members) != len(grantMembers) {
		return g, ErrGrantMalformed
	}
	text := make(map[string]string, len(grantStrings))
	for _, name := range grantStrings {
		raw := members[name]
		var value string
		if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &value) != nil || value == "" {
			return g, ErrGrantMalformed
		}
		text[name] = value
	}
	times := make(map[string]int64, len(grantTimes))
	for _, name := range grantTimes {
		raw := string(members[name])
		if !positiveInteger.MatchString(raw) {
			return g, ErrGrantMalformed
		}
		value, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || value > maxSafeInteger {
			return g, ErrGrantMalformed
		}
		times[name] = value
	}
	if string(members["v"]) != "1" || !roles[text["role"]] {
		return g, ErrGrantMalformed
	}
	for _, name := range []string{"app_spki_sha256", "gateway_spki_sha256", "code_sha256"} {
		if !digestForm.MatchString(text[name]) {
			return g, ErrGrantMalformed
		}
	}
	if interval := times["expires_at_ms"] - times["not_before_ms"]; interval < 0 || interval > MaxGrantValidityMS {
		return g, ErrGrantMalformed
	}
	signature, ok := canonb64.Std(text["signature"])
	if !ok || len(signature) != ed25519.SignatureSize {
		return g, ErrGrantMalformed
	}
	if anchor == nil || text["signing_key_id"] != anchor.KeyID {
		return g, ErrGrantSignature
	}
	unsigned := make(map[string]json.RawMessage, len(members)-1)
	for name, raw := range members {
		if name != "signature" {
			unsigned[name] = raw
		}
	}
	wire, err := json.Marshal(unsigned)
	if err != nil {
		return g, ErrGrantMalformed
	}
	canonical, err := canonicaljson.MarshalWire(wire)
	if err != nil {
		return g, ErrGrantMalformed
	}
	signed := append([]byte(grantDomain+"\x00"), canonical...)
	if !ed25519.Verify(ed25519.PublicKey(anchor.PublicKey[:]), signed, signature) {
		return g, ErrGrantSignature
	}
	return Grant{
		GrantID: text["grant_id"], TenantID: text["tenant_id"], SiteID: text["site_id"],
		GatewayID: text["gateway_id"], DeviceID: text["device_id"], CustomerID: text["customer_id"],
		Role: text["role"], AppSPKISHA256: text["app_spki_sha256"], GatewaySPKISHA256: text["gateway_spki_sha256"],
		CodeSHA256: text["code_sha256"], IssuedAtMS: times["issued_at_ms"], NotBeforeMS: times["not_before_ms"],
		ExpiresAtMS: times["expires_at_ms"],
	}, nil
}

// ValidCode reports whether code has the form of a pairing code: 12
// characters of uppercase Crockford Base32.
func ValidCode(code string) bool { return pairingCode.MatchString(code) }

// CodeMatches compares code against the grant's code_sha256 in constant time:
// SHA-256 over codeDomain, one NUL byte, grant_id, one NUL byte, then code.
func (g Grant) CodeMatches(code string) bool {
	sum := sha256.Sum256([]byte(codeDomain + "\x00" + g.GrantID + "\x00" + code))
	want := "sha256:" + hex.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(want), []byte(g.CodeSHA256)) == 1
}
