// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanapp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"

	"github.com/ori-platform/ori-gateway/internal/canonb64"
	"github.com/ori-platform/ori-gateway/internal/lanpair"
)

// PathPair is pairing's path.
const PathPair = "/lan/v1/pair"

// The pairing refusal reasons of lan-app-api/v1, in admission order.
const (
	ReasonSignatureInvalid      = "signature_invalid"
	ReasonWrongApplicationKey   = "wrong_application_key"
	ReasonNoTrustedTime         = "no_trusted_time"
	ReasonNotYetValid           = "not_yet_valid"
	ReasonExpired               = "expired"
	ReasonCodeAttemptsExhausted = "code_attempts_exhausted"
	ReasonCodeMismatch          = "code_mismatch"
	ReasonAlreadyRedeemed       = "already_redeemed"
	ReasonRevoked               = "revoked"
)

// The admission time tolerance: lan-app-api/v1 requires
// not_before_ms - ClockToleranceMS <= now <= expires_at_ms + ClockToleranceMS.
const ClockToleranceMS = 30_000

// TrustedClock is the gateway's qualified wall time: lanpair.Clock.
type TrustedClock interface {
	Now(ctx context.Context) (ms int64, assertion string, err error)
}

// pairOutcome is what admission decided: a refusal reason, or a fault of the
// gateway's own (unavailable, a bare 503; bounded, a bare 429), or the
// issued session's identifier.
type pairOutcome struct {
	reason      string
	unavailable bool
	bounded     bool
	sessionID   string
}

// pair serves POST /lan/v1/pair: lan-app-api/v1 admission in its fixed
// order, a product session issued only after the redemption commit.
func (s *Server) pair(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.refuseMethod(w, http.MethodPost)
		return
	}
	digest, _, ok := peer(r)
	if !ok {
		s.refuse(w, ReasonUnauthenticated)
		return
	}
	// Attempts are bounded before any expensive work: the body, the
	// signature, the time challenge and the store.
	source, ok := sourceOf(r.RemoteAddr)
	if !ok || !s.pairL.allow(source) {
		s.refuseBound(w)
		return
	}
	body, ok := readBody(r, MaxPairBody)
	if !ok {
		s.refuse(w, ReasonMalformed)
		return
	}
	outcome := s.admitPairing(r.Context(), body, digest)
	switch {
	case outcome.unavailable:
		s.refuseUnavailable(w)
		return
	case outcome.bounded:
		s.refuseBound(w)
		return
	case outcome.reason != "":
		s.refuse(w, outcome.reason)
		return
	}
	writeJSON(w, map[string]any{
		"session_id":    outcome.sessionID,
		"expires_in_ms": SessionLifetime.Milliseconds(),
	})
}

// pairBody is a pairing body whose shape has passed.
type pairBody struct {
	grant []byte
	code  string
}

// parsePairBody applies the shape rule: exactly grant_b64, canonical padded
// Base64 of the grant's bytes, and code, a pairing code's form.
func parsePairBody(body []byte) (pairBody, bool) {
	members := []string{"code", "grant_b64"}
	outer, err := canonicaljson.DecodeStrict(body, &canonicaljson.Shape{Members: members, Required: members})
	if err != nil || len(outer) != len(members) {
		return pairBody{}, false
	}
	var grantText, code string
	if !isJSONString(outer["grant_b64"]) || json.Unmarshal(outer["grant_b64"], &grantText) != nil ||
		!isJSONString(outer["code"]) || json.Unmarshal(outer["code"], &code) != nil {
		return pairBody{}, false
	}
	grant, ok := canonb64.Std(grantText)
	if !ok || len(grant) == 0 || !lanpair.ValidCode(code) {
		return pairBody{}, false
	}
	return pairBody{grant: grant, code: code}, true
}

// admitPairing applies lan-app-api/v1's admission order to a body presented
// under the client key whose SPKI digest is digest: shape; grant signature;
// binding; client key; qualified clock and validity; code attempts; code;
// durable redemption; revocation; session issuance.
func (s *Server) admitPairing(ctx context.Context, body []byte, digest [sha256.Size]byte) pairOutcome {
	parsed, ok := parsePairBody(body)
	if !ok {
		return pairOutcome{reason: ReasonMalformed}
	}
	grant, err := lanpair.VerifyGrant(parsed.grant, s.opts.PairingGrantKey)
	switch {
	case errors.Is(err, lanpair.ErrGrantMalformed):
		return pairOutcome{reason: ReasonMalformed}
	case err != nil:
		return pairOutcome{reason: ReasonSignatureInvalid}
	}
	if grant.GatewayID != s.opts.GatewayID || grant.SiteID != s.opts.SiteID || grant.DeviceID != s.opts.DeviceID ||
		grant.GatewaySPKISHA256 != s.opts.Identity.SPKISHA256 {
		return pairOutcome{reason: ReasonBindingMismatch}
	}
	if grant.AppSPKISHA256 != "sha256:"+hex.EncodeToString(digest[:]) {
		return pairOutcome{reason: ReasonWrongApplicationKey}
	}
	if s.opts.Clock == nil {
		return pairOutcome{reason: ReasonNoTrustedTime}
	}
	nowMS, assertion, err := s.opts.Clock.Now(ctx)
	if err != nil {
		return pairOutcome{reason: ReasonNoTrustedTime}
	}
	switch {
	case nowMS < grant.NotBeforeMS-ClockToleranceMS:
		return pairOutcome{reason: ReasonNotYetValid}
	case nowMS > grant.ExpiresAtMS+ClockToleranceMS:
		// Refused here, before either record is read: a record dropped a day
		// past expiry never admits the grant again at this clock.
		return pairOutcome{reason: ReasonExpired}
	}
	return s.redeem(grant, parsed.code, nowMS, assertion, digest)
}

// redeem judges the code, the redemption and the revocation set under the
// store's lock, commits the redemption durably, and only then issues the
// session.
func (s *Server) redeem(grant lanpair.Grant, code string, nowMS int64, assertion string, digest [sha256.Size]byte) pairOutcome {
	store := s.opts.Pairing
	if store == nil {
		return pairOutcome{unavailable: true}
	}
	store.Lock()
	defer store.Unlock()
	record, err := store.Get(grant.GrantID)
	if err != nil {
		return pairOutcome{unavailable: true}
	}
	record.ExpiresAtMS = grant.ExpiresAtMS
	if record.Burned() {
		return pairOutcome{reason: ReasonCodeAttemptsExhausted}
	}
	if !grant.CodeMatches(code) {
		record.WrongCodes++
		if err := store.Put(grant.GrantID, record, nowMS); err != nil {
			return storeFault(err)
		}
		return pairOutcome{reason: ReasonCodeMismatch}
	}
	if record.Redeemed {
		return pairOutcome{reason: ReasonAlreadyRedeemed}
	}
	if store.PairingRevoked(grant.CustomerID, grant.IssuedAtMS) {
		return pairOutcome{reason: ReasonRevoked}
	}
	// A grant is redeemed only when a session can follow: the slot is
	// reserved before the commit, so the session bound never burns it.
	if !s.sessions.reserve(s.now()) {
		return pairOutcome{bounded: true}
	}
	id, err := s.randomBytes(32)
	if err != nil {
		s.sessions.release()
		return pairOutcome{unavailable: true}
	}
	// The grant's redemption binds its client key (lan-app-api/v2 *The
	// key's redemption*), in the same durable write.
	record.Redeemed, record.Assertion = true, assertion
	if err := store.Redeem(grant.GrantID, record, grant.AppSPKISHA256, lanpair.Redemption{
		CustomerID: grant.CustomerID, Role: grant.Role, IssuedAtMS: grant.IssuedAtMS,
		SiteID: grant.SiteID, GatewayID: grant.GatewayID, DeviceID: grant.DeviceID,
		GatewaySPKISHA256: grant.GatewaySPKISHA256,
	}, nowMS); err != nil {
		s.sessions.release()
		return storeFault(err)
	}
	// The revocation set is read again under the sessions' lock: a set
	// applied since the check above destroys nothing this session would
	// escape.
	if !s.sessions.openProduct(id, s.opts.SiteID, digest, s.now(), productGrant{
		customerID: grant.CustomerID, role: grant.Role, issuedAtMS: grant.IssuedAtMS,
	}, s.revoked) {
		return pairOutcome{reason: ReasonRevoked}
	}
	return pairOutcome{sessionID: base64.StdEncoding.EncodeToString(id)}
}

// storeFault answers a store that could not take a record: full is the
// surface's own count bound, anything else an unavailable store.
func storeFault(err error) pairOutcome {
	if errors.Is(err, lanpair.ErrStoreFull) {
		return pairOutcome{bounded: true}
	}
	return pairOutcome{unavailable: true}
}

// revoked reads the latest answer the pairing store holds; with no store
// every grant reads revoked.
func (s *Server) revoked(customerID string, issuedAtMS int64) bool {
	if s.opts.Pairing == nil {
		return true
	}
	return s.opts.Pairing.Revoked(customerID, issuedAtMS)
}

// DestroyRevokedSessions destroys each product session the latest held
// answer revokes: every one while it is incomplete or failed to be written.
// The cloud hop calls it after each stored site_binding answer is applied. A
// proposal session is never affected.
func (s *Server) DestroyRevokedSessions() {
	s.sessions.destroyRevoked(s.revoked)
}
