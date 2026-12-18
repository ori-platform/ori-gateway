// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanapp

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"time"
)

// productSession serves POST /lan/v1/product-session under lan-app-api/v2
// *Offline product session*: a paired client key reopens a product session by
// local challenge, with no product grant, backend contact or trusted time.
// Steps 1 to 5 are the proposal session's, under the product signing domain;
// step 6 is the key's redemption and step 7 its revocation.
func (s *Server) productSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.refuseMethod(w, http.MethodPost)
		return
	}
	digest, key, ok := peer(r)
	if !ok {
		s.refuse(w, ReasonUnauthenticated)
		return
	}
	body, ok := readBody(r, MaxSessionBody)
	if !ok {
		s.refuse(w, ReasonMalformed)
		return
	}
	outcome := s.admitProduct(body, digest, key, s.now())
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

// admitProduct applies the seven steps of lan-app-api/v2 *Opening* in order
// to a body presented under the client key whose SPKI digest is digest.
func (s *Server) admitProduct(body []byte, digest [sha256.Size]byte, key ed25519.PublicKey, now time.Time) pairOutcome {
	if reason := s.judgeSession(body, digest, key, now, productProofDomain); reason != "" {
		return pairOutcome{reason: reason}
	}
	return s.reopen(digest, now)
}

// reopen applies steps 6 and 7 to the client key whose SPKI digest is digest
// and, when both pass, opens a product session with its redemption's
// customer, role and grant issued_at_ms. It holds the store's lock from the
// redemption's read until the session opens, as pairing does, so no answer
// applies in between: an answer that ends the redemption applies after the
// session opens, and destroys it.
func (s *Server) reopen(digest [sha256.Size]byte, now time.Time) pairOutcome {
	store := s.opts.Pairing
	if store == nil {
		return pairOutcome{unavailable: true}
	}
	store.Lock()
	defer store.Unlock()
	redemption, held, err := store.Redemption("sha256:" + hex.EncodeToString(digest[:]))
	if err != nil {
		return pairOutcome{unavailable: true}
	}
	// Step 6, product_redemption: a redemption binds only while the
	// gateway's identities are those its grant named.
	if !held || redemption.SiteID != s.opts.SiteID || redemption.GatewayID != s.opts.GatewayID ||
		redemption.DeviceID != s.opts.DeviceID || redemption.GatewaySPKISHA256 != s.opts.Identity.SPKISHA256 {
		return pairOutcome{reason: ReasonUnauthenticated}
	}
	// Step 7, product_revocation.
	if store.ReopenRevoked(redemption) {
		return pairOutcome{reason: ReasonRevoked}
	}
	if !s.sessions.reserve(now) {
		return pairOutcome{bounded: true}
	}
	id, err := s.randomBytes(32)
	if err != nil {
		s.sessions.release()
		return pairOutcome{unavailable: true}
	}
	if !s.sessions.openProduct(id, s.opts.SiteID, digest, now, productGrant{
		customerID: redemption.CustomerID, role: redemption.Role, issuedAtMS: redemption.IssuedAtMS,
	}, s.revoked) {
		return pairOutcome{reason: ReasonRevoked}
	}
	return pairOutcome{sessionID: base64.StdEncoding.EncodeToString(id)}
}
