// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanapp

import (
	"crypto/sha256"
	"crypto/subtle"
	"sync"
	"time"
)

// Refusal reasons this version returns, from lan-app-api/v1's closed
// vocabulary.
const (
	ReasonMalformed       = "malformed"
	ReasonUnauthenticated = "unauthenticated"
	ReasonBindingMismatch = "binding_mismatch"
	ReasonSessionExpired  = "session_expired"
	ReasonNonceReused     = "nonce_reused"
	// Reasons the later endpoints answer; listed here so the status table is
	// the contract's whole table.
	ReasonProposalMismatch             = "proposal_mismatch"
	ReasonRuntimeDisclosureUnavailable = "runtime_disclosure_unavailable"
	ReasonRelayUnavailable             = "relay_unavailable"
	// ReasonRuntimeReadingsUnavailable refuses a readings traversal that
	// failed or yielded more than MaxReadingsRows rows.
	ReasonRuntimeReadingsUnavailable = "runtime_readings_unavailable"
)

// challengeRecord is one issued proposal challenge, bound to the key it was
// issued under. Nothing of it is durable: a restart forgets every record, so
// no challenge is accepted after one (lan-app-api/v1).
type challengeRecord struct {
	value    string
	spki     [sha256.Size]byte
	issuedAt time.Time
	used     bool
}

// challenges holds at most MaxChallenges records, each for at most
// ChallengeRetention, oldest first.
type challenges struct {
	mu      sync.Mutex
	order   []*challengeRecord
	byValue map[string]*challengeRecord
	perKey  map[[sha256.Size]byte]int
}

func newChallenges() *challenges {
	return &challenges{byValue: map[string]*challengeRecord{}, perKey: map[[sha256.Size]byte]int{}}
}

// prune forgets records past their retention and, beyond the cap, the
// oldest.
func (c *challenges) prune(now time.Time) {
	drop := 0
	for drop < len(c.order) && (now.Sub(c.order[drop].issuedAt) > ChallengeRetention || len(c.order)-drop > MaxChallenges) {
		record := c.order[drop]
		delete(c.byValue, record.value)
		if c.perKey[record.spki]--; c.perKey[record.spki] == 0 {
			delete(c.perKey, record.spki)
		}
		c.order[drop] = nil
		drop++
	}
	c.order = c.order[drop:]
}

// issue records value as issued under spki at now. It reports false only for
// a value already held, which 16 random bytes never repeat in practice.
func (c *challenges) issue(value string, spki [sha256.Size]byte, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, taken := c.byValue[value]; taken {
		return false
	}
	record := &challengeRecord{value: value, spki: spki, issuedAt: now}
	c.order = append(c.order, record)
	c.byValue[value] = record
	c.perKey[spki]++
	c.prune(now)
	return true
}

// presented is what a presentation found of the challenge it names, read and
// used up in one step under the store's lock.
type presented struct {
	// held reports a record of the value; mine, that it was issued to the
	// presenting key; used, that it was presented before this one.
	held, mine, used bool
	issuedAt         time.Time
	// keyHolds reports that the presenting key holds a record of some
	// challenge.
	keyHolds bool
}

// use reads the record of value for the key spki and, when it was issued to
// that key, uses it up. A presentation uses up its challenge whatever its
// outcome (lan-app-api/v1), so this runs before any check is judged, for
// every presentation whose challenge can be read; a record issued to another
// key is never touched.
func (c *challenges) use(value string, spki [sha256.Size]byte, now time.Time) presented {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune(now)
	var p presented
	record, held := c.byValue[value]
	p.held = held
	p.keyHolds = c.perKey[spki] > 0
	if held && subtle.ConstantTimeCompare(record.spki[:], spki[:]) == 1 {
		p.mine, p.used, p.issuedAt = true, record.used, record.issuedAt
		record.used = true
	}
	return p
}

// verdict judges steps 3 to 5 of the proposal-session table: binding (site
// and device, judged by the caller, and the challenge issued to this key),
// then live, then unused.
//
// A challenge the gateway holds no record of reads binding_mismatch when the
// key holds a record of another challenge, since the proof names a challenge
// not issued to it, and session_expired when the key holds none, as after a
// restart, which forgets every record.
func (p presented) verdict(bindingOK bool, now time.Time) string {
	switch {
	case !bindingOK:
		return ReasonBindingMismatch
	case p.held && !p.mine:
		return ReasonBindingMismatch
	case !p.held && p.keyHolds:
		return ReasonBindingMismatch
	case !p.held:
		return ReasonSessionExpired
	case now.Sub(p.issuedAt) > ChallengeLifetime:
		return ReasonSessionExpired
	case p.used:
		return ReasonNonceReused
	}
	return ""
}

// SessionKind is a session's kind under lan-app-api/v1.
type SessionKind string

const (
	// SessionProposal is a local proposal session: a transport credential
	// for proposal reads and replies only.
	SessionProposal SessionKind = "proposal"
	// SessionProduct is a product session, which pairing opens. Only it may
	// read site health and readings.
	SessionProduct SessionKind = "product"
)

// session is what the gateway stores of a session: its kind, site, client
// key and monotonic deadline, under the digest of its identifier, and of a
// product session its grant's customer, role and issued_at_ms. The
// identifier itself is never stored.
type session struct {
	kind     SessionKind
	siteID   string
	spki     [sha256.Size]byte
	issuedAt time.Time
	deadline time.Time
	product  productGrant
	requests bucket
	// replies are the replies this session queued, by client_nonce, kept for
	// its life (lan-app-api/v1 write deduplication).
	replies map[string]storedReply
}

// sessions holds at most MaxSessions live sessions, a reserved slot counted
// as one. Restart destroys them all.
type sessions struct {
	mu   sync.Mutex
	byID map[[sha256.Size]byte]*session
	// reserved counts the slots pairing holds for a product session while it
	// commits the grant's redemption.
	reserved int
}

func newSessions() *sessions {
	return &sessions{byID: map[[sha256.Size]byte]*session{}}
}

func (s *sessions) pruneLocked(now time.Time) {
	for id, held := range s.byID {
		if !now.Before(held.deadline) {
			delete(s.byID, id)
		}
	}
}

// productGrant is what a product session keeps of the grant that opened it.
type productGrant struct {
	customerID string
	role       string
	issuedAtMS int64
}

// open stores a new proposal session under the digest of id. It reports
// false when MaxSessions are live.
func (s *sessions) open(id []byte, kind SessionKind, siteID string, spki [sha256.Size]byte, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.openLocked(id, &session{kind: kind, siteID: siteID, spki: spki}, now)
}

func (s *sessions) openLocked(id []byte, held *session, now time.Time) bool {
	s.pruneLocked(now)
	if len(s.byID)+s.reserved >= MaxSessions {
		return false
	}
	s.insertLocked(id, held, now)
	return true
}

func (s *sessions) insertLocked(id []byte, held *session, now time.Time) {
	held.issuedAt, held.deadline, held.requests = now, now.Add(SessionLifetime), newBucket(SessionRequestBurst, now)
	s.byID[sha256.Sum256(id)] = held
}

// reserve holds a slot for a product session, so a session can follow the
// redemption commit. It reports false when MaxSessions are live or reserved.
// Every reservation ends in exactly one openProduct or release.
func (s *sessions) reserve(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	if len(s.byID)+s.reserved >= MaxSessions {
		return false
	}
	s.reserved++
	return true
}

// release gives back a reserved slot that no session took.
func (s *sessions) release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reserved--
}

// openProduct takes a reserved slot for a new product session for grant,
// unless revoked, read under the sessions' lock, revokes the grant; the slot
// is given back either way. destroyRevoked takes the same lock, so a
// revocation set applied at any point is either read here or destroys the
// session after it opens. It reports false when revoked.
func (s *sessions) openProduct(id []byte, siteID string, spki [sha256.Size]byte, now time.Time, grant productGrant, revoked func(customerID string, issuedAtMS int64) bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reserved--
	if revoked(grant.customerID, grant.issuedAtMS) {
		return false
	}
	s.insertLocked(id, &session{kind: SessionProduct, siteID: siteID, spki: spki, product: grant}, now)
	return true
}

// destroyRevoked destroys every product session whose grant revoked revokes.
// A proposal session is never affected.
func (s *sessions) destroyRevoked(revoked func(customerID string, issuedAtMS int64) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, held := range s.byID {
		if held.kind == SessionProduct && revoked(held.product.customerID, held.product.issuedAtMS) {
			delete(s.byID, id)
		}
	}
}

// authenticate judges a request's session, then its key: a session ID with no
// live session reads session_expired; a live session presented under another
// client key reads unauthenticated. limited reports a live, matching session
// over its request bound.
func (s *sessions) authenticate(id []byte, spki [sha256.Size]byte, now time.Time) (kind SessionKind, reason string, limited bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	held, ok := s.byID[sha256.Sum256(id)]
	if !ok || !now.Before(held.deadline) {
		return "", ReasonSessionExpired, false
	}
	if subtle.ConstantTimeCompare(held.spki[:], spki[:]) != 1 {
		return "", ReasonUnauthenticated, false
	}
	if !held.requests.take(SessionRequestBurst, SessionRequestsPerSecond, now) {
		return held.kind, "", true
	}
	return held.kind, "", false
}

// reply returns what the live session id keeps of the reply it queued under
// nonce. live is false once the session has ended.
func (s *sessions) reply(id []byte, nonce string) (stored storedReply, held, live bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.byID[sha256.Sum256(id)]
	if !ok {
		return storedReply{}, false, false
	}
	stored, held = session.replies[nonce]
	return stored, held, true
}

// replyRoom reports whether the live session id may queue another reply:
// it keeps fewer than MaxSessionReplies.
func (s *sessions) replyRoom(id []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.byID[sha256.Sum256(id)]
	return ok && len(session.replies) < MaxSessionReplies
}

// recordReply keeps a queued reply for the session's life.
func (s *sessions) recordReply(id []byte, nonce string, stored storedReply) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.byID[sha256.Sum256(id)]
	if !ok {
		return
	}
	if session.replies == nil {
		session.replies = map[string]storedReply{}
	}
	session.replies[nonce] = stored
}

// live counts live sessions.
func (s *sessions) live(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	return len(s.byID)
}
