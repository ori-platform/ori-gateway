// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanapp

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"time"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"

	"github.com/ori-platform/ori-gateway/internal/lanrelay"
	"github.com/ori-platform/ori-gateway/internal/transportsec"
)

// The reply path's parts: /lan/v1/proposals/{proposal_id}/replies.
const (
	replyPathPrefix = PathProposals + "/"
	replyPathSuffix = "/replies"
)

// ReplyRelay is what POST /lan/v1/proposals/{proposal_id}/replies relays
// through: a durable outbox that queues an unsigned relay, as
// lanrelay.UnsignedReply builds it, or reports that it cannot.
type ReplyRelay interface {
	CommitReply(unsigned []byte) error
}

// replyMembers are a lan-app-api/v2 reply body's members, exactly.
var replyMembers = []string{
	"v", "site_id", "device_id", "identity_epoch", "proposal_id",
	"authority_snapshot_digest", "reply", "client_nonce", "app_signatures",
}

var replyProposalID = regexp.MustCompile(`^[A-Z0-9]{8}$`)

// parsedReply is a reply body whose shape has passed.
type parsedReply struct {
	siteID, deviceID, proposalID, clientNonce string
}

// parseReply applies check 1, http_shape, to a reply body: exactly the
// members of lan-app-api/v2's reply under gateway-api/v2's strict member
// rule, v the integer 2, and every member but app_signatures in v1's form.
// app_signatures need only be present; the gateway judges nothing of it.
func parseReply(body []byte) (parsedReply, bool) {
	var out parsedReply
	members, err := canonicaljson.DecodeStrict(body, &canonicaljson.Shape{Members: replyMembers, Required: replyMembers})
	if err != nil || len(members) != len(replyMembers) {
		return out, false
	}
	if strings.TrimSpace(string(members["v"])) != "2" {
		return out, false
	}
	text := map[string]string{}
	for _, name := range []string{"site_id", "device_id", "identity_epoch", "proposal_id", "authority_snapshot_digest", "reply", "client_nonce"} {
		var value string
		if !isJSONString(members[name]) || json.Unmarshal(members[name], &value) != nil || value == "" {
			return out, false
		}
		text[name] = value
	}
	if _, ok := canonicalBase64(text["identity_epoch"], 16); !ok {
		return out, false
	}
	if _, ok := canonicalBase64(text["client_nonce"], 16); !ok {
		return out, false
	}
	if !replyProposalID.MatchString(text["proposal_id"]) || !spkiDigestPattern.MatchString(text["authority_snapshot_digest"]) {
		return out, false
	}
	if text["reply"] != "yes" && text["reply"] != "no" {
		return out, false
	}
	out.siteID, out.deviceID, out.proposalID, out.clientNonce = text["site_id"], text["device_id"], text["proposal_id"], text["client_nonce"]
	return out, true
}

// replyPathID returns the proposal_id segment of a reply path, as sent, when
// path is one.
func replyPathID(path string) (string, bool) {
	rest, ok := strings.CutPrefix(path, replyPathPrefix)
	if !ok {
		return "", false
	}
	id, ok := strings.CutSuffix(rest, replyPathSuffix)
	if !ok || strings.Contains(id, "/") {
		return "", false
	}
	return id, true
}

// storedReply is what a session keeps of a reply it queued: the digest of its
// exact request bytes and its proposal, for an exact retry.
type storedReply struct {
	body       [sha256.Size]byte
	proposalID string
}

// proposalReply serves POST /lan/v1/proposals/{proposal_id}/replies under
// lan-app-api/v1's reply checks, in order, with lan-app-api/v2's reply. Its
// success means only that the relay is durably queued: never approved.
func (s *Server) proposalReply(w http.ResponseWriter, r *http.Request, pathID string) {
	if r.Method != http.MethodPost {
		s.refuseMethod(w, http.MethodPost)
		return
	}
	digest, _, ok := peer(r)
	spki, spkiOK := transportsec.LanAppPeerSPKI(r)
	if !ok || !spkiOK {
		s.refuse(w, ReasonUnauthenticated)
		return
	}
	// Check 1, http_shape: the body bound before it is parsed, the reply's
	// form, the path's proposal_id form, and a relay the gateway could
	// publish.
	body, ok := readBody(r, lanrelay.MaxReplyBody)
	if !ok {
		s.refuse(w, ReasonMalformed)
		return
	}
	reply, ok := parseReply(body)
	if !ok || !replyProposalID.MatchString(pathID) {
		s.refuse(w, ReasonMalformed)
		return
	}
	unsigned, err := lanrelay.UnsignedReply(body, spki)
	if err != nil {
		s.refuse(w, ReasonMalformed)
		return
	}
	// Checks 2 and 3, http_session and http_key_proof: a live session, then
	// the same client key. Either session kind may relay a reply.
	id, ok := bearerSession(r)
	if !ok {
		s.refuse(w, ReasonUnauthenticated)
		return
	}
	now := s.now()
	_, reason, limited := s.sessions.authenticate(id, digest, now)
	switch {
	case reason != "":
		s.refuse(w, reason)
		return
	case limited:
		s.refuseBound(w)
		return
	}
	// Check 4, http_binding: the signed site and device are the gateway's,
	// and the signed proposal is the path's.
	if reply.siteID != s.opts.SiteID || reply.deviceID != s.opts.DeviceID || reply.proposalID != pathID {
		s.refuse(w, ReasonProposalMismatch)
		return
	}

	// The lookup, the commit and the record are one step, so two copies of
	// one write never both reach the outbox.
	s.replyMu.Lock()
	defer s.replyMu.Unlock()
	bodyDigest := sha256.Sum256(body)
	// Checks 5 and 6, http_exact_retry and http_nonce_conflict: a nonce this
	// session already queued returns its stored result for the same bytes
	// and proposal, before any relay, and is refused otherwise.
	stored, held, live := s.sessions.reply(id, reply.clientNonce)
	if !live {
		s.refuse(w, ReasonSessionExpired)
		return
	}
	if held {
		if stored.body == bodyDigest && stored.proposalID == pathID {
			s.writeQueued(w, reply)
			return
		}
		s.refuse(w, ReasonNonceReused)
		return
	}
	// The gateway's own bounds on new relays: the replies one session may
	// hold, and the per-proposal rate.
	if !s.sessions.replyRoom(id) || !s.proposalL.allow(pathID, now) {
		s.refuseBound(w)
		return
	}
	// Check 7, http_outbox: committed durably before queued, or
	// relay_unavailable.
	if s.opts.Replies == nil || s.opts.Replies.CommitReply(unsigned) != nil {
		s.refuse(w, ReasonRelayUnavailable)
		return
	}
	// The relay is queued: the session keeps its nonce for its life, so a
	// retry is answered from here and never relayed again.
	s.sessions.recordReply(id, reply.clientNonce, storedReply{body: bodyDigest, proposalID: pathID})
	s.writeQueued(w, reply)
}

// writeQueued answers a queued relay: exactly status queued, proposal_id and
// client_nonce. It never answers approved, accepted or an authority record.
func (s *Server) writeQueued(w http.ResponseWriter, reply parsedReply) {
	writeJSON(w, map[string]any{"status": "queued", "proposal_id": reply.proposalID, "client_nonce": reply.clientNonce})
}

// proposalLimiter bounds new relays per proposal: a token bucket for each
// proposal_id, at most MaxReplyProposals held. A bucket that has refilled
// holds no more than a new one, so it is forgotten first.
type proposalLimiter struct {
	buckets map[string]*bucket
}

func newProposalLimiter() *proposalLimiter {
	return &proposalLimiter{buckets: map[string]*bucket{}}
}

// allow spends one of the proposal's tokens. It is called under the server's
// reply lock.
func (l *proposalLimiter) allow(proposalID string, now time.Time) bool {
	b, ok := l.buckets[proposalID]
	if !ok {
		if len(l.buckets) >= MaxReplyProposals {
			for id, held := range l.buckets {
				held.refill(ProposalReplyBurst, ProposalRepliesPerSecond, now)
				if held.tokens >= ProposalReplyBurst {
					delete(l.buckets, id)
				}
			}
		}
		if len(l.buckets) >= MaxReplyProposals {
			return false
		}
		fresh := newBucket(ProposalReplyBurst, now)
		b = &fresh
		l.buckets[proposalID] = b
	}
	return b.take(ProposalReplyBurst, ProposalRepliesPerSecond, now)
}
