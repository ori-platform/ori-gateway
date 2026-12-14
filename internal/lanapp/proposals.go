// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanapp

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"

	"github.com/ori-platform/ori-gateway/internal/lanrelay"
)

// ProposalSource is what GET /lan/v1/proposals reads: the open projections,
// and the runtime's fresh disclosure decision for a key and a set of them.
type ProposalSource interface {
	Candidates() []lanrelay.Proposal
	Disclose(ctx context.Context, spkiDigest string, ids []string) (lanrelay.Decision, error)
}

// proposalsRead serves GET /lan/v1/proposals under lan-app-api/v1: no
// metadata, not even a count, before the runtime's fresh disclosure decision
// for the presented key and each returned proposal.
func (s *Server) proposalsRead(w http.ResponseWriter, r *http.Request) {
	if !s.sessionGate(w, r, noQuery, true) {
		return
	}
	digest, _, ok := peer(r)
	if !ok {
		s.refuse(w, ReasonUnauthenticated)
		return
	}
	if s.opts.Proposals == nil {
		s.refuse(w, ReasonRuntimeDisclosureUnavailable)
		return
	}
	candidates := s.opts.Proposals.Candidates()
	if r.Context().Err() != nil {
		// The run decided to stop during the read: a bare 503.
		s.refuseUnavailable(w)
		return
	}
	proposals := make([]map[string]any, 0)
	if len(candidates) > lanrelay.MaxListed {
		// v1 has no proposal cursor: no count and no partial page.
		s.refuse(w, ReasonRuntimeDisclosureUnavailable)
		return
	}
	if len(candidates) > 0 {
		ids := make([]string, len(candidates))
		for i, c := range candidates {
			ids[i] = c.ProposalID
		}
		decision, err := s.opts.Proposals.Disclose(r.Context(), "sha256:"+hex.EncodeToString(digest[:]), ids)
		if r.Context().Err() != nil {
			// The run decided to stop: a stopping gateway answers a bare 503.
			s.refuseUnavailable(w)
			return
		}
		switch {
		case errors.Is(err, lanrelay.ErrBound):
			// The gateway's own disclosure bound, as a request rate or count
			// bound: a bare 429.
			s.refuseBound(w)
			return
		case errors.Is(err, lanrelay.ErrFault):
			// A fault of the gateway's own, its signing clock stopped at the
			// stop decision included: a bare 503.
			s.refuseUnavailable(w)
			return
		case err != nil:
			s.refuse(w, ReasonRuntimeDisclosureUnavailable)
			return
		}
		allowed := make(map[string]bool, len(decision.Allowed))
		for _, id := range decision.Allowed {
			allowed[id] = true
		}
		// The candidates are read again after the decision, so a proposal
		// closed or expired while the runtime was asked is not listed.
		current := s.opts.Proposals.Candidates()
		if r.Context().Err() != nil {
			s.refuseUnavailable(w)
			return
		}
		for _, c := range current {
			if !allowed[c.ProposalID] {
				continue
			}
			proposals = append(proposals, map[string]any{
				"proposal_id": c.ProposalID, "created_at_ms": c.CreatedAtMS, "expires_at_ms": c.ExpiresAtMS,
				"summary": c.Summary, "authority_snapshot_digest": c.AuthoritySnapshotDigest,
				"identity_epoch": decision.IdentityEpoch,
			})
		}
	}
	writeJSON(w, map[string]any{"v": 1, "site_id": s.opts.SiteID, "device_id": s.opts.DeviceID, "proposals": proposals})
}
