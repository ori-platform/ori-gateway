// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanpair

import (
	"sync"

	"github.com/ori-platform/ori-gateway/internal/cloudhop"
)

// Revocations is the site's revocation set of the latest stored site_binding
// answer, in memory only, under lan-app-api/v1 *Revocation*. Until an answer
// with revocations_complete true, and from one with it false until such an
// answer, it holds no complete set and every grant reads revoked.
type Revocations struct {
	mu       sync.Mutex
	complete bool
	before   map[string]int64
}

// Apply replaces the held set with a stored answer's: the site's whole
// current set, never a change since an earlier one.
func (r *Revocations) Apply(entries []cloudhop.Revocation, complete bool) {
	before := make(map[string]int64, len(entries))
	for _, e := range entries {
		before[e.CustomerID] = e.IssuedBeforeMS
	}
	r.mu.Lock()
	r.complete, r.before = complete, before
	r.mu.Unlock()
}

// Revoked reports whether a grant issued to customerID at issuedAtMS, on the
// backend's clock, is revoked: always while no complete set is held, and
// otherwise when an entry for customerID has issuedAtMS below its
// issued_before_ms. Both times are the backend's, so no trusted time is
// needed.
func (r *Revocations) Revoked(customerID string, issuedAtMS int64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.complete {
		return true
	}
	before, ok := r.before[customerID]
	return ok && issuedAtMS < before
}
