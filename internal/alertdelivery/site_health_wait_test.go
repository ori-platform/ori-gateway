// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package alertdelivery

import (
	"net/http"
	"testing"
	"time"
)

// answersWithin calls read and fails unless it returns within a bound, while
// the caller holds a lock a hung write would.
func answersWithin(t *testing.T, what string, read func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		read()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("%s waited on a lock a store write holds", what)
	}
}

// TestSiteHealthReadsNeverWaitOnAWrite holds the store's lock as a commit
// hung on its sync would, and the forwarder's, which a dispatch holds while it
// asks the store about holds, and checks that every read site health makes
// still answers.
func TestSiteHealthReadsNeverWaitOnAWrite(t *testing.T) {
	h := newForwardHarness(t, 8, func(w http.ResponseWriter, _ *http.Request, digest string) {
		answerJSON(w, http.StatusOK, "accepted", "", digest)
	})
	record := testRecords(t)[0]
	device, _ := form(record)
	h.commit(t, device, record)
	before := h.store.Custody(device)
	if before.QueuedCount != 1 {
		t.Fatalf("custody holds %d records, want 1", before.QueuedCount)
	}

	h.store.mu.Lock()
	answersWithin(t, "Custody", func() {
		if got := h.store.Custody(device); got.QueuedCount != before.QueuedCount {
			t.Errorf("Custody read %d queued while the lock was held, want %d", got.QueuedCount, before.QueuedCount)
		}
	})
	answersWithin(t, "Rejections", func() { h.store.Rejections(device) })
	h.store.mu.Unlock()

	h.fwd.mu.Lock()
	answersWithin(t, "UnauthenticatedRefusals", func() { h.fwd.UnauthenticatedRefusals(device) })
	h.fwd.mu.Unlock()
}
