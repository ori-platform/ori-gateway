// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package alertdelivery

import (
	"context"
	"net/http"
	"sync"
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

// TestADispatchTakesOneStoreSection: a dispatch tick judges every record's
// hold in the one store section its list takes, so the store's site-health
// view is built once per tick, not once per record.
func TestADispatchTakesOneStoreSection(t *testing.T) {
	h := newForwardHarness(t, 64, func(w http.ResponseWriter, _ *http.Request, digest string) {
		answerJSON(w, http.StatusOK, "accepted", "", digest)
	})
	records := testRecords(t)
	if len(records) < 2 {
		t.Fatalf("corpus holds %d records, want at least 2", len(records))
	}
	for _, record := range records {
		e := h.commit(t, "", record)
		if _, err := h.store.Hold(e.Digest, "not_owned"); err != nil {
			t.Fatal(err)
		}
		h.fwd.pending[e.Digest] = &attempt{next: h.clock.now().Add(time.Hour)}
	}
	before := h.store.mu.Publications()
	var wg sync.WaitGroup
	h.fwd.dispatch(context.Background(), &wg)
	wg.Wait()
	if got := h.store.mu.Publications() - before; got != 1 {
		t.Fatalf("a dispatch of %d held records took %d store sections, want 1", len(records), got)
	}
	if h.hits.Load() != 0 {
		t.Fatalf("a record backing off on a live hold was sent %d times", h.hits.Load())
	}
}
