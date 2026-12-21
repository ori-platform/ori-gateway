// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"path/filepath"
	"testing"
	"time"
)

// statusAnswersWithin calls read and fails unless it returns within a bound,
// while the caller holds a lock a hung write would.
func statusAnswersWithin(t *testing.T, what string, read func()) {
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

// TestDeliveryStatusNeverWaitsOnAWrite holds the queue's lock, and then a
// lane's, as a write that hangs on the disk would, and checks that Status,
// which site health reads, still answers.
func TestDeliveryStatusNeverWaitsOnAWrite(t *testing.T) {
	q := openTestQueueAt(t, filepath.Join(t.TempDir(), "queue"), 100, 1<<20)
	worker, err := NewDeliveryWorker(q, fakeAuthorityChannel(t, newFakeAuthority()), &fakeAuthoritySink{}, DeliveryWorkerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	lane := worker.lane(LaneKey{Device: "site-a-edge-01", Lane: LaneEvidence})

	q.mu.Lock()
	statusAnswersWithin(t, "Status, with the queue's lock held,", func() { worker.Status() })
	q.mu.Unlock()

	lane.mu.Lock()
	statusAnswersWithin(t, "Status, with a lane's lock held,", func() { worker.Status() })
	lane.mu.Unlock()
}
