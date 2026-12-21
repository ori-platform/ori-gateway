// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package appnotice

import (
	"testing"
	"time"
)

// TestStateNeverWaitsOnAWrite holds the store's lock as a commit hung on its
// write would, and checks that State, which site health reads, still answers
// with the state the store last published.
func TestStateNeverWaitsOnAWrite(t *testing.T) {
	s := Open(t.TempDir(), time.Now)
	if !s.Available() {
		t.Fatal("the store opened unavailable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	done := make(chan string, 1)
	go func() { done <- s.State("dev-01") }()
	select {
	case got := <-done:
		if got != StateAvailable {
			t.Fatalf("State read %q while the lock was held, want %q", got, StateAvailable)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("State waited on a lock a store write holds")
	}
}
