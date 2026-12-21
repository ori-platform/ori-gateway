// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package appnotice

import (
	"testing"
	"time"
)

// TestStateNeverWaitsOnAWrite holds the store's lock as a commit hung on its
// write would, and checks that State, which site health reads, still answers
// with the state the store last published: full for a device holding its
// bound, available for one holding nothing.
func TestStateNeverWaitsOnAWrite(t *testing.T) {
	s := seed(t, t.TempDir(), []run{{FirstSeq: 1, LastSeq: MaxPerDevice, Notice: KindOptional}})
	if !s.Available() {
		t.Fatal("the store opened unavailable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for device, want := range map[string]string{corpusDevice: StateFull, "site-a-edge-02": StateAvailable} {
		done := make(chan string, 1)
		go func() { done <- s.State(device) }()
		select {
		case got := <-done:
			if got != want {
				t.Fatalf("State(%s) read %q while the lock was held, want %q", device, got, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("State waited on a lock a store write holds")
		}
	}
}
