// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package posture

import (
	"syscall"
	"testing"
	"time"
)

func processCPU(t *testing.T) time.Duration {
	t.Helper()
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		t.Fatal(err)
	}
	return time.Duration(usage.Utime.Nano() + usage.Stime.Nano())
}

// TestACancelledRunWaitsIdleForItsOutstandingWrite: a run cancelled while a
// write is outstanding waits for it without spinning on the cancellation.
func TestACancelledRunWaitsIdleForItsOutstandingWrite(t *testing.T) {
	store := &controlledStore{block: make(chan struct{})}
	svc, cancel, done := startService(t, store)
	svc.Handle("ori/"+device+"/runtime/posture", signedRecord(device, 1, 1, time.Now().UnixMilli()))
	eventually(t, "the write to start", func() bool { store.mu.Lock(); defer store.mu.Unlock(); return len(store.writes) == 1 })
	svc.Stop()
	cancel()
	time.Sleep(20 * time.Millisecond)
	before := processCPU(t)
	time.Sleep(300 * time.Millisecond)
	used := processCPU(t) - before
	close(store.block)
	<-done
	done <- nil // the cleanup waits on done too
	if used > 30*time.Millisecond {
		t.Fatalf("the run used %s of CPU in 300 ms waiting for its write", used)
	}
}
