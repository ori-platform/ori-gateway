// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package site

import (
	"context"
	"syscall"
	"testing"
	"time"
)

// processCPU is the process's user and system CPU time so far.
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
	store := &fakeRetainedStore{hold: make(chan struct{})}
	registry := NewRegistry()
	retained, err := NewRetainedCritical(RetainedCriticalOptions{
		Registry: registry, Store: store, Devices: retainedDevices, Logger: quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- retained.Run(ctx) }()
	registry.Upsert(NodeHeartbeat{DeviceID: "dev-a", Status: NodeStatusCritical, LastSeenMS: 1})
	time.Sleep(50 * time.Millisecond)
	retained.Stop()
	cancel()
	time.Sleep(20 * time.Millisecond)
	before := processCPU(t)
	time.Sleep(300 * time.Millisecond)
	used := processCPU(t) - before
	store.set(func(s *fakeRetainedStore) { close(s.hold); s.hold = nil })
	<-done
	if used > 30*time.Millisecond {
		t.Fatalf("the run used %s of CPU in 300 ms waiting for its write", used)
	}
}
