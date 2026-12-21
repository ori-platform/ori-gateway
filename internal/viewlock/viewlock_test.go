// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package viewlock

import (
	"testing"
	"time"
)

func TestEveryUnlockPublishesTheView(t *testing.T) {
	var m Mutex[int]
	state := 1
	m.Init(func() int { return state })
	if got := m.View(); got != 1 {
		t.Fatalf("Init published %d, want 1", got)
	}
	m.Lock()
	state = 2
	m.Unlock()
	if got := m.View(); got != 2 {
		t.Fatalf("Unlock published %d, want 2", got)
	}
}

func TestTheViewIsReadWhileTheLockIsHeld(t *testing.T) {
	var m Mutex[int]
	m.Init(func() int { return 7 })
	m.Lock()
	defer m.Unlock()
	done := make(chan int, 1)
	go func() { done <- m.View() }()
	select {
	case got := <-done:
		if got != 7 {
			t.Fatalf("View read %d while the lock was held, want 7", got)
		}
	case <-time.After(time.Second):
		t.Fatal("View waited on the lock")
	}
}

func TestTheViewBeforeInitIsZero(t *testing.T) {
	var m Mutex[int]
	held := 0
	m.Lock()
	held++
	m.Unlock()
	if got := m.View(); got != 0 || held != 1 {
		t.Fatalf("View before Init read %d, want 0", got)
	}
}
