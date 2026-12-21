// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package viewlock

import (
	"sync"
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

// TestTheViewIsBuiltUnderTheLock: build runs before the lock is released, so
// no other section can change the state between it and the view.
func TestTheViewIsBuiltUnderTheLock(t *testing.T) {
	var m Mutex[bool]
	m.Init(func() bool {
		if m.mu.TryLock() {
			m.mu.Unlock()
			return false
		}
		return true
	})
	sections := 0
	m.Lock()
	sections++
	m.Unlock()
	if !m.View() || sections != 1 {
		t.Fatal("the view was built after the lock was released")
	}
}

// TestAPanickingBuildReleasesTheLock: a build that panics still unlocks the
// mutex, so the next section does not hang.
func TestAPanickingBuildReleasesTheLock(t *testing.T) {
	var m Mutex[int]
	fail := false
	m.Init(func() int {
		if fail {
			panic("build")
		}
		return 1
	})
	func() {
		defer func() { _ = recover() }()
		m.Lock()
		fail = true
		m.Unlock()
	}()
	if !m.mu.TryLock() {
		t.Fatal("a panicking build left the lock held")
	}
	m.mu.Unlock()
}

// TestViewsReadDuringWritesAreWhole: under -race, readers racing a writer
// see only whole views, each one a section published.
func TestViewsReadDuringWritesAreWhole(t *testing.T) {
	type pair struct{ a, b int }
	var m Mutex[pair]
	state := pair{}
	m.Init(func() pair { return state })
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 1000 {
				if v := m.View(); v.a != v.b {
					t.Errorf("a torn view %+v", v)
					return
				}
			}
		})
	}
	for i := range 1000 {
		m.Lock()
		state.a = i
		state.b = i
		m.Unlock()
	}
	wg.Wait()
	if got := m.Publications(); got != 1001 {
		t.Fatalf("%d views published, want 1001", got)
	}
}
