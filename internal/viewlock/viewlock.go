// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package viewlock is a mutex that publishes a view of the state it guards
// each time it is released. A store that holds its lock across a disk write
// uses it for the state site health reports: a reader takes the view, never
// the lock, so it never waits on the write.
package viewlock

import (
	"sync"
	"sync/atomic"
)

// Mutex is a sync.Mutex whose Unlock first publishes the view build returns,
// with the lock still held. Every section under the lock therefore ends with
// a published view, whichever path releases it.
type Mutex[V any] struct {
	mu    sync.Mutex
	build func() V
	view  atomic.Pointer[V]
	// published counts the views published, so a test can bound how many
	// sections a caller takes.
	published atomic.Uint64
}

// Init sets build and publishes the first view. It is called once, before
// the mutex is shared.
func (m *Mutex[V]) Init(build func() V) {
	m.Lock()
	m.build = build
	m.Unlock()
}

// Lock locks the mutex.
func (m *Mutex[V]) Lock() { m.mu.Lock() }

// Unlock publishes the view, then unlocks the mutex, even when build
// panics.
func (m *Mutex[V]) Unlock() {
	defer m.mu.Unlock()
	if m.build != nil {
		v := m.build()
		m.view.Store(&v)
		m.published.Add(1)
	}
}

// Publications is the number of views published since Init.
func (m *Mutex[V]) Publications() uint64 { return m.published.Load() }

// View is the view the last Unlock published, read without the lock, or the
// zero view before Init.
func (m *Mutex[V]) View() V {
	if v := m.view.Load(); v != nil {
		return *v
	}
	var zero V
	return zero
}
