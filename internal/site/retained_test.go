// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package site

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeRetainedStore is a store whose reads and writes a test scripts.
type fakeRetainedStore struct {
	mu      sync.Mutex
	data    []byte
	readErr error
	// writeErr fails every write while set.
	writeErr error
	// hold, while set, blocks each write until it is closed.
	hold     chan struct{}
	reads    int
	attempts int
	writes   [][]byte
}

func (s *fakeRetainedStore) Read() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads++
	if s.readErr != nil {
		return nil, s.readErr
	}
	return s.data, nil
}

func (s *fakeRetainedStore) Write(data []byte) error {
	s.mu.Lock()
	s.attempts++
	hold := s.hold
	s.mu.Unlock()
	if hold != nil {
		<-hold
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writeErr != nil {
		return s.writeErr
	}
	s.data = append([]byte(nil), data...)
	s.writes = append(s.writes, s.data)
	return nil
}

func (s *fakeRetainedStore) set(f func(s *fakeRetainedStore)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(s)
}

func (s *fakeRetainedStore) stored() (map[string]RetainedSources, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := decodeRetained(s.data)
	if err != nil {
		panic(err)
	}
	return entries, len(s.writes)
}

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

var retainedDevices = []string{"dev-a", "dev-b"}

// startRetained opens the store over a fresh registry and runs it until the
// test ends.
func startRetained(t *testing.T, store *fakeRetainedStore) (*Registry, *RetainedCritical) {
	t.Helper()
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
	t.Cleanup(func() {
		store.set(func(s *fakeRetainedStore) {
			if s.hold != nil {
				close(s.hold)
				s.hold = nil
			}
		})
		cancel()
		<-done
	})
	return registry, retained
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("never: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func projectStatuses(registry *Registry) map[string]SiteNode {
	health := NewProjector(registry, ProjectOptions{ExpectedDeviceIDs: retainedDevices, NodeTTL: NodeTTL}).
		Project(time.Now(), GatewayView{Status: SiteStatusHealthy})
	out := map[string]SiteNode{}
	for _, n := range health.Nodes {
		out[n.DeviceID] = n
	}
	return out
}

func storeOf(t *testing.T, entries map[string]RetainedSources) []byte {
	t.Helper()
	data, err := encodeRetained(entries)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// TestRetainedSourcesAreRestoredSeverityOnlyAndUnobserved: each source the
// store holds is restored for a configured device, which is projected
// critical, not observed and stale, with no reasons; an entry for any other
// device is discarded.
func TestRetainedSourcesAreRestoredSeverityOnlyAndUnobserved(t *testing.T) {
	store := &fakeRetainedStore{data: storeOf(t, map[string]RetainedSources{
		"dev-a":   {Heartbeat: true},
		"dev-b":   {Export: true},
		"retired": {Heartbeat: true, Export: true},
	})}
	registry, retained := startRetained(t, store)
	nodes := projectStatuses(registry)
	for _, deviceID := range retainedDevices {
		n := nodes[deviceID]
		if n.Status != SiteStatusCritical || n.GatewayObserved || !n.Stale || n.DegradationReasons != nil {
			t.Fatalf("%s = %+v, want critical, unobserved, stale, no reasons", deviceID, n)
		}
	}
	got, _ := registry.RetainedCritical([]string{"dev-a", "dev-b", "retired"})
	if _, ok := got["retired"]; ok {
		t.Fatal("an entry for a device not configured was restored")
	}
	if retained.Unavailable() {
		t.Fatal("a readable store is unavailable")
	}
	// A restore is not a change: the store already holds it.
	time.Sleep(50 * time.Millisecond)
	if _, writes := store.stored(); writes != 0 {
		t.Fatalf("%d writes after a restore with no change", writes)
	}
}

// TestEachRestoredSourceEndsOnlyByItsOwnReplacementRule: the next accepted
// heartbeat replaces the restored heartbeat source, and only a later export
// reading replaces the restored export source.
func TestEachRestoredSourceEndsOnlyByItsOwnReplacementRule(t *testing.T) {
	store := &fakeRetainedStore{data: storeOf(t, map[string]RetainedSources{
		"dev-a": {Heartbeat: true, Export: true},
	})}
	registry, _ := startRetained(t, store)
	registry.Upsert(NodeHeartbeat{DeviceID: "dev-a", Status: NodeStatusHealthy, LastSeenMS: 1})
	if n := projectStatuses(registry)["dev-a"]; n.Status != SiteStatusCritical || !n.GatewayObserved {
		t.Fatalf("after a healthy heartbeat with the export source restored: %+v, want observed and critical", n)
	}
	eventually(t, "the heartbeat's clearing is written", func() bool {
		entries, _ := store.stored()
		return entries["dev-a"] == RetainedSources{Export: true}
	})
	registry.UpsertPosture("dev-a", SiteNodePosture{ExportSeverity: ExportSeverityOK})
	if n := projectStatuses(registry)["dev-a"]; n.Status != SiteStatusHealthy {
		t.Fatalf("after an ok export reading: %+v, want healthy", n)
	}
	eventually(t, "the export's clearing is written", func() bool {
		entries, _ := store.stored()
		return len(entries) == 0
	})
}

// TestARestoreNeverReplacesAnObservationAcceptedSinceTheStart: a store read
// only after a heartbeat and an export reading were accepted restores
// neither source over them; each source is decided on its own.
func TestARestoreNeverReplacesAnObservationAcceptedSinceTheStart(t *testing.T) {
	store := &fakeRetainedStore{readErr: errors.New("unreadable")}
	registry, retained := startRetained(t, store)
	if !retained.Unavailable() {
		t.Fatal("an unreadable store is available")
	}
	registry.Upsert(NodeHeartbeat{DeviceID: "dev-a", Status: NodeStatusHealthy, LastSeenMS: 1})
	registry.UpsertPosture("dev-b", SiteNodePosture{ExportSeverity: ExportSeverityOK})
	store.set(func(s *fakeRetainedStore) {
		s.readErr = nil
		s.data = storeOf(t, map[string]RetainedSources{
			"dev-a": {Heartbeat: true, Export: true},
			"dev-b": {Heartbeat: true, Export: true},
		})
	})
	eventually(t, "the store reads", func() bool { return !retained.Unavailable() })
	got, _ := registry.RetainedCritical(retainedDevices)
	want := map[string]RetainedSources{"dev-a": {Export: true}, "dev-b": {Heartbeat: true}}
	if len(got) != len(want) || got["dev-a"] != want["dev-a"] || got["dev-b"] != want["dev-b"] {
		t.Fatalf("restored %v, want %v", got, want)
	}
	// The read that ends unreadability starts a write carrying the state.
	eventually(t, "the state held is written", func() bool {
		entries, _ := store.stored()
		return len(entries) == 2 && entries["dev-a"] == want["dev-a"] && entries["dev-b"] == want["dev-b"]
	})
}

// TestNoWriteStartsWhileTheStoreIsUnreadable: a change made while the store
// cannot be read is never written over it, and the read is retried no
// sooner than the bound after the previous one began.
func TestNoWriteStartsWhileTheStoreIsUnreadable(t *testing.T) {
	store := &fakeRetainedStore{readErr: errors.New("unreadable")}
	registry, retained := startRetained(t, store)
	registry.Upsert(NodeHeartbeat{DeviceID: "dev-a", Status: NodeStatusCritical, LastSeenMS: 1})
	time.Sleep(RetainedStoreBound + 300*time.Millisecond)
	store.mu.Lock()
	writes, reads := len(store.writes), store.reads
	store.mu.Unlock()
	if writes != 0 {
		t.Fatalf("%d writes while the store was unreadable", writes)
	}
	if reads < 2 || reads > 3 {
		t.Fatalf("%d reads in %v, want the start's and one or two paced retries", reads, RetainedStoreBound+300*time.Millisecond)
	}
	if !retained.Unavailable() {
		t.Fatal("an unreadable store is available")
	}
	if n := projectStatuses(registry)["dev-a"]; n.Status != SiteStatusCritical {
		t.Fatalf("projection waited on the store: %+v", n)
	}
}

// TestAFailedWriteLeavesTheStoreUnwrittenUntilAWriteOfTheStateCompletes:
// projection never waits; a failed write makes the store unavailable, and the
// retry that completes with the state held ends it.
func TestAFailedWriteLeavesTheStoreUnwrittenUntilAWriteOfTheStateCompletes(t *testing.T) {
	store := &fakeRetainedStore{writeErr: errors.New("disk full")}
	registry, retained := startRetained(t, store)
	registry.Upsert(NodeHeartbeat{DeviceID: "dev-a", Status: NodeStatusCritical, LastSeenMS: 1})
	if n := projectStatuses(registry)["dev-a"]; n.Status != SiteStatusCritical {
		t.Fatalf("projection waited on the store: %+v", n)
	}
	eventually(t, "a failed write makes the store unwritten", retained.Unavailable)
	store.set(func(s *fakeRetainedStore) { s.writeErr = nil })
	eventually(t, "a retried write ends unwritten", func() bool { return !retained.Unavailable() })
	if entries, _ := store.stored(); entries["dev-a"] != (RetainedSources{Heartbeat: true}) {
		t.Fatalf("stored %v", entries)
	}
}

// TestAWriteOutstandingPastItsBoundMakesTheStoreUnwritten: a write still
// outstanding at the bound has not failed; the store is unwritten until it,
// or a later write, completes with the state held.
func TestAWriteOutstandingPastItsBoundMakesTheStoreUnwritten(t *testing.T) {
	store := &fakeRetainedStore{hold: make(chan struct{})}
	registry, retained := startRetained(t, store)
	registry.Upsert(NodeHeartbeat{DeviceID: "dev-a", Status: NodeStatusCritical, LastSeenMS: 1})
	time.Sleep(RetainedStoreBound / 2)
	if retained.Unavailable() {
		t.Fatal("unwritten before the write bound")
	}
	eventually(t, "the bound makes the store unwritten", retained.Unavailable)
	store.set(func(s *fakeRetainedStore) { close(s.hold); s.hold = nil })
	eventually(t, "the write's completion ends unwritten", func() bool { return !retained.Unavailable() })
}

// TestAWriteOfAnOlderStateDoesNotEndUnwritten: a write that completes after
// the state changed since it began carries a state no longer held, so the
// store stays unwritten until a write of the state held completes.
func TestAWriteOfAnOlderStateDoesNotEndUnwritten(t *testing.T) {
	store := &fakeRetainedStore{hold: make(chan struct{})}
	registry, retained := startRetained(t, store)
	registry.Upsert(NodeHeartbeat{DeviceID: "dev-a", Status: NodeStatusCritical, LastSeenMS: 1})
	eventually(t, "the bound makes the store unwritten", retained.Unavailable)
	registry.UpsertPosture("dev-b", SiteNodePosture{ExportSeverity: ExportSeverityCritical})
	// Release the first write and hold the next one.
	next := make(chan struct{})
	store.set(func(s *fakeRetainedStore) { close(s.hold); s.hold = next })
	eventually(t, "the first write completes", func() bool { _, writes := store.stored(); return writes == 1 })
	time.Sleep(100 * time.Millisecond)
	if !retained.Unavailable() {
		t.Fatal("a write of an older state ended unwritten")
	}
	store.set(func(s *fakeRetainedStore) { close(s.hold); s.hold = nil })
	eventually(t, "the write of the state held ends unwritten", func() bool { return !retained.Unavailable() })
	if entries, _ := store.stored(); len(entries) != 2 {
		t.Fatalf("stored %v, want both devices", entries)
	}
}

// TestEveryWriteCarriesEveryConfiguredDevicesSources: a write holds each
// configured device with a source in force, and a source cleared is written
// cleared.
func TestEveryWriteCarriesEveryConfiguredDevicesSources(t *testing.T) {
	store := &fakeRetainedStore{}
	registry, _ := startRetained(t, store)
	registry.Upsert(NodeHeartbeat{DeviceID: "dev-a", Status: NodeStatusCritical, LastSeenMS: 1})
	registry.UpsertPosture("dev-b", SiteNodePosture{ExportSeverity: ExportSeverityCritical})
	eventually(t, "both devices are written", func() bool {
		entries, _ := store.stored()
		return entries["dev-a"] == RetainedSources{Heartbeat: true} && entries["dev-b"] == RetainedSources{Export: true}
	})
	registry.Upsert(NodeHeartbeat{DeviceID: "dev-a", Status: NodeStatusDegraded, LastSeenMS: 2})
	eventually(t, "the cleared source is written", func() bool {
		entries, _ := store.stored()
		_, a := entries["dev-a"]
		return !a && entries["dev-b"] == RetainedSources{Export: true}
	})
}

// TestStopWaitsForTheOutstandingWrite: the stop's idle channel closes only
// once no write of the store is outstanding, and no write starts after it.
func TestStopWaitsForTheOutstandingWrite(t *testing.T) {
	store := &fakeRetainedStore{hold: make(chan struct{})}
	registry, retained := startRetained(t, store)
	registry.Upsert(NodeHeartbeat{DeviceID: "dev-a", Status: NodeStatusCritical, LastSeenMS: 1})
	time.Sleep(50 * time.Millisecond)
	idle := retained.Stop()
	registry.UpsertPosture("dev-b", SiteNodePosture{ExportSeverity: ExportSeverityCritical})
	select {
	case <-idle:
		t.Fatal("idle while a write is outstanding")
	case <-time.After(100 * time.Millisecond):
	}
	store.set(func(s *fakeRetainedStore) { close(s.hold); s.hold = nil })
	select {
	case <-idle:
	case <-time.After(5 * time.Second):
		t.Fatal("never idle after the write completed")
	}
	time.Sleep(50 * time.Millisecond)
	if entries, writes := store.stored(); writes != 1 || len(entries) != 1 {
		t.Fatalf("after the stop: %d writes holding %v, want only the first", writes, entries)
	}
}

// TestStopBeforeRunIsIdle: a stop decided before the store's loop starts has
// nothing outstanding.
func TestStopBeforeRunIsIdle(t *testing.T) {
	retained, err := NewRetainedCritical(RetainedCriticalOptions{
		Registry: NewRegistry(), Store: &fakeRetainedStore{}, Devices: retainedDevices, Logger: quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-retained.Stop():
	case <-time.After(time.Second):
		t.Fatal("not idle")
	}
}

// TestACorruptStoreIsUnreadable: anything that does not parse to a
// consistent state is refused whole, never read as partly empty.
func TestACorruptStoreIsUnreadable(t *testing.T) {
	for name, body := range map[string]string{
		"not json":           `{`,
		"trailing data":      `{"v":1,"devices":[]} {}`,
		"trailing brace":     `{"v":1,"devices":[]}}`,
		"trailing brackets":  `{"v":1,"devices":[{"device_id":"dev-a","heartbeat":true}]}]]`,
		"another version":    `{"v":2,"devices":[]}`,
		"no devices member":  `{"v":1}`,
		"unknown member":     `{"v":1,"devices":[],"x":1}`,
		"entry member":       `{"v":1,"devices":[{"device_id":"dev-a","heartbeat":true,"reasons":[]}]}`,
		"empty device":       `{"v":1,"devices":[{"device_id":"","heartbeat":true}]}`,
		"no source in force": `{"v":1,"devices":[{"device_id":"dev-a"}]}`,
		"duplicate device":   `{"v":1,"devices":[{"device_id":"dev-a","heartbeat":true},{"device_id":"dev-a","export":true}]}`,
		"wrong type":         `{"v":1,"devices":[{"device_id":"dev-a","heartbeat":"true"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeRetained([]byte(body)); err == nil {
				t.Fatalf("%s decoded", body)
			}
			store := &fakeRetainedStore{data: []byte(body)}
			registry, retained := startRetained(t, store)
			if !retained.Unavailable() {
				t.Fatal("a corrupt store is available")
			}
			if got, _ := registry.RetainedCritical(retainedDevices); len(got) != 0 {
				t.Fatalf("a corrupt store restored %v", got)
			}
		})
	}
	if entries, err := decodeRetained(nil); err != nil || len(entries) != 0 {
		t.Fatalf("a store that does not exist: %v, %v", entries, err)
	}
}

// TestAnUnwrittenStoreIsRetriedAtTheCadenceNotPerChange: while writes fail,
// changes keep arriving, and a write is retried no sooner than the bound after
// the previous attempt began, never once per change.
func TestAnUnwrittenStoreIsRetriedAtTheCadenceNotPerChange(t *testing.T) {
	store := &fakeRetainedStore{writeErr: errors.New("disk full")}
	registry, retained := startRetained(t, store)
	start := time.Now()
	registry.Upsert(NodeHeartbeat{DeviceID: "dev-a", Status: NodeStatusCritical, LastSeenMS: 1})
	eventually(t, "a failed write makes the store unwritten", retained.Unavailable)
	for i := 0; time.Since(start) < RetainedStoreBound+300*time.Millisecond; i++ {
		status := NodeStatusCritical
		if i%2 == 1 {
			status = NodeStatusDegraded
		}
		registry.Upsert(NodeHeartbeat{DeviceID: "dev-a", Status: status, LastSeenMS: int64(i + 2)})
		time.Sleep(10 * time.Millisecond)
	}
	store.mu.Lock()
	attempts := store.attempts
	store.mu.Unlock()
	if attempts > 2 {
		t.Fatalf("%d write attempts in %s of changes, want at most 2 at the %s cadence", attempts, RetainedStoreBound+300*time.Millisecond, RetainedStoreBound)
	}
}

// TestADiscardedEntryIsLogged: an entry for a device not configured is not
// restored, and the discard is logged with the device.
func TestADiscardedEntryIsLogged(t *testing.T) {
	var logs bytes.Buffer
	var mu sync.Mutex
	store := &fakeRetainedStore{data: storeOf(t, map[string]RetainedSources{"retired": {Heartbeat: true}})}
	registry := NewRegistry()
	retained, err := NewRetainedCritical(RetainedCriticalOptions{
		Registry: registry, Store: store, Devices: retainedDevices,
		Logger: slog.New(slog.NewTextHandler(lockedWriter{&mu, &logs}, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- retained.Run(ctx) }()
	defer func() { cancel(); <-done }()
	eventually(t, "the discard is logged", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return strings.Contains(logs.String(), "discarded") && strings.Contains(logs.String(), "retired")
	})
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}
