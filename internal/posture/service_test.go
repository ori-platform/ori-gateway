// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package posture

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// testKeyA is the runtime-posture/v1 corpus's published test key A: its seed
// is SHA-256 of "ori runtime-posture/v1 posture A test key".
var testKeyA = func() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("ori runtime-posture/v1 posture A test key"))
	return ed25519.NewKeyFromSeed(seed[:])
}()

func testKey() Key {
	var k Key
	copy(k[:], testKeyA.Public().(ed25519.PublicKey))
	return k
}

// signedRecord builds a record's canonical bytes, signed under test key A.
func signedRecord(device string, boot, seq uint64, issuedMS int64) []byte {
	unsigned := fmt.Sprintf(`"alert_classes":[],"boot_generation":%d,"commissioned_binding":null,"deployment_profile":"production","device_id":%q,"issued_at_ms":%d,"key_identity":%q,"posture_seq":%d,"release":"2.5.1"`,
		boot, device, issuedMS, testKey().Identity(), seq)
	input := append(append([]byte(signingDomain), 0), "{"+unsigned+`,"v":1}`...)
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(testKeyA, input))
	return []byte("{" + unsigned + `,"signature":"` + sig + `","v":1}`)
}

// controlledStore blocks each write until released, and fails the writes
// and reads it is told to.
type controlledStore struct {
	mu         sync.Mutex
	data       []byte
	failWrites int
	failReads  int
	block      chan struct{}
	writes     []time.Time
	reads      []time.Time
}

func (s *controlledStore) Read() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads = append(s.reads, time.Now())
	if s.failReads > 0 {
		s.failReads--
		return nil, errors.New("unreadable")
	}
	return s.data, nil
}

func (s *controlledStore) Write(data []byte) error {
	s.mu.Lock()
	s.writes = append(s.writes, time.Now())
	block := s.block
	s.mu.Unlock()
	if block != nil {
		<-block
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failWrites > 0 {
		s.failWrites--
		return errors.New("write failed")
	}
	s.data = data
	return nil
}

const device = "site-a-edge-01"

func startService(t *testing.T, store *controlledStore) (*Service, context.CancelFunc, chan error) {
	t.Helper()
	svc, err := NewService(ServiceOptions{
		Pins:   Pins{Devices: []string{device}, Keys: map[string]Key{device: testKey()}},
		Store:  store,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- svc.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("Run did not end")
		}
	})
	return svc, cancel, done
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func stateOf(svc *Service) View { return svc.States()[device] }

// TestAnAcceptedRecordIsInForceOnlyOnceItsWriteCompletes holds the record's
// state back while its write is outstanding, then shows it current.
func TestAnAcceptedRecordIsInForceOnlyOnceItsWriteCompletes(t *testing.T) {
	store := &controlledStore{block: make(chan struct{})}
	svc, _, _ := startService(t, store)
	svc.Handle("ori/"+device+"/runtime/posture", signedRecord(device, 1, 1, time.Now().UnixMilli()))
	eventually(t, "the write to start", func() bool { store.mu.Lock(); defer store.mu.Unlock(); return len(store.writes) == 1 })
	if got := stateOf(svc); got.State != StateUnknown || got.Reason != ReasonNoRecord {
		t.Fatalf("state during the write = %+v, want unknown(no_record)", got)
	}
	close(store.block)
	eventually(t, "the record to be in force", func() bool { return stateOf(svc).State == StateCurrent })
}

// TestAStalledWriteBlanksTheDeviceAndAWaitingRecordIsStoreUnavailable: past
// the 1000 ms bound the store is unavailable and the gateway degraded; a
// record that waited on the write is store_unavailable and changes nothing;
// the late completion, carrying the state in memory, restores it.
func TestAStalledWriteBlanksTheDeviceAndAWaitingRecordIsStoreUnavailable(t *testing.T) {
	store := &controlledStore{block: make(chan struct{})}
	svc, _, _ := startService(t, store)
	now := time.Now().UnixMilli()
	first := signedRecord(device, 1, 1, now)
	svc.Handle("ori/"+device+"/runtime/posture", first)
	eventually(t, "the write to start", func() bool { store.mu.Lock(); defer store.mu.Unlock(); return len(store.writes) == 1 })
	svc.Handle("ori/"+device+"/runtime/posture", signedRecord(device, 1, 2, now+1))
	time.Sleep(StoreBound / 2)
	if svc.Unavailable() {
		t.Fatal("unavailable before the write's bound")
	}
	eventually(t, "the bound to pass", svc.Unavailable)
	if got := stateOf(svc); got.State != StateUnknown || got.Reason != VerdictStoreUnavailable {
		t.Fatalf("state past the bound = %+v", got)
	}
	svc.mu.Lock()
	counted := svc.receiver.Counts()[VerdictStoreUnavailable]
	svc.mu.Unlock()
	if counted != 1 {
		t.Fatalf("store_unavailable counted %d times, want the waiting record's 1", counted)
	}
	close(store.block)
	eventually(t, "the late write to restore the store", func() bool { return !svc.Unavailable() })
	got := stateOf(svc)
	if got.State != StateCurrent || got.RecordB64 != base64.StdEncoding.EncodeToString(first) {
		t.Fatalf("state after the late write = %+v, want the first record current", got)
	}
}

// TestAFailedWriteIsRetriedNoSoonerThanItsPacing makes the store unavailable
// until a retry, begun at least 1000 ms after the failed write began,
// completes.
func TestAFailedWriteIsRetriedNoSoonerThanItsPacing(t *testing.T) {
	store := &controlledStore{failWrites: 1}
	svc, _, _ := startService(t, store)
	svc.Handle("ori/"+device+"/runtime/posture", signedRecord(device, 1, 1, time.Now().UnixMilli()))
	eventually(t, "the failed write", svc.Unavailable)
	eventually(t, "the retry to complete", func() bool { return !svc.Unavailable() })
	store.mu.Lock()
	writes := append([]time.Time(nil), store.writes...)
	store.mu.Unlock()
	if len(writes) != 2 {
		t.Fatalf("%d writes, want the failed one and one retry", len(writes))
	}
	if gap := writes[1].Sub(writes[0]); gap < StoreBound {
		t.Fatalf("retry began %v after the failed write, want at least %v", gap, StoreBound)
	}
	if got := stateOf(svc); got.State != StateCurrent {
		t.Fatalf("state after the retry = %+v", got)
	}
}

// TestAnUnreadableStoreIsReadAgainOffTheReceivePath leaves the pinned device
// unknown(store_unavailable) until a paced read succeeds.
func TestAnUnreadableStoreIsReadAgainOffTheReceivePath(t *testing.T) {
	store := &controlledStore{failReads: 1}
	svc, _, _ := startService(t, store)
	if got := stateOf(svc); got.Reason != VerdictStoreUnavailable || !svc.Unavailable() {
		t.Fatalf("state with an unreadable store = %+v", got)
	}
	eventually(t, "a read to succeed", func() bool { return !svc.Unavailable() })
	store.mu.Lock()
	reads := append([]time.Time(nil), store.reads...)
	store.mu.Unlock()
	if len(reads) != 2 || reads[1].Sub(reads[0]) < StoreBound {
		t.Fatalf("reads at %v, want a retry at least %v after the first", reads, StoreBound)
	}
	if got := stateOf(svc); got.Reason != ReasonNoRecord {
		t.Fatalf("state after the read = %+v, want unknown(no_record)", got)
	}
}

// TestStopWaitsForTheOutstandingWrite: stopping admits nothing further and
// is idle only once the outstanding write has completed.
func TestStopWaitsForTheOutstandingWrite(t *testing.T) {
	store := &controlledStore{block: make(chan struct{})}
	svc, _, _ := startService(t, store)
	svc.Handle("ori/"+device+"/runtime/posture", signedRecord(device, 1, 1, time.Now().UnixMilli()))
	eventually(t, "the write to start", func() bool { store.mu.Lock(); defer store.mu.Unlock(); return len(store.writes) == 1 })
	idle := svc.Stop()
	select {
	case <-idle:
		t.Fatal("idle while a write is outstanding")
	case <-time.After(100 * time.Millisecond):
	}
	close(store.block)
	select {
	case <-idle:
	case <-time.After(5 * time.Second):
		t.Fatal("not idle after the write completed")
	}
	svc.Handle("ori/"+device+"/runtime/posture", signedRecord(device, 1, 2, time.Now().UnixMilli()))
	store.mu.Lock()
	defer store.mu.Unlock()
	if len(store.writes) != 1 {
		t.Fatalf("%d writes after stopping, want none beyond the first", len(store.writes))
	}
}

// TestAFullQueueDropsAsVolume never blocks the broker callback.
func TestAFullQueueDropsAsVolume(t *testing.T) {
	var dropped atomic.Int64
	svc, err := NewService(ServiceOptions{
		Pins:   Pins{Devices: []string{device}, Keys: map[string]Key{device: testKey()}},
		Store:  &controlledStore{},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Drop:   func(int) { dropped.Add(1) },
	})
	if err != nil {
		t.Fatal(err)
	}
	capacity := cap(svc.inbox)
	for i := 0; i < capacity+3; i++ {
		svc.Handle("ori/"+device+"/runtime/posture", []byte("{}"))
	}
	if dropped.Load() != 3 {
		t.Fatalf("dropped %d, want the 3 past the queue's %d", dropped.Load(), capacity)
	}
}

// TestNoPinNeedsNoStore: with no key pinned the receiver holds nothing and
// every device reads unknown(no_pinned_key), its records only counted.
func TestNoPinNeedsNoStore(t *testing.T) {
	svc, err := NewService(ServiceOptions{
		Pins:   Pins{Devices: []string{device}},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = svc.Run(t.Context()) }()
	svc.Handle("ori/"+device+"/runtime/posture", signedRecord(device, 1, 1, time.Now().UnixMilli()))
	eventually(t, "the refusal", func() bool { return stateOf(svc).LastRefusal == ReasonNoPinnedKey })
	if got := stateOf(svc); got.State != StateUnknown || got.Reason != ReasonNoPinnedKey || svc.Unavailable() {
		t.Fatalf("state = %+v, unavailable %v", got, svc.Unavailable())
	}
	if _, err := NewService(ServiceOptions{Pins: Pins{Devices: []string{device}, Keys: map[string]Key{device: testKey()}}}); err == nil {
		t.Fatal("a pinned key with no store was accepted")
	}
}

// TestAWaitingRecordIsJudgedWhenTheWriteCompletesInsideItsBound: a record
// that arrives during an outstanding write waits for it, is then judged in
// arrival order, and its change goes out in the next write.
func TestAWaitingRecordIsJudgedWhenTheWriteCompletesInsideItsBound(t *testing.T) {
	store := &controlledStore{block: make(chan struct{})}
	svc, _, _ := startService(t, store)
	now := time.Now().UnixMilli()
	svc.Handle("ori/"+device+"/runtime/posture", signedRecord(device, 1, 1, now))
	eventually(t, "the write to start", func() bool { store.mu.Lock(); defer store.mu.Unlock(); return len(store.writes) == 1 })
	second := signedRecord(device, 1, 2, now+1)
	svc.Handle("ori/"+device+"/runtime/posture", second)
	time.Sleep(50 * time.Millisecond)
	// Release the first write well inside its bound; later writes do not block.
	store.mu.Lock()
	block := store.block
	store.block = nil
	store.mu.Unlock()
	close(block)
	eventually(t, "the waiting record to be in force", func() bool {
		return stateOf(svc).RecordB64 == base64.StdEncoding.EncodeToString(second)
	})
	if svc.Unavailable() {
		t.Fatal("the store became unavailable")
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if len(store.writes) != 2 {
		t.Fatalf("%d writes, want the first and one carrying the waiting record", len(store.writes))
	}
}

// TestRunReturnsOnlyWhenItsContextEnds: a stop makes the receiver idle, but
// Run returns only once the run is cancelled, so the supervisor never reads
// the stop as the receiver ending unexpectedly.
func TestRunReturnsOnlyWhenItsContextEnds(t *testing.T) {
	svc, cancel, done := startService(t, &controlledStore{})
	select {
	case <-svc.Stop():
	case <-time.After(5 * time.Second):
		t.Fatal("not idle after Stop")
	}
	select {
	case err := <-done:
		t.Fatalf("Run returned %v before its context ended", err)
	case <-time.After(100 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run returned %v, want context.Canceled", err)
		}
		done <- err // for the cleanup's wait
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return once cancelled")
	}
}

// TestStopWakesAnIdleRun: a running service with nothing outstanding becomes
// idle when stopped, without waiting for a message or its context, and Run
// stays alive until the context ends.
func TestStopWakesAnIdleRun(t *testing.T) {
	svc, _, done := startService(t, &controlledStore{})
	eventually(t, "Run to start", func() bool { svc.mu.Lock(); defer svc.mu.Unlock(); return svc.running })
	select {
	case <-svc.Stop():
	case <-time.After(StoreBound):
		t.Fatal("an idle, running service did not become idle when stopped")
	}
	select {
	case err := <-done:
		t.Fatalf("Run returned %v before its context ended", err)
	case <-time.After(50 * time.Millisecond):
	}
}
