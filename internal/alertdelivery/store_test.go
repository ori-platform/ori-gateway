// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package alertdelivery

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func openStore(t *testing.T, dir string, max int) *Store {
	t.Helper()
	s, err := Open(dir, max, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// TestCarriageSequenceVectors replays every carriage sequence through Judge
// and the store: each verdict, and each acknowledgement's device, outcome,
// reason and digest, or none for an unconfigured device.
func TestCarriageSequenceVectors(t *testing.T) {
	for _, seq := range loadCorpus(t).CarriageSequences {
		t.Run(seq.Name, func(t *testing.T) {
			store := openStore(t, filepath.Join(t.TempDir(), "q"), seq.MaxRecordsPerDevice)
			configured := func(d string) bool { return slices.Contains(seq.ConfiguredDevices, d) }
			for i, event := range seq.Events {
				ack := Decide(store, configured, event.TopicDevice, []byte(event.Message))
				if ack.Verdict != event.Expected {
					t.Fatalf("event %d: verdict %s, want %s", i, ack.Verdict, event.Expected)
				}
				want := event.ExpectedAck
				switch {
				case want == nil && ack.Answer:
					t.Fatalf("event %d: answered, want no acknowledgement", i)
				case want == nil:
				case !ack.Answer:
					t.Fatalf("event %d: not answered, want %+v", i, *want)
				case ack.DeviceID != want.DeviceID || ack.Outcome != want.Outcome || ack.Reason != want.Reason || ack.RecordDigest != want.RecordDigest:
					t.Fatalf("event %d: ack %+v, want %+v", i, ack, *want)
				}
			}
		})
	}
}

// TestCustodySurvivesARestart holds a committed record across a reopen: it is
// still held, so its retransmission is replayed and counts against the share.
func TestCustodySurvivesARestart(t *testing.T) {
	c := loadCorpus(t)
	record := []byte(c.CarriageSequences[0].Events[0].Message)
	dir := filepath.Join(t.TempDir(), "q")
	first, err := Open(dir, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := first.Commit("site-a-edge-01", record); v != VerdictQueued {
		t.Fatalf("commit %s", v)
	}
	if _, err := Open(dir, 1, nil); err == nil {
		t.Fatal("a second open of a held directory succeeded")
	}
	_ = first.Close()
	// A staged file an interrupted commit left is never a record.
	if err := os.WriteFile(filepath.Join(dir, stagedPrefix+"x"), []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	second := openStore(t, dir, 1)
	if v, _ := second.Commit("site-a-edge-01", record); v != VerdictReplayed {
		t.Fatalf("after restart: %s, want replayed", v)
	}
	if got := second.Custody("site-a-edge-01"); got.QueuedCount != 1 || got.OldestQueuedAgeMS == nil || got.StoreState != StateAvailable {
		t.Fatalf("custody %+v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, stagedPrefix+"x")); !os.IsNotExist(err) {
		t.Fatalf("the staged file is still there: %v", err)
	}
}

// TestAnUnreadableStoreChangesNothing: a record whose bytes no longer match
// their name leaves the store unavailable, every record store_unavailable,
// until a read and a write succeed again.
func TestAnUnreadableStoreChangesNothing(t *testing.T) {
	c := loadCorpus(t)
	record := []byte(c.CarriageSequences[0].Events[0].Message)
	dir := filepath.Join(t.TempDir(), "q")
	s := openStore(t, dir, 4)
	_, digest := s.Commit("site-a-edge-01", record)
	_ = s.Close()
	path := filepath.Join(dir, digest+recordSuffix)
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	broken := openStore(t, dir, 4)
	if broken.Available() || broken.Custody("site-a-edge-01").StoreState != StateUnavailable {
		t.Fatal("a store holding a corrupt record reads available")
	}
	if v, _ := broken.Commit("site-a-edge-01", []byte(c.CarriageSequences[1].Events[1].Message)); v != ReasonStoreUnavailable {
		t.Fatalf("commit on a broken store: %s", v)
	}
	if err := os.WriteFile(path, record, 0o600); err != nil {
		t.Fatal(err)
	}
	if v, _ := broken.Commit("site-a-edge-01", record); v != VerdictReplayed || !broken.Available() {
		t.Fatalf("after repair: %s, available %v", v, broken.Available())
	}
}

// TestAWriteFailureIsStoreUnavailable: a commit whose write fails is refused
// store_unavailable, holds nothing, and leaves the store unavailable.
func TestAWriteFailureIsStoreUnavailable(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes a read-only directory")
	}
	c := loadCorpus(t)
	record := []byte(c.CarriageSequences[0].Events[0].Message)
	dir := filepath.Join(t.TempDir(), "q")
	s := openStore(t, dir, 4)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if v, _ := s.Commit("site-a-edge-01", record); v != ReasonStoreUnavailable || s.Available() {
		t.Fatalf("commit into a read-only store: %s, available %v", v, s.Available())
	}
	if got := s.Custody("site-a-edge-01"); got.QueuedCount != 0 {
		t.Fatalf("custody %+v", got)
	}
}
