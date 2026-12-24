// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package alertdelivery

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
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

// TestAppChannelCustodySurvivesARestart: a v 3 record on app is read back
// from the queue directory as its exact bytes and answered replayed.
func TestAppChannelCustodySurvivesARestart(t *testing.T) {
	record := []byte(loadAppChannelRecords(t)[0].Record)
	dir := filepath.Join(t.TempDir(), "q")
	first := openStore(t, dir, 4)
	if v, _ := first.Commit("site-a-edge-01", record); v != VerdictQueued {
		t.Fatalf("commit: %s", v)
	}
	_ = first.Close()
	second := openStore(t, dir, 4)
	if entries := second.Entries(); !second.Available() || len(entries) != 1 || "sha256:"+entries[0].Digest != RecordDigest(record) {
		t.Fatalf("available %v, entries %v", second.Available(), entries)
	}
	if v, _ := second.Commit("site-a-edge-01", record); v != VerdictReplayed {
		t.Fatalf("the same bytes after a restart: %s", v)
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

// TestARecordReadBackIsHeldOnlyOnceItsDirectoryIsSynced: a commit is synced
// before it is queued; a record renamed into place whose directory sync
// failed is not answered replayed, so not acknowledged queued, until a sync
// of the directory succeeds.
func TestARecordReadBackIsHeldOnlyOnceItsDirectoryIsSynced(t *testing.T) {
	c := loadCorpus(t)
	record := []byte(c.CarriageSequences[0].Events[0].Message)
	s := openStore(t, filepath.Join(t.TempDir(), "q"), 4)
	syncs, fail := 0, true
	s.syncDir = func(string) error {
		syncs++
		if fail {
			return errors.New("the directory sync fails")
		}
		return nil
	}
	if v, _ := s.Commit("site-a-edge-01", record); v != ReasonStoreUnavailable {
		t.Fatalf("commit whose sync failed: %s", v)
	}
	if v, _ := s.Commit("site-a-edge-01", record); v != ReasonStoreUnavailable {
		t.Fatalf("retry before a sync succeeds: %s, want store_unavailable", v)
	}
	fail = false
	if v, _ := s.Commit("site-a-edge-01", record); v != VerdictReplayed {
		t.Fatalf("retry once synced: %s", v)
	}
	syncs = 0
	if v, _ := s.Commit("site-a-edge-01", []byte(c.CarriageSequences[1].Events[0].Message)); v != VerdictQueued || syncs != 1 {
		t.Fatalf("a commit: %s after %d directory syncs, want queued after 1", v, syncs)
	}
}

// TestEachUnaccountedFileLeavesTheStoreUnavailable isolates each of the
// read-back checks: a record under another record's name, bytes under their
// own digest that are not a record, a directory named as a record, and a
// probe file the store cannot write. A file that is not named as a record is
// not one, and is left alone.
func TestEachUnaccountedFileLeavesTheStoreUnavailable(t *testing.T) {
	c := loadCorpus(t)
	record := []byte(c.CarriageSequences[0].Events[0].Message)
	digestOf := func(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }
	notARecord := []byte(`{"v":1}`)
	for name, prepare := range map[string]func(dir string) error{
		"a record under another name": func(dir string) error {
			return os.WriteFile(filepath.Join(dir, digestOf([]byte("other"))+recordSuffix), record, 0o600)
		},
		"not a record under its digest": func(dir string) error {
			return os.WriteFile(filepath.Join(dir, digestOf(notARecord)+recordSuffix), notARecord, 0o600)
		},
		"a directory named as a record": func(dir string) error {
			return os.Mkdir(filepath.Join(dir, digestOf(record)+recordSuffix), 0o700)
		},
		"a link named as a record": func(dir string) error {
			outside := filepath.Join(filepath.Dir(dir), "outside")
			if err := os.WriteFile(outside, record, 0o600); err != nil {
				return err
			}
			return os.Symlink(outside, filepath.Join(dir, digestOf(record)+recordSuffix))
		},
		"a probe it cannot write": func(dir string) error {
			if err := os.Remove(filepath.Join(dir, probeName)); err != nil {
				return err
			}
			return os.Mkdir(filepath.Join(dir, probeName), 0o700)
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "q")
			_ = openStore(t, dir, 4).Close()
			if err := prepare(dir); err != nil {
				t.Fatal(err)
			}
			if s := openStore(t, dir, 4); s.Available() {
				t.Fatal("the store reads available")
			}
		})
	}
	dir := filepath.Join(t.TempDir(), "q")
	_ = openStore(t, dir, 4).Close()
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), record, 0o600); err != nil {
		t.Fatal(err)
	}
	s := openStore(t, dir, 4)
	if !s.Available() || s.Custody("site-a-edge-01").QueuedCount != 0 {
		t.Fatal("a file not named as a record was read as one")
	}
}

// TestCustodyAgesTheOldestRecord: the age is the oldest held record's on the
// store's clock, and never negative when the clock is behind it.
func TestCustodyAgesTheOldestRecord(t *testing.T) {
	c := loadCorpus(t)
	at := time.UnixMilli(1_000)
	s, err := Open(filepath.Join(t.TempDir(), "q"), 4, func() time.Time { return at })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	_, _ = s.Commit("site-a-edge-01", []byte(c.CarriageSequences[0].Events[0].Message))
	at = time.UnixMilli(2_000)
	_, _ = s.Commit("site-a-edge-01", []byte(c.CarriageSequences[1].Events[0].Message))
	at = time.UnixMilli(5_000)
	if got := s.Custody("site-a-edge-01"); got.QueuedCount != 2 || got.OldestQueuedAgeMS == nil || *got.OldestQueuedAgeMS != 4_000 {
		t.Fatalf("custody %+v, want 2 held, the oldest 4000 ms old", got)
	}
	at = time.UnixMilli(500)
	if got := s.Custody("site-a-edge-01"); *got.OldestQueuedAgeMS != 0 {
		t.Fatalf("age %d with the clock behind the record, want 0", *got.OldestQueuedAgeMS)
	}
}
