// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package alertdelivery

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// A staged file an interrupted write left, under the name the write stages
// it as, is removed when either store is next read, and is never a record.
func TestAStagedFileLeftInEitherStoreIsRemovedOnRead(t *testing.T) {
	record := []byte(loadCorpus(t).CarriageSequences[0].Events[0].Message)
	dir := filepath.Join(t.TempDir(), "q")
	first := openStore(t, dir, 4)
	_, digest := first.Commit("site-a-edge-01", record)
	_ = first.Close()
	var left []string
	for _, staged := range []struct{ dir, name string }{
		{dir, digest},
		{dir, digest + holdSuffix},
		{filepath.Join(dir, rejectedDirName), "1-" + digest + rejectedSuffix},
		{filepath.Join(dir, rejectedDirName), countersName},
	} {
		f, err := os.CreateTemp(staged.dir, stagedPattern(staged.name))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString("partial")
		_ = f.Close()
		left = append(left, f.Name())
	}
	second := openStore(t, dir, 4)
	for _, name := range left {
		if _, err := os.Stat(name); !os.IsNotExist(err) {
			t.Fatalf("%s is still there: %v", filepath.Base(name), err)
		}
	}
	if !second.Available() || second.Custody("site-a-edge-01").QueuedCount != 1 {
		t.Fatalf("available %v, custody %+v", second.Available(), second.Custody("site-a-edge-01"))
	}
}

// Every file the stores write is mode 0600, whatever the process umask: a
// record, its hold, a rejected record and the rejected store's counters.
func TestEveryFileTheStoresWriteIsMode0600(t *testing.T) {
	record := []byte(loadCorpus(t).CarriageSequences[0].Events[0].Message)
	dir := filepath.Join(t.TempDir(), "q")
	s := openStore(t, dir, 4)
	old := syscall.Umask(0o277)
	t.Cleanup(func() { syscall.Umask(old) })
	mode := func(path string) {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("%s is mode %o, want 600", filepath.Base(path), got)
		}
	}
	_, digest := s.Commit("site-a-edge-01", record)
	mode(filepath.Join(dir, digest+recordSuffix))
	if _, err := s.Hold(digest, "not_owned"); err != nil {
		t.Fatal(err)
	}
	mode(filepath.Join(dir, digest+holdSuffix))
	if err := s.Reject(digest, "malformed", 400); err != nil {
		t.Fatal(err)
	}
	mode(filepath.Join(dir, rejectedDirName, "1-"+digest+rejectedSuffix))
	mode(filepath.Join(dir, rejectedDirName, countersName))
}
