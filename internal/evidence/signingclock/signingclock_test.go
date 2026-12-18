// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package signingclock

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Next persists each time before returning it, so a reopened clock never
// issues a time at or below one already issued, even with the wall clock
// regressed; the mark is a private file and leaves no staged file behind.
func TestNextPersistsBeforeItReturns(t *testing.T) {
	dir := t.TempDir()
	now := func() time.Time { return time.UnixMilli(1000) }
	clock, err := OpenAck(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	for want := int64(1000); want < 1003; want++ {
		if got, err := clock.Next(); err != nil || got != want {
			t.Fatalf("Next = %d, %v; want %d", got, err, want)
		}
	}
	reopened, err := OpenAck(dir, func() time.Time { return time.UnixMilli(1) })
	if err != nil {
		t.Fatal(err)
	}
	if got, err := reopened.Next(); err != nil || got != 1003 {
		t.Fatalf("after reopen Next = %d, %v; want 1003", got, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("directory holds %v, %v", entries, err)
	}
	if info, _ := os.Stat(filepath.Join(dir, entries[0].Name())); info.Mode().Perm() != 0o600 {
		t.Fatalf("mark mode %v", info.Mode())
	}
}

// A time that cannot be persisted is refused, and the clock does not advance.
func TestNextRefusesATimeItCannotPersist(t *testing.T) {
	dir := t.TempDir()
	clock, err := OpenReturn(dir, func() time.Time { return time.UnixMilli(5000) })
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if probe, err := os.CreateTemp(dir, "probe-"); err == nil {
		_ = probe.Close()
		t.Skip("directory permissions do not stop writes here")
	}
	if got, err := clock.Next(); err == nil {
		t.Fatalf("Next = %d with an unwritable mark", got)
	}
	_ = os.Chmod(dir, 0o700)
	if got, err := clock.Next(); err != nil || got != 5000 {
		t.Fatalf("Next after recovery = %d, %v; want 5000 (no advance on failure)", got, err)
	}
}
