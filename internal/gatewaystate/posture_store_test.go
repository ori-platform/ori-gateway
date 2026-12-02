// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package gatewaystate

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func acquirePosture(t *testing.T) (*Owner, *PostureStore, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	owner, err := Acquire(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close() })
	return owner, owner.PostureStore(), dir
}

// TestAPostureStoreThatDoesNotExistHoldsNoState: a missing store reads as
// nil, which the receiver takes as no state, not as an unreadable store.
func TestAPostureStoreThatDoesNotExistHoldsNoState(t *testing.T) {
	_, store, _ := acquirePosture(t)
	data, err := store.Read()
	if err != nil || data != nil {
		t.Fatalf("Read = %q, %v; want nil, nil", data, err)
	}
}

// TestAPostureStoreWriteIsReadBackAndLeavesNoStagedFile writes through a
// staged file renamed over the store, private to the gateway's user.
func TestAPostureStoreWriteIsReadBackAndLeavesNoStagedFile(t *testing.T) {
	_, store, dir := acquirePosture(t)
	for _, body := range [][]byte{[]byte(`{"v":1,"entries":[]}`), []byte(`{"v":1,"entries":[{"x":1}]}`)} {
		if err := store.Write(body); err != nil {
			t.Fatal(err)
		}
		got, err := store.Read()
		if err != nil || !bytes.Equal(got, body) {
			t.Fatalf("Read = %q, %v; want %q", got, err, body)
		}
	}
	info, err := os.Stat(filepath.Join(dir, postureName))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("store mode %v, want 0600", info.Mode().Perm())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), postureName+".") {
			t.Fatalf("staged file %s left behind", entry.Name())
		}
	}
}

// TestAPostureStoreThatIsNotARegularFileIsUnavailable: a symbolic link, even
// to a readable store, a directory and a FIFO are each refused without being
// opened through.
func TestAPostureStoreThatIsNotARegularFileIsUnavailable(t *testing.T) {
	cases := map[string]func(t *testing.T, path string){
		"symlink": func(t *testing.T, path string) {
			target := filepath.Join(t.TempDir(), "elsewhere")
			if err := os.WriteFile(target, []byte(`{"v":1,"entries":[]}`), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		},
		"directory": func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"fifo": func(t *testing.T, path string) {
			if err := makeFIFO(path); err != nil {
				t.Skipf("no FIFO on this platform: %v", err)
			}
		},
	}
	for name, make := range cases {
		t.Run(name, func(t *testing.T) {
			_, store, dir := acquirePosture(t)
			make(t, filepath.Join(dir, postureName))
			if data, err := store.Read(); err == nil {
				t.Fatalf("Read = %q, nil; want an error", data)
			}
		})
	}
}

// TestAPostureStoreOverItsBoundIsUnavailable reads at most one byte past the
// 16,777,216-byte bound, and refuses a store longer than it; a write that
// would exceed it fails and leaves the store as it was.
func TestAPostureStoreOverItsBoundIsUnavailable(t *testing.T) {
	_, store, dir := acquirePosture(t)
	if err := os.WriteFile(filepath.Join(dir, postureName), make([]byte, PostureMaxBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Read(); err == nil {
		t.Fatal("a store over its bound was read")
	}
	if err := os.WriteFile(filepath.Join(dir, postureName), make([]byte, PostureMaxBytes), 0o600); err != nil {
		t.Fatal(err)
	}
	if data, err := store.Read(); err != nil || len(data) != PostureMaxBytes {
		t.Fatalf("a store at its bound: %d bytes, %v", len(data), err)
	}
	if err := store.Write(make([]byte, PostureMaxBytes+1)); err == nil {
		t.Fatal("a write over the bound succeeded")
	}
	if data, err := store.Read(); err != nil || len(data) != PostureMaxBytes {
		t.Fatalf("a refused write changed the store: %d bytes, %v", len(data), err)
	}
}
