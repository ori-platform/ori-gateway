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

// storeFile is a store in the state directory: the posture store and the
// retained-critical store share the posture store's storage rules
// (gateway-config/v2 The retained-critical store), so every test here runs
// against both.
type storeFile interface {
	Read() ([]byte, error)
	Write([]byte) error
}

var storeFiles = []struct {
	name string
	file string
	open func(*Owner) storeFile
}{
	{"posture", postureName, func(o *Owner) storeFile { return o.PostureStore() }},
	{"retained-critical", retainedCriticalName, func(o *Owner) storeFile { return o.RetainedCriticalStore() }},
}

// forEachStore runs test against each store file, in a state directory of its
// own held under the run's lock.
func forEachStore(t *testing.T, test func(t *testing.T, store storeFile, dir, file string)) {
	for _, s := range storeFiles {
		t.Run(s.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			owner, err := Acquire(dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = owner.Close() })
			test(t, s.open(owner), dir, s.file)
		})
	}
}

// TestAStoreThatDoesNotExistHoldsNoState: a missing store reads as nil,
// which its reader takes as no state, not as an unreadable store.
func TestAStoreThatDoesNotExistHoldsNoState(t *testing.T) {
	forEachStore(t, func(t *testing.T, store storeFile, _, _ string) {
		data, err := store.Read()
		if err != nil || data != nil {
			t.Fatalf("Read = %q, %v; want nil, nil", data, err)
		}
	})
}

// TestAStoreWriteIsReadBackAndLeavesNoStagedFile writes through a staged file
// renamed over the store, private to the gateway's user.
func TestAStoreWriteIsReadBackAndLeavesNoStagedFile(t *testing.T) {
	forEachStore(t, func(t *testing.T, store storeFile, dir, file string) {
		for _, body := range [][]byte{[]byte(`{"v":1,"entries":[]}`), []byte(`{"v":1,"entries":[{"x":1}]}`)} {
			if err := store.Write(body); err != nil {
				t.Fatal(err)
			}
			got, err := store.Read()
			if err != nil || !bytes.Equal(got, body) {
				t.Fatalf("Read = %q, %v; want %q", got, err, body)
			}
		}
		info, err := os.Stat(filepath.Join(dir, file))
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
			if strings.HasPrefix(entry.Name(), file+".") {
				t.Fatalf("staged file %s left behind", entry.Name())
			}
		}
	})
}

// TestTheTwoStoresAreSeparateFiles: a write of one store never reaches the
// other's file.
func TestTheTwoStoresAreSeparateFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	owner, err := Acquire(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if err := owner.RetainedCriticalStore().Write([]byte("retained")); err != nil {
		t.Fatal(err)
	}
	if data, err := owner.PostureStore().Read(); err != nil || data != nil {
		t.Fatalf("posture store after a retained-critical write: %q, %v", data, err)
	}
	if err := owner.PostureStore().Write([]byte("posture")); err != nil {
		t.Fatal(err)
	}
	if data, err := owner.RetainedCriticalStore().Read(); err != nil || string(data) != "retained" {
		t.Fatalf("retained-critical store after a posture write: %q, %v", data, err)
	}
}

// TestAStoreThatIsNotARegularFileIsUnavailable: a symbolic link, even to a
// readable store, a directory and a FIFO are each refused without being
// opened through.
func TestAStoreThatIsNotARegularFileIsUnavailable(t *testing.T) {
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
			forEachStore(t, func(t *testing.T, store storeFile, dir, file string) {
				make(t, filepath.Join(dir, file))
				if data, err := store.Read(); err == nil {
					t.Fatalf("Read = %q, nil; want an error", data)
				}
			})
		})
	}
}

// TestAStoreOverItsBoundIsUnavailable reads at most one byte past the
// 16,777,216-byte bound, and refuses a store longer than it; a write that
// would exceed it fails and leaves the store as it was.
func TestAStoreOverItsBoundIsUnavailable(t *testing.T) {
	forEachStore(t, func(t *testing.T, store storeFile, dir, file string) {
		if err := os.WriteFile(filepath.Join(dir, file), make([]byte, PostureMaxBytes+1), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Read(); err == nil {
			t.Fatal("a store over its bound was read")
		}
		if err := os.WriteFile(filepath.Join(dir, file), make([]byte, PostureMaxBytes), 0o600); err != nil {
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
	})
}
