// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"
)

// stubQueueAncestors replaces the climb for one test; it is never parallel.
func stubQueueAncestors(t *testing.T, climb func(dir, label string) error) {
	t.Helper()
	saved := syncQueueAncestors
	syncQueueAncestors = climb
	t.Cleanup(func() { syncQueueAncestors = saved })
}

// openers are the two evidence stores: the outbound queue and the authority
// return store.
var ancestorOpeners = map[string]func(QueueOptions) error{
	"queue": func(opts QueueOptions) error {
		_, err := OpenDurableQueue(opts)
		return err
	},
	"return store": func(opts QueueOptions) error {
		_, err := OpenDurableAuthoritySink(opts)
		return err
	},
}

// TestEveryQueueOpenSyncsThePathToItsDirectory: each store, on its first open
// (which creates the levels above it) and on every later one, takes the
// gateway state directory's climb from its own directory.
func TestEveryQueueOpenSyncsThePathToItsDirectory(t *testing.T) {
	for name, open := range ancestorOpeners {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "made", "by", "mkdirall", "queue")
			var climbed []string
			stubQueueAncestors(t, func(from, _ string) error {
				climbed = append(climbed, from)
				return nil
			})
			opts := QueueOptions{Directory: dir, MaxItems: 10, MaxBytes: 1 << 20}
			for range 2 {
				if err := open(opts); err != nil {
					t.Fatal(err)
				}
			}
			if !slices.Equal(climbed, []string{dir, dir}) {
				t.Fatalf("climbed from %v, want %s on each open", climbed, dir)
			}
		})
	}
}

// TestAQueueWhosePathCannotBeSyncedDoesNotOpen: a store answers custody only
// from a directory whose own entry is durable, so a failed climb fails the
// open, new and existing directory alike, and nothing is admitted from it.
func TestAQueueWhosePathCannotBeSyncedDoesNotOpen(t *testing.T) {
	for name, open := range ancestorOpeners {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "parent", "queue")
			opts := QueueOptions{Directory: dir, MaxItems: 10, MaxBytes: 1 << 20}
			stubQueueAncestors(t, func(string, string) error { return errSyncFails })
			if err := open(opts); !errors.Is(err, errSyncFails) {
				t.Fatalf("a new directory opened with %v", err)
			}
			stubQueueAncestors(t, func(string, string) error { return nil })
			if err := open(opts); err != nil {
				t.Fatal(err)
			}
			stubQueueAncestors(t, func(string, string) error { return errSyncFails })
			if err := open(opts); !errors.Is(err, errSyncFails) {
				t.Fatalf("an existing directory opened with %v", err)
			}
		})
	}
}

// TestAQueueOpensUnderTheRealClimb: the climb the stores take is the gateway
// state directory's own, over a real path.
func TestAQueueOpensUnderTheRealClimb(t *testing.T) {
	for name, open := range ancestorOpeners {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "a", "b", "queue")
			if err := open(QueueOptions{Directory: dir, MaxItems: 10, MaxBytes: 1 << 20}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
