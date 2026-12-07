// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/evidence/faults"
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

// TestAProbeOfAMountedQueueDirectoryDoesNotSyncItsParent: a queue directory
// that is a mount root has no entry in its parent, so, as in the open's
// climb, the probe leaves the parent alone and still clears store_unavailable;
// a mount check that fails is a failed probe.
func TestAProbeOfAMountedQueueDirectoryDoesNotSyncItsParent(t *testing.T) {
	q, opts := landedQueue(t, QueueOptions{})
	parent := filepath.Dir(opts.Directory)
	saved := queueMountRoot
	t.Cleanup(func() { queueMountRoot = saved })
	q.syncDirectory = func(dir string) error {
		if dir == parent {
			return errSyncFails
		}
		return nil
	}
	queueMountRoot = func(level, above string) (bool, error) {
		return level == opts.Directory && above == parent, nil
	}
	opts.Faults.Note(faults.StoreUnavailable, opts.FaultSource, errSyncFails)
	if err := q.Probe(); err != nil || opts.Faults.Holds(faults.StoreUnavailable, opts.FaultSource) {
		t.Fatalf("a mounted queue directory's probe: %v", err)
	}
	errMountCheck := errors.New("the mount check fails")
	queueMountRoot = func(string, string) (bool, error) { return false, errMountCheck }
	if err := q.Probe(); !errors.Is(err, errMountCheck) || !opts.Faults.Holds(faults.StoreUnavailable, opts.FaultSource) {
		t.Fatalf("a failed mount check: %v", err)
	}
}

// TestARelativeQueueDirectoryIsClimbedAndProbedFromItsAbsolutePath: the open
// resolves the directory once, so the climb and the probe's parent are the
// real ones, never "." below a relative path.
func TestARelativeQueueDirectoryIsClimbedAndProbedFromItsAbsolutePath(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(base)
	var climbed []string
	stubQueueAncestors(t, func(from, _ string) error {
		climbed = append(climbed, from)
		return nil
	})
	q, err := OpenDurableQueue(QueueOptions{Directory: "queue", MaxItems: 10, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(base, "queue")
	var synced []string
	q.syncDirectory = func(dir string) error {
		synced = append(synced, dir)
		return nil
	}
	if err := q.Probe(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(climbed, []string{want}) || !slices.Contains(synced, base) {
		t.Fatalf("climbed %v, probe synced %v; want the climb from %s and the parent %s", climbed, synced, want, base)
	}
}
