// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/gatewaystate"
)

func openQueueDir(dir string) (*DurableQueue, error) {
	return OpenDurableQueue(QueueOptions{
		Directory: dir,
		MaxItems:  10,
		MaxBytes:  1 << 20,
		Now:       func() time.Time { return time.UnixMilli(1787000000900) },
	})
}

func markerBody(t *testing.T, dir string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, queueMarkerName))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// TestAQueueDirectoryCreationInterruptedLeavesNothingToRefuse: the queue
// directory is built under a staged name and renamed into place with its
// marker, so a power loss before the rename leaves no directory at the
// configured path at all. The next start creates it, and removes the staged
// directory the interruption left beside it.
func TestAQueueDirectoryCreationInterruptedLeavesNothingToRefuse(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "queue")
	queueStageCommitHook = func() error { return errors.New("power lost") }
	_, err := openQueueDir(dir)
	queueStageCommitHook = nil
	if err == nil {
		t.Fatal("an interrupted creation opened the queue")
	}
	if _, statErr := os.Lstat(dir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("an interrupted creation left the queue path: %v", statErr)
	}
	// What a power loss there leaves: the staged directory, its marker
	// written, never renamed. (The hook's own failure path removed it.)
	stage := filepath.Join(parent, queueStagePrefix(dir)+"123")
	if err := os.Mkdir(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeQueueMarker(stage); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, queueMarkerName+".7"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openQueueDir(dir); err != nil {
		t.Fatalf("the next start refused: %v", err)
	}
	if got := markerBody(t, dir); got != queueMarkerBody {
		t.Fatalf("marker = %q, want the whole marker", got)
	}
	if _, err := os.Lstat(stage); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the staged directory was not removed: %v", err)
	}
	entries, _ := os.ReadDir(parent)
	if len(entries) != 1 {
		t.Fatalf("the parent holds %d entries, want the queue alone", len(entries))
	}
}

// TestAStagedQueueDirectoryHoldingAnythingElseIsKept: only a staged directory
// holding nothing but marker files is removed. One holding a record, a
// foreign file or a subdirectory is left as it is.
func TestAStagedQueueDirectoryHoldingAnythingElseIsKept(t *testing.T) {
	for name, put := range map[string]func(stage string) error{
		"a record": func(stage string) error {
			return os.WriteFile(filepath.Join(stage, strings.Repeat("c", 64)+queueFileSuffix), []byte("{}"), 0o600)
		},
		"a foreign file":  func(stage string) error { return os.WriteFile(filepath.Join(stage, "x"), nil, 0o600) },
		"a subdirectory":  func(stage string) error { return os.Mkdir(filepath.Join(stage, queueMarkerName+".1"), 0o700) },
		"a file, not dir": nil,
	} {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			stage := filepath.Join(parent, queueStagePrefix(filepath.Join(parent, "queue"))+"9")
			if put == nil {
				if err := os.WriteFile(stage, []byte("keep"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Mkdir(stage, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := put(stage); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := openQueueDir(filepath.Join(parent, "queue")); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(stage); err != nil {
				t.Fatalf("a staged path holding %s was removed: %v", name, err)
			}
		})
	}
}

// TestAQueueDirectoryRefusedForItsOwnerLeavesNoDirectory: a file system that
// reports the new directory under another owner refuses it before its marker
// is written, and nothing is left at the queue path or beside it.
func TestAQueueDirectoryRefusedForItsOwnerLeavesNoDirectory(t *testing.T) {
	parent := t.TempDir()
	queueOwnedByGateway = func(os.FileInfo) bool { return false }
	defer func() { queueOwnedByGateway = gatewaystate.OwnedByGateway }()
	_, err := openQueueDir(filepath.Join(parent, "queue"))
	if err == nil || !strings.Contains(err.Error(), "must be owned by the user the gateway runs as") {
		t.Fatalf("open = %v, want the owner refusal", err)
	}
	if entries, _ := os.ReadDir(parent); len(entries) != 0 {
		t.Fatalf("a refused creation left %d entries", len(entries))
	}
}

// TestAQueueDirectoryHoldingAnythingElseIsStillRefused: an unmarked directory
// is never adopted, empty or not, and a marker that is not exactly its body is
// refused, torn or not. Each is refused as before, and nothing in the
// directory changes.
func TestAQueueDirectoryHoldingAnythingElseIsStillRefused(t *testing.T) {
	cases := map[string]struct {
		marker *string
		setup  func(dir string) error
		want   string
	}{
		"unmarked and empty": {nil, func(string) error { return nil }, "has no ownership marker"},
		"unmarked, with staged markers": {nil, func(dir string) error {
			return os.WriteFile(filepath.Join(dir, queueMarkerName+".1"), []byte(queueMarkerBody), 0o600)
		}, "has no ownership marker"},
		"unmarked, with a record": {nil, func(dir string) error {
			return os.WriteFile(filepath.Join(dir, strings.Repeat("a", 64)+queueFileSuffix), []byte("{}"), 0o600)
		}, "has no ownership marker"},
		"unmarked, with a foreign file": {nil, func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o600)
		}, "has no ownership marker"},
		"unmarked, with a directory named as a staged marker": {nil, func(dir string) error {
			return os.Mkdir(filepath.Join(dir, queueMarkerName+".1"), 0o700)
		}, "has no ownership marker"},
		"unmarked, with a bare marker-prefixed name": {nil, func(dir string) error {
			return os.WriteFile(filepath.Join(dir, queueMarkerName+"."), nil, 0o600)
		}, "has no ownership marker"},
		"an empty marker":                   {new(""), func(string) error { return nil }, "does not match"},
		"torn marker in an empty directory": {new("ori evid"), func(string) error { return nil }, "does not match"},
		"a whole marker of zero bytes":      {new(string(make([]byte, len(queueMarkerBody)))), func(string) error { return nil }, "does not match"},
		"torn marker, with a record": {new("ori evid"), func(dir string) error {
			return os.WriteFile(filepath.Join(dir, strings.Repeat("b", 64)+queueFileSuffix), []byte("{}"), 0o600)
		}, "does not match"},
		"a marker that is not a prefix": {new("some other queue\n"), func(string) error { return nil }, "does not match"},
		"a marker longer than the body": {new(queueMarkerBody + "x"), func(string) error { return nil }, "does not match"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "queue")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if c.marker != nil {
				if err := os.WriteFile(filepath.Join(dir, queueMarkerName), []byte(*c.marker), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := c.setup(dir); err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadDir(dir)
			_, err := openQueueDir(dir)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("open = %v, want a refusal containing %q", err, c.want)
			}
			after, _ := os.ReadDir(dir)
			if len(after) != len(before) {
				t.Fatalf("a refused directory changed: %d entries before, %d after", len(before), len(after))
			}
			if c.marker != nil && markerBody(t, dir) != *c.marker {
				t.Fatal("a refused directory's marker was rewritten")
			}
		})
	}
}

// TestATornFinalLedgerRecordIsDropped: a file system can extend a ledger
// whose final record's data a power loss never wrote, in whole or in part,
// leaving a whole record whose type byte is zero. The open drops it as it
// drops a short tail, and the next record is written over it.
func TestATornFinalLedgerRecordIsDropped(t *testing.T) {
	for name, torn := range map[string][]byte{
		"all zeros":            make([]byte, stagedRecordSize),
		"zeros, then a digest": append(make([]byte, 6), bytes.Repeat([]byte{0xab}, stagedRecordSize-6)...),
	} {
		t.Run(name, func(t *testing.T) { checkTornFinalLedgerRecordIsDropped(t, torn) })
	}
}

func checkTornFinalLedgerRecordIsDropped(t *testing.T, torn []byte) {
	const device = "site-a-edge-01"
	dir := filepath.Join(t.TempDir(), "return")
	sink := openLedgerSink(t, dir)
	first := AuthorityArtifact{Type: AuthorityDeliveryReceipt, DeviceID: device, Payload: validReceiptBytes(device, 1, 1)}
	if err := sink.Store(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	retireAll(t, sink)
	f, err := os.OpenFile(ledgerPath(dir, device), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(torn); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	reopened := openLedgerSink(t, dir)
	if err := reopened.Store(context.Background(), first); err != nil || reopened.Len() != 0 {
		t.Fatalf("the whole record before a torn one: %v, %d queued", err, reopened.Len())
	}
	second := AuthorityArtifact{Type: AuthorityDeliveryReceipt, DeviceID: device, Payload: validReceiptBytes(device, 2, 2)}
	if err := reopened.Store(context.Background(), second); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(ledgerPath(dir, device)); err != nil || info.Size() != 2*stagedRecordSize {
		t.Fatalf("ledger %v, %v; want the torn record replaced, two whole records", info, err)
	}
}

// TestALedgerRecordOfUnknownTypeBeforeTheLastFailsTheOpen: only the final
// record can be torn, and only to a zero type; a zero type before it, or any
// other unknown type, is corruption, as before.
func TestALedgerRecordOfUnknownTypeBeforeTheLastFailsTheOpen(t *testing.T) {
	const device = "site-a-edge-01"
	whole := append([]byte{stagedReceipt}, make([]byte, stagedRecordSize-1)...)

	for name, body := range map[string][]byte{
		"a zero record before the last":          append(make([]byte, stagedRecordSize), whole...),
		"an unknown type before the last":        append(append([]byte{9}, make([]byte, stagedRecordSize-1)...), whole...),
		"two torn records, the earlier not last": append(make([]byte, stagedRecordSize), make([]byte, stagedRecordSize)...),
		"a final record of another unknown type": append(whole, append([]byte{9}, make([]byte, stagedRecordSize-1)...)...),
	} {
		t.Run(name, func(t *testing.T) {
			other := filepath.Join(t.TempDir(), "return")
			if err := os.MkdirAll(other, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(ledgerPath(other, device), body, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := openStagedLedger(other); err == nil || !strings.Contains(err.Error(), "unknown type") {
				t.Fatalf("open = %v, want an unknown-type refusal", err)
			}
		})
	}
}

// TestAStagedQueueDirectoryAnotherUserOwnsIsKept: a staged directory found
// beside the queue path is removed only when the gateway's user owns it,
// even when it holds nothing but marker files.
func TestAStagedQueueDirectoryAnotherUserOwnsIsKept(t *testing.T) {
	parent := t.TempDir()
	foreign := queueStagePrefix(filepath.Join(parent, "queue")) + "foreign"
	stage := filepath.Join(parent, foreign)
	if err := os.Mkdir(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeQueueMarker(stage); err != nil {
		t.Fatal(err)
	}
	queueOwnedByGateway = func(info os.FileInfo) bool { return info.Name() != foreign }
	defer func() { queueOwnedByGateway = gatewaystate.OwnedByGateway }()
	if _, err := openQueueDir(filepath.Join(parent, "queue")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(stage, queueMarkerName)); err != nil {
		t.Fatalf("a staged directory another user owns was removed: %v", err)
	}
}

// TestAStagedQueueDirectoryNameFitsAnyQueueName: the staged name has one
// length and no pattern character whatever the queue is called, so a queue
// name with a `*` or near the file system's name limit is created, and an
// interrupted creation of it is cleaned up. Another queue's staged directory
// in the same parent is left alone.
func TestAStagedQueueDirectoryNameFitsAnyQueueName(t *testing.T) {
	for _, base := range []string{"q*", "q[1]?", strings.Repeat("l", 240)} {
		parent := t.TempDir()
		dir := filepath.Join(parent, base)
		stage := filepath.Join(parent, queueStagePrefix(dir)+"1")
		other := filepath.Join(parent, queueStagePrefix(filepath.Join(parent, "other"))+"1")
		for _, s := range []string{stage, other} {
			if err := os.Mkdir(s, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := writeQueueMarker(s); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := openQueueDir(dir); err != nil {
			t.Fatalf("queue %.12q: %v", base, err)
		}
		if _, err := os.Lstat(stage); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("queue %.12q: its staged directory was not removed: %v", base, err)
		}
		if _, err := os.Lstat(other); err != nil {
			t.Fatalf("queue %.12q: another queue's staged directory was removed: %v", base, err)
		}
	}
}

// TestAQueueDirectoryRefusedForItsModeLeavesNoDirectory: a file system that
// forces a mode giving group or other users access refuses the new directory
// before its marker is written, as an existing one is refused, and nothing is
// left at the queue path or beside it.
func TestAQueueDirectoryRefusedForItsModeLeavesNoDirectory(t *testing.T) {
	parent := t.TempDir()
	chmodQueueStage = func(name string, _ os.FileMode) error { return os.Chmod(name, 0o750) }
	defer func() { chmodQueueStage = os.Chmod }()
	_, err := openQueueDir(filepath.Join(parent, "queue"))
	if err == nil || !strings.Contains(err.Error(), "must not be accessible by group or other users") {
		t.Fatalf("open = %v, want the mode refusal", err)
	}
	if entries, _ := os.ReadDir(parent); len(entries) != 0 {
		t.Fatalf("a refused creation left %d entries", len(entries))
	}
}
