// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func openLedgerSink(t *testing.T, dir string) *DurableAuthoritySink {
	t.Helper()
	sink, err := OpenDurableAuthoritySink(QueueOptions{Directory: dir, MaxItems: 10, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	return sink
}

// retireAll removes every staged entry, as the runtime's acknowledgements do.
func retireAll(t *testing.T, sink *DurableAuthoritySink) {
	t.Helper()
	for _, id := range append([]string(nil), sink.queue.order...) {
		if err := sink.queue.Remove(id); err != nil {
			t.Fatal(err)
		}
	}
}

func ledgerPath(dir, device string) string {
	return filepath.Join(dir, stagedLedgerName(device))
}

// TestAStagedArtifactIsNeverStagedAgainOnceRetired holds staging idempotent by
// digest for the life of the identity (evidence-transport/v2): a receipt and a
// confirmation the runtime has acknowledged, repeated by a later response's
// return set, in this process or after a restart, are neither queued nor
// forwarded again, and that is not a staging failure.
func TestAStagedArtifactIsNeverStagedAgainOnceRetired(t *testing.T) {
	const device = "site-a-edge-01"
	dir := filepath.Join(t.TempDir(), "return")
	sink := openLedgerSink(t, dir)
	artifacts := []AuthorityArtifact{
		{Type: AuthorityDeliveryReceipt, DeviceID: device, Payload: validReceiptBytes(device, 1, 1)},
		{Type: AuthorityEpochConfirmation, DeviceID: device, Payload: validEpochConfirmationBytes(device)},
	}
	for _, artifact := range artifacts {
		if err := sink.Store(context.Background(), artifact); err != nil {
			t.Fatal(err)
		}
	}
	if sink.Len() != 2 {
		t.Fatalf("%d staged, want 2", sink.Len())
	}
	retireAll(t, sink)
	for _, artifact := range artifacts {
		if err := sink.Store(context.Background(), artifact); err != nil {
			t.Fatalf("a repeated %s is a staging failure: %v", artifact.Type, err)
		}
	}
	if sink.Len() != 0 {
		t.Fatalf("a retired artifact was staged again: %d queued", sink.Len())
	}
	reopened := openLedgerSink(t, dir)
	for _, artifact := range artifacts {
		if err := reopened.Store(context.Background(), artifact); err != nil {
			t.Fatal(err)
		}
	}
	if reopened.Len() != 0 {
		t.Fatalf("a retired artifact was staged again after a restart: %d queued", reopened.Len())
	}
	if info, err := os.Stat(ledgerPath(dir, device)); err != nil || info.Size() != 2*stagedRecordSize || info.Mode().Perm() != 0o600 {
		t.Fatalf("ledger %v, %v; want two private records", info, err)
	}
	// Another device's identical-looking artifact is its own.
	other := AuthorityArtifact{Type: AuthorityDeliveryReceipt, DeviceID: "site-b-edge-02", Payload: validReceiptBytes("site-b-edge-02", 1, 1)}
	if err := reopened.Store(context.Background(), other); err != nil || reopened.Len() != 1 {
		t.Fatalf("another device's receipt: %v, %d queued", err, reopened.Len())
	}
}

// TestAQueuedArtifactWhoseRecordWasLostIsRecordedAtOpen covers a crash between
// the durable enqueue and the ledger record: the next open records every
// queued authority artifact, so its later retirement cannot let the return
// set stage it again.
func TestAQueuedArtifactWhoseRecordWasLostIsRecordedAtOpen(t *testing.T) {
	const device = "site-a-edge-01"
	dir := filepath.Join(t.TempDir(), "return")
	sink := openLedgerSink(t, dir)
	receipt := AuthorityArtifact{Type: AuthorityDeliveryReceipt, DeviceID: device, Payload: validReceiptBytes(device, 1, 1)}
	if err := sink.Store(context.Background(), receipt); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(ledgerPath(dir, device)); err != nil {
		t.Fatal(err)
	}
	reopened := openLedgerSink(t, dir)
	retireAll(t, reopened)
	if err := reopened.Store(context.Background(), receipt); err != nil || reopened.Len() != 0 {
		t.Fatalf("after its record was restored at open: %v, %d queued; want nothing staged again", err, reopened.Len())
	}
}

// TestATornLedgerRecordIsReplaced: a write that never returned can leave part
// of a record. The open drops it, and the next record is written over it.
func TestATornLedgerRecordIsReplaced(t *testing.T) {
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
	if _, err := f.Write([]byte{stagedReceipt, 1, 2, 3, 4}); err != nil {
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
	retireAll(t, reopened)
	again := openLedgerSink(t, dir)
	for _, artifact := range []AuthorityArtifact{first, second} {
		if err := again.Store(context.Background(), artifact); err != nil {
			t.Fatal(err)
		}
	}
	if again.Len() != 0 {
		t.Fatalf("%d staged again after the torn record was replaced", again.Len())
	}
}

// TestALedgerThatIsNotItsOwnFailsTheOpen: a ledger file the gateway did not
// write, as a queue record, fails startup rather than being skipped.
func TestALedgerThatIsNotItsOwnFailsTheOpen(t *testing.T) {
	const device = "site-a-edge-01"
	record := make([]byte, stagedRecordSize)
	for name, setup := range map[string]func(dir string) error{
		"an unknown record type": func(dir string) error {
			return os.WriteFile(ledgerPath(dir, device), append([]byte{9}, record[1:]...), 0o600)
		},
		"a readable ledger": func(dir string) error {
			path := ledgerPath(dir, device)
			if err := os.WriteFile(path, append([]byte{stagedReceipt}, record[1:]...), 0o600); err != nil {
				return err
			}
			return os.Chmod(path, 0o644)
		},
		"a name that is not a device hash": func(dir string) error {
			return os.WriteFile(filepath.Join(dir, stagedLedgerPrefix+"site-a"), nil, 0o600)
		},
		"a symlink": func(dir string) error {
			target := filepath.Join(filepath.Dir(dir), "elsewhere")
			if err := os.WriteFile(target, nil, 0o600); err != nil {
				return err
			}
			return os.Symlink(target, ledgerPath(dir, device))
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "return")
			openLedgerSink(t, dir)
			if err := setup(dir); err != nil {
				t.Fatal(err)
			}
			if _, err := OpenDurableAuthoritySink(QueueOptions{Directory: dir, MaxItems: 10, MaxBytes: 1 << 20}); err == nil {
				t.Fatal("the return sink opened over a ledger it did not write")
			}
		})
	}
}

// TestTheOutboundQueueRefusesALedger: only the return queue keeps one.
func TestTheOutboundQueueRefusesALedger(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queue")
	openTestQueueAt(t, dir, 10, 1<<20)
	if err := os.WriteFile(ledgerPath(dir, "site-a-edge-01"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDurableQueue(QueueOptions{Directory: dir, MaxItems: 10, MaxBytes: 1 << 20}); err == nil ||
		!strings.Contains(err.Error(), "unexpected entry") {
		t.Fatalf("outbound queue open = %v, want an unexpected entry", err)
	}
}
