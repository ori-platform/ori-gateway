// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/evidence/custody"
	"github.com/ori-platform/ori-gateway/internal/evidence/faults"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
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

// TestAnArtifactIsNeverRetiredUnrecorded drives the runtime's acknowledgement
// through the return publisher: a queued receipt whose ledger record was lost
// is recorded before it retires, and while that record cannot be written the
// acknowledgement retires nothing. Once retired, a repetition in the return
// set stages nothing.
func TestAnArtifactIsNeverRetiredUnrecorded(t *testing.T) {
	r := newReturnRig(t)
	dir := r.sink.queue.dir
	// The record the receipt's staging failed to write.
	if err := os.Remove(ledgerPath(dir, rigDevice)); err != nil {
		t.Fatal(err)
	}
	r.sink.staged.files = map[string]*stagedFile{}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if err := r.handle(rigTopic, r.decision(rigDevice, "applied", "", nil)); err == nil {
		t.Fatal("an acknowledgement retired a receipt whose record could not be written")
	}
	r.headKept()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	r.advance()
	if err := r.handle(rigTopic, r.decision(rigDevice, "applied", "", nil)); err != nil || r.sink.Len() != 0 {
		t.Fatalf("the acknowledgement once the record can be written = %v with %d queued, want retired", err, r.sink.Len())
	}
	if err := r.sink.Store(context.Background(), AuthorityArtifact{
		Type: AuthorityDeliveryReceipt, DeviceID: rigDevice, Payload: r.artifact,
	}); err != nil || r.sink.Len() != 0 {
		t.Fatalf("the retired receipt repeated = %v with %d queued, want nothing staged", err, r.sink.Len())
	}
}

// TestAnArtifactTheQueueRefusedIsNotRecorded holds the order queue, then
// record: an artifact the return queue cannot take is not recorded as staged,
// so the next response stages it once there is room.
func TestAnArtifactTheQueueRefusedIsNotRecorded(t *testing.T) {
	const device = "site-a-edge-01"
	sink, err := OpenDurableAuthoritySink(QueueOptions{Directory: filepath.Join(t.TempDir(), "return"), MaxItems: 1, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	first := AuthorityArtifact{Type: AuthorityDeliveryReceipt, DeviceID: device, Payload: validReceiptBytes(device, 1, 1)}
	second := AuthorityArtifact{Type: AuthorityEpochConfirmation, DeviceID: device, Payload: validEpochConfirmationBytes(device)}
	if err := sink.Store(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	if err := sink.Store(context.Background(), second); err == nil {
		t.Fatal("a full return queue staged the confirmation")
	}
	retireAll(t, sink)
	if err := sink.Store(context.Background(), second); err != nil || sink.Len() != 1 {
		t.Fatalf("the confirmation once there is room = %v with %d queued, want it staged", err, sink.Len())
	}
}

// TestACustodyAcknowledgementIsNeverLedgered: custody acknowledgements are
// the gateway's own, not authority artifacts, and a re-admitted artifact may
// need its acknowledgement again, so one retired is queued again when staged.
func TestACustodyAcknowledgementIsNeverLedgered(t *testing.T) {
	const device = "site-a-edge-01"
	dir := filepath.Join(t.TempDir(), "return")
	sink := openLedgerSink(t, dir)
	signer, err := custody.NewSigner("published-test-custody-secret-with-enough-entropy-0123456789")
	if err != nil {
		t.Fatal(err)
	}
	ack, _, err := signer.Acknowledge(device, 1, payloadDigest(deviceEnvelope(device, 1)), 1787000000000)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := mqttauth.CanonicalJSONWithoutAuth(ack)
	if err != nil {
		t.Fatal(err)
	}
	artifact := AuthorityArtifact{Type: InboundCustodyAcknowledgement, DeviceID: device, Payload: payload}
	for range 2 {
		if err := sink.Store(context.Background(), artifact); err != nil || sink.Len() != 1 {
			t.Fatalf("custody acknowledgement staged = %v with %d queued, want it queued", err, sink.Len())
		}
		retireAll(t, sink)
	}
	if _, err := os.Stat(ledgerPath(dir, device)); !os.IsNotExist(err) {
		t.Fatalf("a custody acknowledgement wrote a ledger: %v", err)
	}
}

// TestALedgerWriteFailureRaisesStoreUnavailable: a record that cannot be
// written fails staging and raises the return store's store_unavailable.
func TestALedgerWriteFailureRaisesStoreUnavailable(t *testing.T) {
	const device = "site-a-edge-01"
	recorder := faults.NewRecorder()
	dir := filepath.Join(t.TempDir(), "return")
	sink, err := OpenDurableAuthoritySink(QueueOptions{Directory: dir, MaxItems: 10, MaxBytes: 1 << 20, Faults: recorder, FaultSource: "return"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ledgerPath(dir, device), nil, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := sink.Store(context.Background(), AuthorityArtifact{
		Type: AuthorityDeliveryReceipt, DeviceID: device, Payload: validReceiptBytes(device, 1, 1),
	}); err == nil {
		t.Fatal("staging reported success without its ledger record")
	}
	if !slices.Contains(recorder.Active(), faults.StoreUnavailable) {
		t.Fatalf("faults %v, want store_unavailable", recorder.Active())
	}
}
