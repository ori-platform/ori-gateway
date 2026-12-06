// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

const carriageDevice = "site-a-edge-01"

func openCarriageSink(t *testing.T, dir string, versioned bool, maxItems int, maxBytes int64) *DurableAuthoritySink {
	t.Helper()
	opts := QueueOptions{Directory: dir, MaxItems: maxItems, MaxBytes: maxBytes, Devices: []string{carriageDevice}}
	if versioned {
		opts.VersionedDevices = []string{carriageDevice}
	}
	sink, err := OpenDurableAuthoritySink(opts)
	if err != nil {
		t.Fatal(err)
	}
	return sink
}

func carriageDisposition(n int) []byte {
	return fmt.Appendf(nil, `{"anchor_epoch_id":"sha256:7f1b65b8b24f69807441d80c8901207cf22657a9630b12901418a99efbd36f0a","decided_at_ms":%d,"device_id":%q,"key_id":"ed25519:authority","scope":"epoch","signature":"ed25519:authority","v":1}`, 1787000000000+n, carriageDevice)
}

func stageCarriage(t *testing.T, sink *DurableAuthoritySink, kind AuthorityArtifactType, payload []byte) {
	t.Helper()
	if err := sink.Store(context.Background(), AuthorityArtifact{Type: kind, DeviceID: carriageDevice, Payload: payload}); err != nil {
		t.Fatal(err)
	}
}

// carriageOrder lists the device's lane and its kept artifacts, each in
// order, by the names given to their bytes.
func carriageOrder(t *testing.T, sink *DurableAuthoritySink, names map[string][]byte) (lane, kept []string) {
	t.Helper()
	q := sink.queue
	q.mu.Lock()
	defer q.mu.Unlock()
	lane, kept = []string{}, []string{}
	for _, id := range q.order {
		for name, payload := range names {
			if string(q.entries[id].Payload) != string(payload) {
				continue
			}
			if q.kept[id] {
				kept = append(kept, name)
			} else {
				lane = append(lane, name)
			}
		}
	}
	return lane, kept
}

// TestARestageGoesAfterTheEntriesAlreadyInTheLane holds the order a changed
// declaration gives: kept artifacts staged again follow every entry already
// in the lane, a receipt received after them included, in the order the
// gateway received them; a later start under the same declaration moves
// nothing; and a change back keeps them again, each once, in their order.
func TestARestageGoesAfterTheEntriesAlreadyInTheLane(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "return")
	names := map[string][]byte{
		"r1": validReceiptBytes(carriageDevice, 1, 1), "d1": carriageDisposition(1),
		"r2": validReceiptBytes(carriageDevice, 2, 2), "d2": carriageDisposition(2), "d3": carriageDisposition(3),
	}
	sink := openCarriageSink(t, dir, false, 20, 1<<20)
	// Seven earlier receipts, so the restage moves d1 from sequence 9 to 12
	// and its record grows by a digit.
	for n := 10; n < 17; n++ {
		stageCarriage(t, sink, AuthorityDeliveryReceipt, validReceiptBytes(carriageDevice, n, n))
	}
	retireAll(t, sink)
	for _, name := range []string{"r1", "d1", "r2", "d2"} {
		kind := AuthorityDeliveryReceipt
		if name[0] == 'd' {
			kind = AuthorityEvidenceDisposition
		}
		stageCarriage(t, sink, kind, names[name])
	}
	if lane, kept := carriageOrder(t, sink, names); !slices.Equal(lane, []string{"r1", "r2"}) || !slices.Equal(kept, []string{"d1", "d2"}) {
		t.Fatalf("under gateway-api/v1: lane %v kept %v", lane, kept)
	}
	for range 2 {
		sink = openCarriageSink(t, dir, true, 20, 1<<20)
		if lane, kept := carriageOrder(t, sink, names); !slices.Equal(lane, []string{"r1", "r2", "d1", "d2"}) || len(kept) != 0 {
			t.Fatalf("restaged: lane %v kept %v, want r1 r2 d1 d2", lane, kept)
		}
		if sink.KeepsIncompatible() {
			t.Fatal("return_path_incompatible raised with nothing kept")
		}
		if counted, stored := sink.queue.StoredBytes(), recordBytesOnDisk(t, dir); counted != stored {
			t.Fatalf("%d bytes counted toward capacity, %d on disk", counted, stored)
		}
		// Every entry is now in the device's one lane: its record sizes, the
		// lane's and the device's counts all equal what is on disk.
		q := sink.queue
		q.mu.Lock()
		var sizes int64
		for _, size := range q.sizes {
			sizes += size
		}
		lane, device := q.laneBytes[LaneKey{Device: carriageDevice, Lane: LaneEvidence}], q.deviceBytes[carriageDevice]
		q.mu.Unlock()
		if stored := recordBytesOnDisk(t, dir); sizes != stored || lane != stored || device != stored {
			t.Fatalf("record sizes %d, lane %d, device %d; want %d on disk", sizes, lane, device, stored)
		}
	}
	stageCarriage(t, sink, AuthorityEvidenceDisposition, names["d3"])
	sink = openCarriageSink(t, dir, false, 20, 1<<20)
	if lane, kept := carriageOrder(t, sink, names); !slices.Equal(lane, []string{"r1", "r2"}) || !slices.Equal(kept, []string{"d1", "d2", "d3"}) {
		t.Fatalf("kept again: lane %v kept %v", lane, kept)
	}
	if !sink.KeepsIncompatible() || sink.Len() != 5 {
		t.Fatalf("kept %v with %d stored, want return_path_incompatible over 5", sink.KeepsIncompatible(), sink.Len())
	}
}

// recordBytesOnDisk sums the queue records in dir.
func recordBytesOnDisk(t *testing.T, dir string) int64 {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var total int64
	for _, entry := range entries {
		if filepath.Ext(entry.Name()) != queueFileSuffix || entry.Name()[0] == '.' {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			t.Fatal(err)
		}
		total += info.Size()
	}
	return total
}

// TestAStoreFromBeforeCarriageRecordsKeepsItsOrder opens a return store that
// holds no carriage record, as one an earlier release wrote, under
// gateway-evidence-carriage/v1: nothing was kept before, so nothing is
// restaged and its lane keeps the order it was received in.
func TestAStoreFromBeforeCarriageRecordsKeepsItsOrder(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "return")
	names := map[string][]byte{
		"r1": validReceiptBytes(carriageDevice, 1, 1), "d1": carriageDisposition(1), "r2": validReceiptBytes(carriageDevice, 2, 2),
	}
	earlier, err := OpenDurableAuthoritySink(QueueOptions{Directory: dir, MaxItems: 10, MaxBytes: 1 << 20, VersionedDevices: []string{carriageDevice}})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"r1", "d1", "r2"} {
		kind := AuthorityDeliveryReceipt
		if name[0] == 'd' {
			kind = AuthorityEvidenceDisposition
		}
		stageCarriage(t, earlier, kind, names[name])
	}
	if _, err := os.Stat(filepath.Join(dir, carriageRecordName(carriageDevice))); !os.IsNotExist(err) {
		t.Fatalf("a store opened with no configured devices wrote a carriage record: %v", err)
	}
	sink := openCarriageSink(t, dir, true, 10, 1<<20)
	if lane, kept := carriageOrder(t, sink, names); !slices.Equal(lane, []string{"r1", "d1", "r2"}) || len(kept) != 0 {
		t.Fatalf("lane %v kept %v, want r1 d1 r2", lane, kept)
	}
}

// TestARestageCutShortKeepsArrivalOrder holds a start that stopped part-way
// through a restage: the restage rewrites the last kept artifact first, so
// what it left are still in front, in arrival order, and the record still
// holds gateway-api/v1. A start under gateway-evidence-carriage/v1 restages
// them all after the lane's entries; a start under gateway-api/v1 keeps them
// in arrival order.
func TestARestageCutShortKeepsArrivalOrder(t *testing.T) {
	for _, versioned := range []bool{true, false} {
		t.Run(fmt.Sprint("versioned=", versioned), func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "return")
			names := map[string][]byte{
				"r1": validReceiptBytes(carriageDevice, 1, 1), "d1": carriageDisposition(1), "d2": carriageDisposition(2),
				"r2": validReceiptBytes(carriageDevice, 2, 2), "d3": carriageDisposition(3),
			}
			sink := openCarriageSink(t, dir, false, 10, 1<<20)
			for _, name := range []string{"r1", "d1", "d2", "r2", "d3"} {
				kind := AuthorityDeliveryReceipt
				if name[0] == 'd' {
					kind = AuthorityEvidenceDisposition
				}
				stageCarriage(t, sink, kind, names[name])
			}
			// The first write of a restage of d1, d2, d3: d3 at base+2.
			q := sink.queue
			q.mu.Lock()
			err := q.resequenceLocked(artifactID(artifactEvidenceDisposition, names["d3"]), q.nextSeq+2)
			q.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			sink = openCarriageSink(t, dir, versioned, 10, 1<<20)
			lane, kept := carriageOrder(t, sink, names)
			if versioned && (!slices.Equal(lane, []string{"r1", "r2", "d1", "d2", "d3"}) || len(kept) != 0) {
				t.Fatalf("lane %v kept %v, want r1 r2 d1 d2 d3", lane, kept)
			}
			if !versioned && (!slices.Equal(lane, []string{"r1", "r2"}) || !slices.Equal(kept, []string{"d1", "d2", "d3"})) {
				t.Fatalf("lane %v kept %v, want r1 r2 and d1 d2 d3 kept", lane, kept)
			}
		})
	}
}

// TestAKeptArtifactCountsTowardTheByteBound refuses a receipt the store's byte
// bound would admit were the kept disposition not counted toward it.
func TestAKeptArtifactCountsTowardTheByteBound(t *testing.T) {
	probe := openCarriageSink(t, filepath.Join(t.TempDir(), "probe"), false, 10, 1<<20)
	stageCarriage(t, probe, AuthorityEvidenceDisposition, carriageDisposition(1))
	kept := probe.queue.StoredBytes()
	if !probe.KeepsIncompatible() || kept == 0 || len(probe.queue.Lanes()) != 0 {
		t.Fatalf("the probe kept nothing, or keeps it in a lane: %d bytes, lanes %v", kept, probe.queue.Lanes())
	}
	bound := kept + 50

	fresh := openCarriageSink(t, filepath.Join(t.TempDir(), "fresh"), false, 10, bound)
	stageCarriage(t, fresh, AuthorityDeliveryReceipt, validReceiptBytes(carriageDevice, 1, 1))

	sink := openCarriageSink(t, filepath.Join(t.TempDir(), "return"), false, 10, bound)
	stageCarriage(t, sink, AuthorityEvidenceDisposition, carriageDisposition(1))
	err := sink.Store(context.Background(), AuthorityArtifact{Type: AuthorityDeliveryReceipt, DeviceID: carriageDevice, Payload: validReceiptBytes(carriageDevice, 1, 1)})
	var full *QueueFullError
	if !errors.As(err, &full) || full.Limit != "byte" {
		t.Fatalf("a receipt beyond the bytes a kept artifact holds = %v, want queue_full (byte)", err)
	}
}

// TestAReturnStoreAboveItsBoundsOpens holds the return store, which never
// evicts what it keeps, opening above its bounds and refusing new staging
// until it is below them, where the outbound queue refuses to open.
func TestAReturnStoreAboveItsBoundsOpens(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "return")
	sink := openCarriageSink(t, dir, false, 10, 1<<20)
	stageCarriage(t, sink, AuthorityEvidenceDisposition, carriageDisposition(1))
	stageCarriage(t, sink, AuthorityDeliveryReceipt, validReceiptBytes(carriageDevice, 1, 1))
	sink = openCarriageSink(t, dir, false, 1, 1<<20)
	if err := sink.Store(context.Background(), AuthorityArtifact{Type: AuthorityDeliveryReceipt, DeviceID: carriageDevice,
		Payload: validReceiptBytes(carriageDevice, 2, 2)}); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("staging above the bound = %v, want queue_full", err)
	}
	if sink.Len() != 2 {
		t.Fatalf("stored %d, want 2", sink.Len())
	}

	outbound := filepath.Join(t.TempDir(), "outbound")
	q := openTestQueueAt(t, outbound, 10, 1<<20)
	for i := 1; i <= 2; i++ {
		if _, err := q.Enqueue(ArtifactDeliveryEnvelope, deviceEnvelope(carriageDevice, i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := OpenDurableQueue(QueueOptions{Directory: outbound, MaxItems: 1, MaxBytes: 1 << 20}); err == nil {
		t.Fatal("an outbound queue above its bounds opened")
	}
}

// TestACarriageRecordIsChecked refuses to open a return store whose carriage
// record is not a private regular file holding exactly one of the two
// contracts under a well-formed name, and records each configured device's
// declaration exactly.
func TestACarriageRecordIsChecked(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "return")
	openCarriageSink(t, dir, true, 10, 1<<20)
	record := filepath.Join(dir, carriageRecordName(carriageDevice))
	if raw, err := os.ReadFile(record); err != nil || string(raw) != carriageVersioned {
		t.Fatalf("record %q, %v; want %s", raw, err, carriageVersioned)
	}
	openCarriageSink(t, dir, false, 10, 1<<20)
	if raw, err := os.ReadFile(record); err != nil || string(raw) != carriageGatewayAPI {
		t.Fatalf("record %q, %v; want %s", raw, err, carriageGatewayAPI)
	}
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, dir string)
	}{
		{"an unknown contract", func(t *testing.T, dir string) {
			writePrivate(t, filepath.Join(dir, carriageRecordName(carriageDevice)), carriageVersioned+"\n")
		}},
		{"a name that is not a digest", func(t *testing.T, dir string) {
			writePrivate(t, filepath.Join(dir, carriageRecordPrefix+"site-a"), carriageVersioned)
		}},
		{"a record others can read", func(t *testing.T, dir string) {
			path := filepath.Join(dir, carriageRecordName(carriageDevice))
			writePrivate(t, path, carriageVersioned)
			if err := os.Chmod(path, 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"a symbolic link", func(t *testing.T, dir string) {
			target := filepath.Join(t.TempDir(), "carriage")
			writePrivate(t, target, carriageVersioned)
			if err := os.Symlink(target, filepath.Join(dir, carriageRecordName(carriageDevice))); err != nil {
				t.Fatal(err)
			}
		}},
		{"a directory", func(t *testing.T, dir string) {
			if err := os.Mkdir(filepath.Join(dir, carriageRecordName(carriageDevice)), 0o700); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "return")
			openCarriageSink(t, dir, false, 10, 1<<20)
			if err := os.Remove(filepath.Join(dir, carriageRecordName(carriageDevice))); err != nil {
				t.Fatal(err)
			}
			tc.setup(t, dir)
			if _, err := OpenDurableAuthoritySink(QueueOptions{Directory: dir, MaxItems: 10, MaxBytes: 1 << 20}); err == nil {
				t.Fatal("the return store opened")
			}
		})
	}
}

func writePrivate(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}
