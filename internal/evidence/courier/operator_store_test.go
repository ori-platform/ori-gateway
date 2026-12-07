// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"errors"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/evidence/faults"
	"github.com/ori-platform/ori-gateway/internal/operatorsocket"
)

const operatorTestEpoch = "sha256:7f1b65b8b24f69807441d80c8901207cf22657a9630b12901418a99efbd36f0a"

var operatorTestKey = operatorsocket.Key{
	DeviceID: "site-a-edge-01", AnchorEpochID: operatorTestEpoch, ArtifactType: string(ArtifactCheckpoint),
	RefusalStatus: http.StatusConflict, Reason: "conflict",
}

// archiveRefused admits payload for the test device and archives it under the
// test incident's key.
func archiveRefused(t *testing.T, q *DurableQueue, payload []byte) {
	t.Helper()
	id, err := q.Enqueue(ArtifactCheckpoint, payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Archive(id.ID, Retention{
		ArtifactDigest: payloadDigest(payload), ArtifactType: ArtifactCheckpoint, DeviceID: operatorTestKey.DeviceID,
		AnchorEpochID: operatorTestEpoch, RefusalStatus: http.StatusConflict, Reason: "conflict",
	}); err != nil {
		t.Fatal(err)
	}
}

// storeFiles reads every file in dir but the one named except.
func storeFiles(t *testing.T, dir, except string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	files := make(map[string]string, len(entries))
	for _, entry := range entries {
		if entry.Name() == except || entry.Name() == probeFileName {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		files[entry.Name()] = string(raw)
	}
	return files
}

// TestAcknowledgementIsAlertOnly holds that an acknowledgement changes alert
// visibility and nothing else: every queued artifact, its order and custody,
// each lane's delivery state and the handoff generation are unchanged, on disk
// byte for byte and after a restart, and only the incident's own record
// changes.
func TestAcknowledgementIsAlertOnly(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queue")
	q := openTestQueueAt(t, dir, 10, 1<<20)
	clk := time.UnixMilli(1787000000000)
	q.now = func() time.Time { return clk }
	archiveRefused(t, q, deviceCheckpoint(operatorTestKey.DeviceID, 1))
	for _, highWater := range []int{2, 3} {
		if _, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint(operatorTestKey.DeviceID, highWater)); err != nil {
			t.Fatal(err)
		}
	}
	incidentFile := operatorIncidentName(operatorTestKey)
	beforeFiles := storeFiles(t, dir, incidentFile)
	before := q.statusSnapshot()
	beforeLen, beforeDevice, beforeGeneration := q.Len(), q.LenDevice(operatorTestKey.DeviceID), q.HandoffGeneration(operatorTestKey.DeviceID)
	if len(before.incidents) != 1 {
		t.Fatalf("%d incidents in status before the acknowledgement, want 1", len(before.incidents))
	}

	clk = clk.Add(time.Minute)
	entry, err := q.OperatorStore().Acknowledge(operatorTestKey, operatorsocket.RootUID, clk.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	if entry.Acknowledgement == nil || entry.Acknowledgement.Count != 1 || entry.Acknowledgement.AtMS != clk.UnixMilli() {
		t.Fatalf("acknowledgement = %+v", entry.Acknowledgement)
	}

	check := func(q *DurableQueue, when string) {
		t.Helper()
		if got := storeFiles(t, dir, incidentFile); !maps.Equal(got, beforeFiles) {
			t.Fatalf("%s: the acknowledgement changed a file other than its incident's", when)
		}
		after := q.statusSnapshot()
		if after.pending != before.pending || !maps.Equal(after.lanes, before.lanes) ||
			!reflect.DeepEqual(after.stopped, before.stopped) || after.stoppedFull != before.stoppedFull {
			t.Fatalf("%s: the acknowledgement changed custody or delivery state", when)
		}
		if q.Len() != beforeLen || q.LenDevice(operatorTestKey.DeviceID) != beforeDevice {
			t.Fatalf("%s: the acknowledgement changed what is queued", when)
		}
		if len(after.incidents) != 0 {
			t.Fatalf("%s: an acknowledged incident is still in status", when)
		}
		if got := q.Incidents(); len(got) != 1 || len(got[0].Members) != 1 {
			t.Fatalf("%s: the acknowledgement changed the incident's members: %+v", when, got)
		}
	}
	check(q, "after the acknowledgement")
	if q.HandoffGeneration(operatorTestKey.DeviceID) != beforeGeneration {
		t.Fatal("the acknowledgement advanced the handoff generation")
	}
	check(openTestQueueAt(t, dir, 10, 1<<20), "after a restart")
}

// TestIncidentReopensOnNewRefusal holds gateway-evidence-carriage/v1's reopen
// rule: an acknowledged incident reopens when a distinct member is archived
// into it: the socket reports it unacknowledged, its record keeps the
// acknowledgement that no longer covers its members, and an artifact archived again that is already a member
// reopens nothing; a reopened incident stays open across a restart.
func TestIncidentReopensOnNewRefusal(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queue")
	q := openTestQueueAt(t, dir, 10, 1<<20)
	clk := time.UnixMilli(1787000000000)
	q.now = func() time.Time { return clk }
	first := deviceCheckpoint(operatorTestKey.DeviceID, 1)
	archiveRefused(t, q, first)
	clk = clk.Add(time.Minute)
	if _, err := q.OperatorStore().Acknowledge(operatorTestKey, operatorsocket.RootUID, clk.UnixMilli()); err != nil {
		t.Fatal(err)
	}

	clk = clk.Add(time.Minute)
	archiveRefused(t, q, first)
	if got := q.statusSnapshot().incidents; len(got) != 0 {
		t.Fatalf("a member archived again reopened the incident: %+v", got)
	}

	clk = clk.Add(time.Minute)
	archiveRefused(t, q, deviceCheckpoint(operatorTestKey.DeviceID, 2))
	for _, view := range []struct {
		when string
		q    *DurableQueue
	}{{"after the new refusal", q}, {"after a restart", openTestQueueAt(t, dir, 10, 1<<20)}} {
		got := view.q.statusSnapshot().incidents
		if len(got) != 1 || got[0].Count != 2 || got[0].LastRefusedAtMS != clk.UnixMilli() {
			t.Fatalf("%s: status incidents = %+v, want the one incident reopened with 2 members", view.when, got)
		}
		entries, _, err := view.q.OperatorStore().Incidents(nil, operatorsocket.IncidentsPageSize)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 || entries[0].Key != operatorTestKey || entries[0].Count != 2 || entries[0].Acknowledgement != nil {
			t.Fatalf("%s: operator entries = %+v, want the same incident, unacknowledged", view.when, entries)
		}
		if records := view.q.Incidents(); len(records) != 1 || records[0].Acknowledgement == nil || records[0].Acknowledgement.Count != 1 {
			t.Fatalf("%s: the record = %+v, want the stale acknowledgement kept", view.when, records)
		}
	}
}

// TestAnOperatorReadRefusesWhileTheStoreIsUnavailable holds the store check
// under the queue lock: once a write has noted store_unavailable, every
// operator call refuses, whatever Readable reported before it, so an
// acknowledgement whose directory sync failed is never read back or answered
// as durable; nothing is written.
func TestAnOperatorReadRefusesWhileTheStoreIsUnavailable(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queue")
	recorder := faults.NewRecorder()
	q, err := OpenDurableQueue(QueueOptions{Directory: dir, MaxItems: 10, MaxBytes: 1 << 20, Faults: recorder, FaultSource: "outbound",
		Now: func() time.Time { return time.UnixMilli(1787000000000) }})
	if err != nil {
		t.Fatal(err)
	}
	archiveRefused(t, q, deviceCheckpoint(operatorTestKey.DeviceID, 1))
	store := q.OperatorStore()
	if !store.Readable() {
		t.Fatal("the store reads unavailable before any fault")
	}
	recorder.Note(faults.StoreUnavailable, "outbound", errors.New("a write failed after the check"))
	before := storeFiles(t, dir, "")
	if _, _, err := store.Incidents(nil, operatorsocket.IncidentsPageSize); !errors.Is(err, operatorsocket.ErrStoreUnavailable) {
		t.Fatalf("Incidents = %v, want ErrStoreUnavailable", err)
	}
	if _, _, _, err := store.IncidentMembers(operatorTestKey, 0, operatorsocket.MembersPageSize); !errors.Is(err, operatorsocket.ErrStoreUnavailable) {
		t.Fatalf("IncidentMembers = %v, want ErrStoreUnavailable", err)
	}
	if _, err := store.Acknowledge(operatorTestKey, operatorsocket.RootUID, 1787000060000); !errors.Is(err, operatorsocket.ErrStoreUnavailable) {
		t.Fatalf("Acknowledge = %v, want ErrStoreUnavailable", err)
	}
	if !maps.Equal(storeFiles(t, dir, ""), before) || q.Incidents()[0].Acknowledgement != nil {
		t.Fatal("a refused acknowledgement wrote")
	}
}

// TestALandedArchiveIsServedAsTheStoreHoldsIt: an archive whose incident
// record landed but whose directory sync failed is refused and keeps its
// queued artifact, yet the incident it wrote is the one served once a probe
// clears the fault: the server's answer equals a reopened store's, the
// acknowledgement reopened, never the stale acknowledged one.
func TestALandedArchiveIsServedAsTheStoreHoldsIt(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queue")
	recorder := faults.NewRecorder()
	clk := time.UnixMilli(1787000000000)
	q, err := OpenDurableQueue(QueueOptions{Directory: dir, MaxItems: 10, MaxBytes: 1 << 20, Faults: recorder, FaultSource: "outbound",
		Now: func() time.Time { return clk }})
	if err != nil {
		t.Fatal(err)
	}
	archiveRefused(t, q, deviceCheckpoint(operatorTestKey.DeviceID, 1))
	if _, err := q.OperatorStore().Acknowledge(operatorTestKey, operatorsocket.RootUID, clk.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	second := deviceCheckpoint(operatorTestKey.DeviceID, 2)
	id, err := q.Enqueue(ArtifactCheckpoint, second)
	if err != nil {
		t.Fatal(err)
	}
	q.syncDirectory = func(string) error { return errors.New("the sync fails after the rename lands") }
	if err := q.Archive(id.ID, Retention{
		ArtifactDigest: payloadDigest(second), ArtifactType: ArtifactCheckpoint, DeviceID: operatorTestKey.DeviceID,
		AnchorEpochID: operatorTestEpoch, RefusalStatus: http.StatusConflict, Reason: "conflict",
	}); err == nil {
		t.Fatal("an archive whose sync failed succeeded")
	}
	if _, ok := q.entries[id.ID]; !ok {
		t.Fatal("an archive that failed removed the queued artifact")
	}
	q.syncDirectory = nil
	if err := q.Probe(); err != nil {
		t.Fatal(err)
	}
	served, _, err := q.OperatorStore().Incidents(nil, operatorsocket.IncidentsPageSize)
	if err != nil {
		t.Fatal(err)
	}
	reopened, _, err := openTestQueueAt(t, dir, 10, 1<<20).OperatorStore().Incidents(nil, operatorsocket.IncidentsPageSize)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(served, reopened) || len(served) != 1 || served[0].Count != 2 || served[0].Acknowledgement != nil {
		t.Fatalf("served %+v, a reopened store %+v; want both the incident reopened with 2 members", served, reopened)
	}
}
