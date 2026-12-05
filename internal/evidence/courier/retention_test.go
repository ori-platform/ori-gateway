// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/evidence/faults"
	"github.com/ori-platform/ori-gateway/internal/evidence/refusal"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

type retentionVectors struct {
	Secret      string `json:"secret"`
	Attestation struct {
		Response struct {
			Status         int    `json:"status"`
			Reason         string `json:"reason"`
			ArtifactDigest string `json:"artifact_digest"`
		} `json:"response"`
		Retention   map[string]json.RawMessage `json:"retention"`
		PreimageHex string                     `json:"preimage_hex"`
		Defects     []struct {
			Name     string                     `json:"name"`
			Change   map[string]json.RawMessage `json:"change"`
			Expected string                     `json:"expected"`
		} `json:"defects"`
	} `json:"attestation"`
}

func loadRetentionVectors(t *testing.T) retentionVectors {
	t.Helper()
	raw, err := specvectors.Read("evidence-transport/vectors/retention-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors retentionVectors
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.Attestation.Defects) == 0 {
		t.Fatal("the retention attestation carries no defects")
	}
	return vectors
}

func TestTheRetentionAttestationVerifiesAndEveryDefectBreaksIt(t *testing.T) {
	vectors := loadRetentionVectors(t)
	att := vectors.Attestation
	var wire wireRetention
	raw, _ := json.Marshal(att.Retention)
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	preimage, err := retentionPreimage(wire)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(preimage); got != att.PreimageHex {
		t.Fatalf("preimage = %s, want the vector's %s", got, att.PreimageHex)
	}
	binding := retentionBinding{
		artifactDigest: att.Response.ArtifactDigest, artifactType: ArtifactType(wire.ArtifactType),
		deviceID: wire.DeviceID, status: att.Response.Status, reason: att.Response.Reason,
	}
	got, err := verifyRetention(raw, binding, []byte(vectors.Secret))
	if err != nil {
		t.Fatalf("the attestation does not verify: %v", err)
	}
	want := Retention{
		ArtifactDigest: wire.ArtifactDigest, ArtifactType: ArtifactType(wire.ArtifactType), DeviceID: wire.DeviceID,
		AnchorEpochID: wire.AnchorEpochID, RefusalStatus: wire.RefusalStatus, Reason: wire.Reason,
	}
	if got != want {
		t.Fatalf("verified retention = %#v, want %#v", got, want)
	}
	if _, err := verifyRetention(raw, binding, []byte(vectors.Secret+"x")); err == nil {
		t.Fatal("the attestation verified under another secret")
	}
	for _, defect := range att.Defects {
		t.Run(defect.Name, func(t *testing.T) {
			if defect.Expected != "unrecognised" {
				t.Fatalf("defect expectation %q this test does not model", defect.Expected)
			}
			changed := maps.Clone(att.Retention)
			maps.Copy(changed, defect.Change)
			mutated, _ := json.Marshal(changed)
			if _, err := verifyRetention(mutated, binding, []byte(vectors.Secret)); err == nil {
				t.Fatal("the defective retention verified")
			}
		})
	}
}

// TestARetentionBindsEveryMemberItNames re-signs each change, so only the
// binding, the member set or the format can refuse it, never the MAC.
func TestARetentionBindsEveryMemberItNames(t *testing.T) {
	const secret = "evidence-ingest-secret-with-at-least-32-bytes"
	payload := deviceCheckpoint("site-a-edge-01", 1)
	digest := payloadDigest(payload)
	binding := retentionBinding{
		artifactDigest: digest, artifactType: ArtifactCheckpoint, deviceID: "site-a-edge-01",
		status: http.StatusConflict, reason: "conflict",
	}
	for _, variant := range []string{
		"verified", "bad_mac", "digest_mismatch", "type_mismatch", "device_mismatch", "status_mismatch",
		"reason_mismatch", "extra_field", "wrong_version", "malformed_epoch", "missing_member", "duplicate_member",
		"uppercase_digest", "uppercase_epoch", "not_an_object",
	} {
		t.Run(variant, func(t *testing.T) {
			raw := signedRetention(t, variant, http.StatusConflict, "conflict", ArtifactCheckpoint, payload, secret)
			_, err := verifyRetention(raw, binding, []byte(secret))
			if (err == nil) != (variant == "verified") {
				t.Fatalf("verify error = %v", err)
			}
		})
	}
	// A registration names no epoch digest; an empty epoch verifies.
	registration := deviceRegistration("site-a-edge-01", 1)
	raw := signedRetention(t, "verified", http.StatusUnprocessableEntity, "commissioning_digest_mismatch", ArtifactAnchorRegistration, registration, secret)
	got, err := verifyRetention(raw, retentionBinding{
		artifactDigest: payloadDigest(registration), artifactType: ArtifactAnchorRegistration, deviceID: "site-a-edge-01",
		status: http.StatusUnprocessableEntity, reason: "commissioning_digest_mismatch",
	}, []byte(secret))
	if err != nil || got.AnchorEpochID != "" {
		t.Fatalf("registration retention = %#v, %v", got, err)
	}
}

func TestOnlyTheArchivingRowsArchive(t *testing.T) {
	archiving := map[[2]any]bool{
		{400, "malformed"}: true, {409, "conflict"}: true, {422, "bad_authenticator"}: true,
		{422, "binding_mismatch"}: true, {422, "commissioning_digest_mismatch"}: true,
	}
	for _, status := range []int{200, 400, 401, 403, 409, 413, 422, 429, 500, 503, 507} {
		for _, reason := range []string{
			"", "malformed", "conflict", "bad_authenticator", "binding_mismatch", "commissioning_digest_mismatch",
			"unknown_key", "pending_registration_conflict", "not_authorized", "retention_capacity_exhausted",
			"retention_capacity_unavailable", "unavailable", "wrong_purpose", refusal.Unrecognised,
		} {
			if got, want := refusal.Archives(status, reason), archiving[[2]any{status, reason}]; got != want {
				t.Errorf("Archives(%d, %q) = %v, want %v", status, reason, got, want)
			}
		}
	}
}

// signedRetention is the retention the authority would attach to a retained
// refusal of payload, signed under secret, changed as variant names and
// re-signed, so only the change can refuse it; "absent" is nil.
func signedRetention(t testing.TB, variant string, status int, reason string, kind ArtifactType, payload []byte, secret string) json.RawMessage {
	t.Helper()
	if variant == "absent" {
		return nil
	}
	var routing struct {
		AnchorEpochID string `json:"anchor_epoch_id"`
	}
	_ = json.Unmarshal(payload, &routing)
	epoch := routing.AnchorEpochID
	if !lowerHexDigest(epoch, "sha256:") {
		epoch = ""
	}
	wire := wireRetention{
		V: 1, ArtifactDigest: payloadDigest(payload), ArtifactType: string(kind), DeviceID: recordDevice(payload),
		AnchorEpochID: epoch, RefusalStatus: status, Reason: reason, DecidedAtMS: 1787000003000,
		KeyID: "hkdf-sha256:169ab7dc3fdf30297687df61205d72ac",
	}
	switch variant {
	case "verified", "bad_mac", "extra_field", "missing_member", "duplicate_member", "not_an_object":
	case "digest_mismatch":
		wire.ArtifactDigest = payloadDigest(append(payload, ' '))
	case "uppercase_digest":
		wire.ArtifactDigest = "sha256:" + strings.ToUpper(strings.TrimPrefix(wire.ArtifactDigest, "sha256:"))
	case "type_mismatch":
		wire.ArtifactType = string(ArtifactDeliveryEnvelope)
		if kind == ArtifactDeliveryEnvelope {
			wire.ArtifactType = string(ArtifactCheckpoint)
		}
	case "device_mismatch":
		wire.DeviceID += "-other"
	case "status_mismatch":
		wire.RefusalStatus = http.StatusConflict
		if status == http.StatusConflict {
			wire.RefusalStatus = http.StatusUnprocessableEntity
		}
	case "reason_mismatch":
		wire.Reason = "bad_authenticator"
		if reason == wire.Reason {
			wire.Reason = "binding_mismatch"
		}
	case "wrong_version":
		wire.V = 2
	case "malformed_epoch":
		wire.AnchorEpochID = "epoch-1"
	case "uppercase_epoch":
		wire.AnchorEpochID = "sha256:" + strings.ToUpper(strings.TrimPrefix(wire.AnchorEpochID, "sha256:"))
	default:
		t.Fatalf("retention variant %q the harness cannot express", variant)
	}
	preimage, err := retentionPreimage(wire)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(preimage)
	wire.MAC = "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil))
	if variant == "bad_mac" {
		wire.MAC = "hmac-sha256:" + strings.Repeat("0", 64)
	}
	raw, _ := json.Marshal(wire)
	switch variant {
	case "extra_field":
		raw = append(raw[:len(raw)-1], `,"note":"x"}`...)
	case "missing_member":
		var members map[string]json.RawMessage
		_ = json.Unmarshal(raw, &members)
		delete(members, "key_id")
		raw, _ = json.Marshal(members)
	case "duplicate_member":
		raw = append(raw[:len(raw)-1], `,"reason":"conflict"}`...)
	case "not_an_object":
		raw = json.RawMessage(`"retained"`)
	}
	return raw
}

func TestAnArchiveCommitsTheIncidentBeforeTheRecordLeavesAndSurvivesARestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queue")
	q := openTestQueueAt(t, dir, 10, 1<<20)
	clk := time.UnixMilli(1787000000000)
	q.now = func() time.Time { return clk }
	first := deviceCheckpoint("site-a-edge-01", 1)
	second := deviceCheckpoint("site-a-edge-01", 2)
	var ids []string
	for _, payload := range [][]byte{first, second} {
		id, err := q.Enqueue(ArtifactCheckpoint, payload)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id.ID)
	}
	retained := func(payload []byte) Retention {
		return Retention{
			ArtifactDigest: payloadDigest(payload), ArtifactType: ArtifactCheckpoint, DeviceID: "site-a-edge-01",
			AnchorEpochID: "sha256:7f1b65b8b24f69807441d80c8901207cf22657a9630b12901418a99efbd36f0a",
			RefusalStatus: http.StatusConflict, Reason: "conflict",
		}
	}
	generation := q.HandoffGeneration("site-a-edge-01")
	if err := q.Archive(ids[0], retained(second)); err == nil {
		t.Fatal("a retention naming another artifact archived the head")
	}
	if q.Len() != 2 || len(q.Incidents()) != 0 {
		t.Fatal("a refused archive changed the queue or the incidents")
	}
	if err := q.Archive(ids[0], retained(first)); err != nil {
		t.Fatal(err)
	}
	clk = clk.Add(time.Minute)
	if err := q.Archive(ids[1], retained(second)); err != nil {
		t.Fatal(err)
	}
	if q.Len() != 0 {
		t.Fatalf("queue length %d after archiving both, want 0", q.Len())
	}
	if q.HandoffGeneration("site-a-edge-01") != generation {
		t.Fatal("an archive advanced the handoff generation")
	}
	incidents := q.Incidents()
	if len(incidents) != 1 {
		t.Fatalf("%d incidents, want one for the shared key", len(incidents))
	}
	got := incidents[0]
	if len(got.Members) != 2 || got.Members[0] != payloadDigest(first) || got.Members[1] != payloadDigest(second) ||
		got.FirstRefusedAtMS != 1787000000000 || got.LastRefusedAtMS != 1787000060000 {
		t.Fatalf("incident = %#v", got)
	}
	// The same artifact admitted again and archived again changes nothing.
	id, err := q.Enqueue(ArtifactCheckpoint, first)
	if err != nil {
		t.Fatal(err)
	}
	clk = clk.Add(time.Minute)
	if err := q.Archive(id.ID, retained(first)); err != nil {
		t.Fatal(err)
	}
	again := q.Incidents()
	if len(again) != 1 || len(again[0].Members) != 2 || again[0].LastRefusedAtMS != 1787000060000 {
		t.Fatalf("re-archiving a member changed the incident: %#v", again)
	}
	reopened := openTestQueueAt(t, dir, 10, 1<<20)
	if restored := reopened.Incidents(); len(restored) != 1 || len(restored[0].Members) != 2 ||
		restored[0].Members[1] != payloadDigest(second) || restored[0].FirstRefusedAtMS != got.FirstRefusedAtMS {
		t.Fatalf("incidents after a restart = %#v", restored)
	}
}

func TestAnArchiveThatCannotCommitLeavesTheRecordQueued(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queue")
	q := openTestQueueAt(t, dir, 10, 1<<20)
	payload := deviceCheckpoint("site-a-edge-01", 1)
	id, err := q.Enqueue(ArtifactCheckpoint, payload)
	if err != nil {
		t.Fatal(err)
	}
	restore := unwritable(t, dir)
	err = q.Archive(id.ID, Retention{
		ArtifactDigest: payloadDigest(payload), ArtifactType: ArtifactCheckpoint, DeviceID: "site-a-edge-01",
		RefusalStatus: http.StatusConflict, Reason: "conflict",
	})
	restore()
	if err == nil {
		t.Fatal("an archive committed into an unwritable directory")
	}
	if q.Len() != 1 || len(q.Incidents()) != 0 {
		t.Fatal("a failed archive released the record or recorded an incident")
	}
}

func TestAnIncidentFileThatDoesNotValidateFailsTheOpen(t *testing.T) {
	valid := IncidentRecord{
		V: incidentRecordVersion, DeviceID: "site-a-edge-01", ArtifactType: ArtifactCheckpoint,
		RefusalStatus: http.StatusConflict, Reason: "conflict", FirstRefusedAtMS: 1, LastRefusedAtMS: 2,
		Members: []string{payloadDigest([]byte("a"))},
	}
	cases := map[string]func(*IncidentRecord, *string){
		"unarchiving refusal":   func(r *IncidentRecord, _ *string) { r.Reason = "unknown_key" },
		"duplicate members":     func(r *IncidentRecord, _ *string) { r.Members = append(r.Members, r.Members[0]) },
		"no members":            func(r *IncidentRecord, _ *string) { r.Members = nil },
		"times out of order":    func(r *IncidentRecord, _ *string) { r.LastRefusedAtMS = 0 },
		"name of another key":   func(_ *IncidentRecord, name *string) { *name = incidentFilePrefix + strings.Repeat("0", 64) },
		"epoch not a digest":    func(r *IncidentRecord, _ *string) { r.AnchorEpochID = "epoch-1" },
		"unsupported version":   func(r *IncidentRecord, _ *string) { r.V = 2 },
		"inbound artifact type": func(r *IncidentRecord, _ *string) { r.ArtifactType = ArtifactType("delivery_receipt") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "queue")
			openTestQueueAt(t, dir, 10, 1<<20)
			record := valid
			record.Members = append([]string(nil), valid.Members...)
			file := valid.name()
			mutate(&record, &file)
			encoded, _ := json.Marshal(record)
			if err := os.WriteFile(filepath.Join(dir, file), encoded, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := OpenDurableQueue(QueueOptions{Directory: dir, MaxItems: 10, MaxBytes: 1 << 20}); err == nil {
				t.Fatal("the queue opened over an invalid incident record")
			}
		})
	}
	t.Run("valid opens", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "queue")
		openTestQueueAt(t, dir, 10, 1<<20)
		encoded, _ := json.Marshal(valid)
		if err := os.WriteFile(filepath.Join(dir, valid.name()), encoded, 0o600); err != nil {
			t.Fatal(err)
		}
		q, err := OpenDurableQueue(QueueOptions{Directory: dir, MaxItems: 10, MaxBytes: 1 << 20})
		if err != nil {
			t.Fatal(err)
		}
		if len(q.Incidents()) != 1 {
			t.Fatal("the valid incident was not loaded")
		}
	})
	t.Run("not private", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "queue")
		openTestQueueAt(t, dir, 10, 1<<20)
		encoded, _ := json.Marshal(valid)
		path := filepath.Join(dir, valid.name())
		if err := os.WriteFile(path, encoded, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenDurableQueue(QueueOptions{Directory: dir, MaxItems: 10, MaxBytes: 1 << 20}); err == nil {
			t.Fatal("the queue opened over a world-readable incident record")
		}
	})
}

func TestAnArchivedRegistrationIsNoHandoff(t *testing.T) {
	q := openTestQueue(t, 10, 1<<20)
	payload := deviceRegistration("site-a-edge-01", 1)
	queued, err := q.Enqueue(ArtifactAnchorRegistration, payload)
	if err != nil {
		t.Fatal(err)
	}
	generation := q.HandoffGeneration("site-a-edge-01")
	if err := q.Archive(queued.ID, Retention{
		ArtifactDigest: payloadDigest(payload), ArtifactType: ArtifactAnchorRegistration, DeviceID: "site-a-edge-01",
		RefusalStatus: http.StatusUnprocessableEntity, Reason: "commissioning_digest_mismatch",
	}); err != nil {
		t.Fatal(err)
	}
	if q.Len() != 0 {
		t.Fatal("the registration was not archived")
	}
	if got := q.HandoffGeneration("site-a-edge-01"); got != generation {
		t.Fatalf("handoff generation %d after archiving a registration, want %d unchanged", got, generation)
	}
}

// TestAnArchiveWhoseIncidentCannotBeWrittenHoldsOnlyInMemory fails the
// incident write alone, leaving the directory writable, so a durable hold
// could be written if the worker tried.
func TestAnArchiveWhoseIncidentCannotBeWrittenHoldsOnlyInMemory(t *testing.T) {
	const secret = "evidence-ingest-secret-with-at-least-32-bytes"
	dir := filepath.Join(t.TempDir(), "queue")
	recorder := faults.NewRecorder()
	q, err := OpenDurableQueue(QueueOptions{
		Directory: dir, MaxItems: 10, MaxBytes: 1 << 20, Faults: recorder, FaultSource: "queue",
	})
	if err != nil {
		t.Fatal(err)
	}
	payload := deviceCheckpoint("site-a-edge-01", 1)
	queued, err := q.Enqueue(ArtifactCheckpoint, payload)
	if err != nil {
		t.Fatal(err)
	}
	retention := signedRetention(t, "verified", http.StatusConflict, "conflict", ArtifactCheckpoint, payload, secret)
	var epoch struct {
		AnchorEpochID string `json:"anchor_epoch_id"`
	}
	_ = json.Unmarshal(retention, &epoch)
	// A directory, holding a file, where the incident's file must go.
	blocker := filepath.Join(dir, incidentName("site-a-edge-01", epoch.AnchorEpochID, ArtifactCheckpoint, http.StatusConflict, "conflict"))
	if err := os.MkdirAll(filepath.Join(blocker, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	outcome := "refused_retained"
	var calls atomic.Int64
	channel, err := NewHTTPChannel(HTTPChannelOptions{
		Endpoint: fakeAuthorityURL, ClientID: "site-a-gateway", Secret: secret,
		HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			calls.Add(1)
			return vectorHTTPResponse(http.StatusConflict, "json", &outcome, "conflict", true, false, "",
				payloadDigest(payload), nil, nil, retention), nil
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	worker, err := NewDeliveryWorker(q, channel, &fakeAuthoritySink{}, DeliveryWorkerOptions{
		RetryInterval: time.Second, BlockedReminderInterval: time.Hour, Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	running := startWorker(t, worker)
	waitFor(t, "the head held", func() bool { return worker.Status().Held != nil })
	for range 5 {
		worker.NotifyDevice("site-a-edge-01")
	}
	time.Sleep(50 * time.Millisecond)
	running.stop()
	status := worker.Status()
	if status.Held.Persisted || status.LastError != "channel_permanent_refusal" {
		t.Fatalf("held %#v, last error %q: want an unpersisted hold recorded as a terminal refusal", status.Held, status.LastError)
	}
	if _, ok := q.HoldFor(queued.ID); ok {
		t.Fatal("a durable hold was recorded for a head whose archive failed")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".ori-evidence-hold-") {
			t.Fatalf("hold file %s written for a head whose archive failed", entry.Name())
		}
	}
	if q.Len() != 1 || calls.Load() != 1 {
		t.Fatalf("queue %d, attempts %d: want the head kept and sent once in this process", q.Len(), calls.Load())
	}
	if !slices.Contains(recorder.Active(), faults.StoreUnavailable) {
		t.Fatalf("faults %v, want %s", recorder.Active(), faults.StoreUnavailable)
	}
}

func TestAnAcceptanceCarryingARetentionIsUnrecognised(t *testing.T) {
	const secret = "evidence-ingest-secret-with-at-least-32-bytes"
	q := openTestQueue(t, 10, 1<<20)
	payload := deviceCheckpoint("site-a-edge-01", 1)
	queued, err := q.Enqueue(ArtifactCheckpoint, payload)
	if err != nil {
		t.Fatal(err)
	}
	retention := signedRetention(t, "verified", http.StatusConflict, "conflict", ArtifactCheckpoint, payload, secret)
	accepted := "accepted"
	channel, err := NewHTTPChannel(HTTPChannelOptions{
		Endpoint: fakeAuthorityURL, ClientID: "site-a-gateway", Secret: secret,
		HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return vectorHTTPResponse(http.StatusOK, "json", &accepted, "", true, false, "",
				payloadDigest(payload), nil, nil, retention), nil
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := channel.Deliver(context.Background(), queued); !errors.Is(err, ErrUnrecognisedOutcome) {
		t.Fatalf("a 200 carrying a retention: %v, want an unrecognised outcome", err)
	}
}

// TestALaneAnArchiveEmptiedDeliversCleanly holds the next head's first attempt
// in the authority after an archive: the lane is not listed while it is in
// flight, and last_error still records the archived terminal refusal.
func TestALaneAnArchiveEmptiedDeliversCleanly(t *testing.T) {
	const secret = "evidence-ingest-secret-with-at-least-32-bytes"
	q := openTestQueue(t, 10, 1<<20)
	first := deviceCheckpoint("site-a-edge-01", 1)
	second := deviceCheckpoint("site-a-edge-01", 2)
	retention := signedRetention(t, "verified", http.StatusConflict, "conflict", ArtifactCheckpoint, first, secret)
	retained, accepted := "refused_retained", "accepted"
	inFlight := make(chan struct{})
	release := make(chan struct{})
	channel, err := NewHTTPChannel(HTTPChannelOptions{
		Endpoint: fakeAuthorityURL, ClientID: "site-a-gateway", Secret: secret,
		HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			body, _ := io.ReadAll(req.Body)
			if string(body) == string(first) {
				return vectorHTTPResponse(http.StatusConflict, "json", &retained, "conflict", true, false, "",
					payloadDigest(first), nil, nil, retention), nil
			}
			close(inFlight)
			<-release
			return vectorHTTPResponse(http.StatusOK, "json", &accepted, "", true, false, "", payloadDigest(body), nil, nil, nil), nil
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, payload := range [][]byte{first, second} {
		if _, err := q.Enqueue(ArtifactCheckpoint, payload); err != nil {
			t.Fatal(err)
		}
	}
	worker, err := NewDeliveryWorker(q, channel, &fakeAuthoritySink{}, DeliveryWorkerOptions{
		RetryInterval: time.Second, BlockedReminderInterval: time.Hour, Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	running := startWorker(t, worker)
	<-inFlight
	status := worker.Status()
	close(release)
	waitFor(t, "the second head retired", func() bool { return q.Len() == 0 })
	running.stop()
	// The lane is clean; the gateway is degraded only by the archive's
	// incident.
	if len(status.Devices) != 0 || len(status.Incidents) != 1 || !status.Degraded {
		t.Fatalf("devices %+v, incidents %d, degraded %v while the next head's first attempt is in flight: want a clean lane beside one incident",
			status.Devices, len(status.Incidents), status.Degraded)
	}
	if status.LastError != "channel_permanent_refusal" || status.Pending != 1 {
		t.Fatalf("last error %q, pending %d: want the archive's terminal refusal and the in-flight head", status.LastError, status.Pending)
	}
}

// TestAStatusNeverCountsAnArchivedRefusalTwice polls the status while every
// artifact of several devices is archived: no snapshot counts one both as
// pending and as an incident member, or loses one.
func TestAStatusNeverCountsAnArchivedRefusalTwice(t *testing.T) {
	const secret = "evidence-ingest-secret-with-at-least-32-bytes"
	const devices, each = 4, 40
	q := openTestQueue(t, devices*each, 1<<26)
	retained := "refused_retained"
	channel, err := NewHTTPChannel(HTTPChannelOptions{
		Endpoint: fakeAuthorityURL, ClientID: "site-a-gateway", Secret: secret,
		HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			body, _ := io.ReadAll(req.Body)
			retention := signedRetention(t, "verified", http.StatusConflict, "conflict", ArtifactCheckpoint, body, secret)
			return vectorHTTPResponse(http.StatusConflict, "json", &retained, "conflict", true, false, "",
				payloadDigest(body), nil, nil, retention), nil
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	for d := range devices {
		for n := range each {
			if _, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint(fmt.Sprintf("dev-%d", d), n+1)); err != nil {
				t.Fatal(err)
			}
		}
	}
	worker, err := NewDeliveryWorker(q, channel, &fakeAuthoritySink{}, DeliveryWorkerOptions{
		RetryInterval: time.Second, BlockedReminderInterval: time.Hour, Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	running := startWorker(t, worker)
	defer running.stop()
	deadline := time.Now().Add(eventBound)
	for {
		status := worker.Status()
		members := 0
		for _, incident := range status.Incidents {
			members += incident.Count
		}
		if status.Pending+members != devices*each {
			t.Fatalf("pending %d + incident members %d = %d, want exactly %d: an archive was seen half done",
				status.Pending, members, status.Pending+members, devices*each)
		}
		if status.Pending == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d still pending at the deadline", status.Pending)
		}
	}
}

// retainingChannel answers every delivery with a verified retained 409
// conflict. While gate is set, each delivery first signals inFlight and
// waits for release.
func retainingChannel(t *testing.T, secret string, gate func() (chan<- struct{}, <-chan struct{})) *HTTPChannel {
	t.Helper()
	retained := "refused_retained"
	channel, err := NewHTTPChannel(HTTPChannelOptions{
		Endpoint: fakeAuthorityURL, ClientID: "site-a-gateway", Secret: secret,
		HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			body, _ := io.ReadAll(req.Body)
			if gate != nil {
				if inFlight, release := gate(); inFlight != nil {
					inFlight <- struct{}{}
					<-release
				}
			}
			retention := signedRetention(t, "verified", http.StatusConflict, "conflict", ArtifactCheckpoint, body, secret)
			return vectorHTTPResponse(http.StatusConflict, "json", &retained, "conflict", true, false, "",
				payloadDigest(body), nil, nil, retention), nil
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	return channel
}

// A re-offer of an archived artifact's bytes, which the runtime sends until
// it applies a custody acknowledgement, is queued like any admission: it is
// pending while it waits, and archiving it again changes no field of its
// incident (gateway-evidence-carriage/v1).
func TestAReOfferOfAnArchivedArtifactChangesNoIncidentField(t *testing.T) {
	const secret = "evidence-ingest-secret-with-at-least-32-bytes"
	q := openTestQueue(t, 10, 1<<20)
	payload := deviceCheckpoint("site-a-edge-01", 1)
	var gated atomic.Bool
	inFlight, release := make(chan struct{}), make(chan struct{})
	channel := retainingChannel(t, secret, func() (chan<- struct{}, <-chan struct{}) {
		if gated.Load() {
			return inFlight, release
		}
		return nil, nil
	})
	if _, err := q.Enqueue(ArtifactCheckpoint, payload); err != nil {
		t.Fatal(err)
	}
	worker, err := NewDeliveryWorker(q, channel, &fakeAuthoritySink{}, DeliveryWorkerOptions{
		RetryInterval: time.Second, BlockedReminderInterval: time.Hour, Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	running := startWorker(t, worker)
	defer running.stop()
	waitFor(t, "the first offer archived", func() bool { return q.Len() == 0 && len(q.Incidents()) == 1 })
	archived := worker.Status().Incidents

	// The re-offer arrives an hour later and is held in flight.
	gated.Store(true)
	q.mu.Lock()
	q.now = func() time.Time { return time.UnixMilli(1787003600900) }
	q.mu.Unlock()
	if _, err := q.Enqueue(ArtifactCheckpoint, payload); err != nil {
		t.Fatal(err)
	}
	worker.NotifyDevice("site-a-edge-01")
	<-inFlight
	pending := worker.Status()
	close(release)
	if pending.Pending != 1 || !slices.Equal(pending.Incidents, archived) || !pending.Degraded {
		t.Fatalf("while the re-offer is pending: pending %d, incidents %+v, degraded %v; want pending 1 beside the unchanged %+v",
			pending.Pending, pending.Incidents, pending.Degraded, archived)
	}
	waitFor(t, "the re-offer archived", func() bool { return q.Len() == 0 })
	if after := worker.Status().Incidents; !slices.Equal(after, archived) {
		t.Fatalf("re-archiving a member changed the incident: %+v, want %+v", after, archived)
	}
}

// An archive whose incident commits but whose record cannot be removed
// leaves the head held in memory with its own refusal and the store fault
// raised, beside the incident that already counts it. That is what a
// completed archive followed by a re-offer whose archive cannot commit looks
// like, which the contract allows. A restart resends it, the resend removes
// the record, and the incident is unchanged.
func TestAnArchiveWhoseRecordCannotBeRemovedStaysHeldBesideItsIncident(t *testing.T) {
	const secret = "evidence-ingest-secret-with-at-least-32-bytes"
	dir := filepath.Join(t.TempDir(), "queue")
	open := func(at int64) (*DurableQueue, *faults.Recorder) {
		recorder := faults.NewRecorder()
		q, err := OpenDurableQueue(QueueOptions{
			Directory: dir, MaxItems: 10, MaxBytes: 1 << 20, Faults: recorder, FaultSource: "outbound",
			Now: func() time.Time { return time.UnixMilli(at) },
		})
		if err != nil {
			t.Fatal(err)
		}
		return q, recorder
	}
	start := func(q *DurableQueue, recorder *faults.Recorder) (*DeliveryWorker, *runningWorker) {
		worker, err := NewDeliveryWorker(q, retainingChannel(t, secret, nil), &fakeAuthoritySink{}, DeliveryWorkerOptions{
			RetryInterval: time.Second, BlockedReminderInterval: time.Hour, Logger: slog.New(slog.DiscardHandler), Faults: recorder,
		})
		if err != nil {
			t.Fatal(err)
		}
		return worker, startWorker(t, worker)
	}
	q, recorder := open(1787000000900)
	payload := deviceCheckpoint("site-a-edge-01", 1)
	queued, err := q.Enqueue(ArtifactCheckpoint, payload)
	if err != nil {
		t.Fatal(err)
	}
	// A non-empty directory at the record's path cannot be unlinked.
	path := q.recordPath(queued.ID)
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(path, "occupied"), 0o700); err != nil {
		t.Fatal(err)
	}
	worker, running := start(q, recorder)
	waitFor(t, "the head held", func() bool { return len(worker.Status().Devices) == 1 })
	status := worker.Status()
	running.stop()
	wantIncident := []IncidentStatus{{
		DeviceID: "site-a-edge-01", AnchorEpochID: "sha256:7f1b65b8b24f69807441d80c8901207cf22657a9630b12901418a99efbd36f0a",
		ArtifactType: ArtifactCheckpoint, RefusalStatus: http.StatusConflict, Reason: "conflict",
		Count: 1, FirstRefusedAtMS: 1787000000900, LastRefusedAtMS: 1787000000900,
		FirstDigest: payloadDigest(payload), LatestDigest: payloadDigest(payload),
	}}
	device := status.Devices[0]
	if device.State != DeviceHeld || device.Held == nil || device.Held.RefusalStatus != http.StatusConflict ||
		device.Held.Reason != "conflict" || device.Held.ArtifactDigest != payloadDigest(payload) || device.Held.Persisted {
		t.Fatalf("device %+v held %+v: want the head held in memory at 409 conflict", device, device.Held)
	}
	if status.Pending != 1 || !slices.Equal(status.Incidents, wantIncident) || !slices.Contains(status.Faults, faults.StoreUnavailable) {
		t.Fatalf("pending %d, incidents %+v, faults %v: want the held head beside its incident, with the store fault",
			status.Pending, status.Incidents, status.Faults)
	}

	// The store recovers and the gateway restarts an hour later.
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, saved, 0o600); err != nil {
		t.Fatal(err)
	}
	reopened, recorder := open(1787003600900)
	worker, running = start(reopened, recorder)
	defer running.stop()
	waitFor(t, "the resend removed the record", func() bool { return reopened.Len() == 0 })
	if after := worker.Status(); after.Pending != 0 || len(after.Devices) != 0 || !slices.Equal(after.Incidents, wantIncident) {
		t.Fatalf("after the resend: pending %d, devices %+v, incidents %+v; want only the unchanged %+v",
			after.Pending, after.Devices, after.Incidents, wantIncident)
	}
}
