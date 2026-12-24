// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/evidence/courier"
	"github.com/ori-platform/ori-gateway/internal/evidence/faults"
	"github.com/ori-platform/ori-gateway/internal/site"
)

const (
	incidentSecret = "evidence-ingest-secret-with-at-least-32-bytes"
	incidentEpoch  = "sha256:7f1b65b8b24f69807441d80c8901207cf22657a9630b12901418a99efbd36f0a"
)

// retainingAuthority answers every artifact with refused_retained at the
// status and reason set for its digest, carrying a retention signed as
// evidence-transport/v2 defines it, written here independently of the
// courier's verifier.
type retainingAuthority struct {
	mu     sync.Mutex
	answer map[string][2]any // digest -> status, reason
}

func (a *retainingAuthority) RoundTrip(req *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	var routing struct {
		DeviceID      string `json:"device_id"`
		AnchorEpochID string `json:"anchor_epoch_id"`
	}
	_ = json.Unmarshal(body, &routing)
	a.mu.Lock()
	answer, ok := a.answer[digest]
	a.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("no answer for %s", digest)
	}
	retention := map[string]any{
		"v": 1, "artifact_digest": digest, "artifact_type": req.Header.Get("X-Ori-Evidence-Artifact-Type"),
		"device_id": routing.DeviceID, "anchor_epoch_id": routing.AnchorEpochID,
		"refusal_status": answer[0], "reason": answer[1], "decided_at_ms": 1787000003000,
		"key_id": "hkdf-sha256:169ab7dc3fdf30297687df61205d72ac",
	}
	// Every value is ASCII without characters encoding/json escapes, so its
	// sorted, compact encoding is the canonical form.
	canonical, _ := json.Marshal(retention)
	mac := hmac.New(sha256.New, []byte(incidentSecret))
	_, _ = mac.Write(append([]byte("ori.evidence_ingest_retention.v1\x00"), canonical...))
	retention["mac"] = "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil))
	raw, _ := json.Marshal(map[string]any{
		"v": 1, "outcome": "refused_retained", "reason": answer[1], "retriable": false,
		"artifact_digest": digest, "authority_artifacts": []any{}, "retention": retention,
	})
	return &http.Response{
		StatusCode: answer[0].(int), Header: http.Header{"Content-Type": []string{"application/json"}},
		Body: io.NopCloser(strings.NewReader(string(raw))),
	}, nil
}

// TestRealProjectionCarriesIncidents archives retained refusals through the
// real courier and reads the site-health projection: refusals that share the
// coalescing key are one incident, a different reason is another, every field
// is the archive's own, an incident alone degrades the courier, and nothing
// archived is pending, listed in devices or blocking.
func TestRealProjectionCarriesIncidents(t *testing.T) {
	var nowMS atomic.Int64
	q, err := courier.OpenDurableQueue(courier.QueueOptions{
		Directory: filepath.Join(t.TempDir(), "queue"), MaxItems: 100, MaxBytes: 1 << 26, Devices: []string{"dev-a", "dev-b"},
		Now: func() time.Time { return time.UnixMilli(nowMS.Load()) },
	})
	if err != nil {
		t.Fatal(err)
	}
	authority := &retainingAuthority{answer: map[string][2]any{}}
	channel, err := courier.NewHTTPChannel(courier.HTTPChannelOptions{
		Endpoint: "https://authority.invalid/v1/evidence/artifacts", ClientID: "site-a-gateway",
		Secret: incidentSecret, HTTPClient: &http.Client{Transport: authority},
	})
	if err != nil {
		t.Fatal(err)
	}
	worker, err := courier.NewDeliveryWorker(q, channel, nil, courier.DeliveryWorkerOptions{
		RetryInterval: time.Hour, Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- worker.Run(ctx) }()
	defer func() { cancel(); <-done }()

	digests := make([]string, 0, 3)
	for i, step := range []struct {
		status int
		reason string
	}{{409, "conflict"}, {422, "bad_authenticator"}, {409, "conflict"}} {
		payload := checkpointFor("dev-a", i+1)
		sum := sha256.Sum256(payload)
		digest := "sha256:" + hex.EncodeToString(sum[:])
		digests = append(digests, digest)
		authority.mu.Lock()
		authority.answer[digest] = [2]any{step.status, step.reason}
		authority.mu.Unlock()
		nowMS.Store(1787000100000 + int64(i)*1000)
		if _, err := q.Enqueue(courier.ArtifactCheckpoint, payload); err != nil {
			t.Fatal(err)
		}
		worker.NotifyDevice("dev-a")
		deadline := time.Now().Add(eventBound)
		for q.Len() != 0 {
			if time.Now().After(deadline) {
				t.Fatalf("archive %d did not happen", i)
			}
			time.Sleep(time.Millisecond)
		}
	}

	view := evidenceDeliveryView(worker)
	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	projection := decodeProjection(t, raw)
	if err := validateProjection(projection); err != nil {
		t.Fatalf("projection breaks the contract: %v\n%s", err, raw)
	}
	if view.Pending != 0 || view.Blocked || len(view.Devices) != 0 || len(view.Faults) != 0 || !view.Degraded ||
		view.LastError != "channel_permanent_refusal" {
		t.Fatalf("projection = %s", raw)
	}
	want := []map[string]any{
		{"device_id": "dev-a", "anchor_epoch_id": incidentEpoch, "artifact_type": "checkpoint", "refusal_status": 409,
			"reason": "conflict", "count": 2, "first_refused_at_ms": 1787000100000, "last_refused_at_ms": 1787000102000,
			"first_digest": digests[0], "latest_digest": digests[2]},
		{"device_id": "dev-a", "anchor_epoch_id": incidentEpoch, "artifact_type": "checkpoint", "refusal_status": 422,
			"reason": "bad_authenticator", "count": 1, "first_refused_at_ms": 1787000101000, "last_refused_at_ms": 1787000101000,
			"first_digest": digests[1], "latest_digest": digests[1]},
	}
	wantRaw, _ := json.Marshal(want)
	gotRaw, _ := json.Marshal(projection["incidents"])
	var gotIncidents, wantIncidents any
	_ = json.Unmarshal(gotRaw, &gotIncidents)
	_ = json.Unmarshal(wantRaw, &wantIncidents)
	if !reflect.DeepEqual(gotIncidents, wantIncidents) {
		t.Fatalf("incidents = %s, want %s", gotRaw, wantRaw)
	}
	for _, forbidden := range []string{"authority.invalid", "https", incidentSecret, "/"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("projection carries %q: %s", forbidden, raw)
		}
	}
}

// TestARemovedDeviceStaysInTheRealProjection restarts the courier without
// three devices that left evidence behind: one holding stopped custody, one
// with an incident, and one whose queued artifact the authority has not
// taken. Each is still named where its evidence is held, and the courier
// stays degraded.
func TestARemovedDeviceStaysInTheRealProjection(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queue")
	refused := checkpointFor("dev-c", 1)
	sum := sha256.Sum256(refused)
	// Only dev-c's artifact has an answer: every other send fails in transport.
	authority := &retainingAuthority{answer: map[string][2]any{
		"sha256:" + hex.EncodeToString(sum[:]): {409, "conflict"},
	}}
	settled := func(s courier.DeliveryStatus) bool {
		return s.Pending == 1 && len(s.Devices) == 1 && s.Devices[0].State == courier.DeviceBackingOff && len(s.Incidents) == 1
	}
	// run opens the queue for devices, delivers until settled and returns the
	// projection.
	run := func(devices []string, fill func(*courier.DurableQueue)) (*site.GatewayEvidenceDeliveryView, []byte) {
		t.Helper()
		q, err := courier.OpenDurableQueue(courier.QueueOptions{
			Directory: dir, MaxItems: 100, MaxBytes: 1 << 26, Devices: devices, VersionedDevices: devices,
		})
		if err != nil {
			t.Fatal(err)
		}
		if fill != nil {
			fill(q)
		}
		channel, err := courier.NewHTTPChannel(courier.HTTPChannelOptions{
			Endpoint: "https://authority.invalid/v1/evidence/artifacts", ClientID: "site-a-gateway",
			Secret: incidentSecret, HTTPClient: &http.Client{Transport: authority},
		})
		if err != nil {
			t.Fatal(err)
		}
		worker, err := courier.NewDeliveryWorker(q, channel, nil, courier.DeliveryWorkerOptions{
			RetryInterval: time.Hour, Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- worker.Run(ctx) }()
		defer func() { cancel(); <-done }()
		deadline := time.Now().Add(eventBound)
		for !settled(worker.Status()) {
			if time.Now().After(deadline) {
				t.Fatalf("with %v configured the courier did not settle: %+v", devices, worker.Status())
			}
			time.Sleep(time.Millisecond)
		}
		view := evidenceDeliveryView(worker)
		raw, err := json.Marshal(view)
		if err != nil {
			t.Fatal(err)
		}
		if err := validateProjection(decodeProjection(t, raw)); err != nil {
			t.Fatalf("real projection breaks the contract: %v\n%s", err, raw)
		}
		return view, raw
	}
	run([]string{"dev-a", "dev-b", "dev-c", "dev-d"}, func(q *courier.DurableQueue) {
		for _, payload := range [][]byte{checkpointFor("dev-a", 1), refused, checkpointFor("dev-d", 1)} {
			if _, err := q.Enqueue(courier.ArtifactCheckpoint, payload); err != nil {
				t.Fatal(err)
			}
		}
		if err := q.ApplyStop(courier.Stop{DeviceID: "dev-a", Scope: courier.StopScopeIdentity, AnchorEpochID: incidentEpoch}); err != nil {
			t.Fatal(err)
		}
	})
	view, raw := run([]string{"dev-b"}, nil)
	if len(view.StoppedCustody) != 1 || view.StoppedCustody[0].DeviceID != "dev-a" ||
		view.StoppedCustody[0].Scope != "identity" || view.StoppedCustody[0].Count != 1 {
		t.Errorf("the removed device's stopped custody is not listed: %s", raw)
	}
	if len(view.Incidents) != 1 || view.Incidents[0].DeviceID != "dev-c" || view.Incidents[0].Count != 1 {
		t.Errorf("the removed device's incident is not listed: %s", raw)
	}
	if len(view.Devices) != 1 || view.Devices[0].DeviceID != "dev-d" || view.Devices[0].Pending != 1 {
		t.Errorf("the removed device's queued artifact is not listed: %s", raw)
	}
	if !view.Degraded || !slices.Contains(view.Faults, faults.ReprovisioningRequired) {
		t.Errorf("degraded %v, faults %v, want degraded with reprovisioning_required", view.Degraded, view.Faults)
	}
}
