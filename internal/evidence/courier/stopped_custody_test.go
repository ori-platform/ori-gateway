// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/evidence/custody"
	"github.com/ori-platform/ori-gateway/internal/evidence/faults"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
)

const (
	stopDeviceA   = "site-a-edge-01"
	stopDeviceB   = "site-b-edge-02"
	stopSecret    = "evidence-ingest-secret-with-at-least-32-bytes"
	otherEpoch    = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	stopDecidedAt = 1787000003000
)

// stopDisposition is an evidence disposition as the authority returns it: the
// courier reads only its routing projection.
func stopDisposition(device, scope string) []byte {
	return fmt.Appendf(nil, `{"anchor_epoch_id":%q,"decided_at_ms":%d,"device_id":%q,"key_id":"ed25519:authority","scope":%q,"signature":"ed25519:authority","v":1}`,
		testEpoch, stopDecidedAt, device, scope)
}

// signedStop is a stop projection under secret, MACed as evidence-transport/v2
// defines; its exact MAC is held to the corpus by TestStopProjectionVectors.
func signedStop(t *testing.T, secret string, fields map[string]any) map[string]any {
	t.Helper()
	keyID, err := DeriveIngestKeyID(secret)
	if err != nil {
		t.Fatal(err)
	}
	stop := map[string]any{"v": 1, "decided_at_ms": stopDecidedAt, "key_id": keyID}
	maps.Copy(stop, fields)
	raw, _ := json.Marshal(stop)
	var wire wireStop
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	preimage, err := stopPreimage(wire)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(preimage)
	stop["mac"] = "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil))
	return stop
}

// stopAuthority answers the one target request with its scenario response,
// every other request of device A 503 pending (so it backs off), and every
// other device's request 200 accepted.
type stopAuthority struct {
	mu       sync.Mutex
	target   string
	respond  func(digest string) map[string]any
	status   int
	answered map[string]int
	// acceptRest answers device A's other requests 200 accepted.
	acceptRest bool
}

func (a *stopAuthority) RoundTrip(req *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(req.Body)
	sum := sha256.Sum256(body)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	a.mu.Lock()
	a.answered[digest]++
	a.mu.Unlock()
	status, out := http.StatusOK, map[string]any{"v": 1, "outcome": "accepted", "reason": "", "retriable": false, "artifact_digest": digest, "authority_artifacts": []any{}}
	switch {
	case digest == a.target:
		status, out = a.status, a.respond(digest)
	case bytes.Contains(body, []byte(stopDeviceA)) && !a.acceptRest:
		status, out = http.StatusServiceUnavailable, map[string]any{"v": 1, "outcome": "pending", "reason": "unavailable", "retriable": true, "artifact_digest": digest}
	}
	raw, _ := json.Marshal(out)
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}},
		Body: io.NopCloser(bytes.NewReader(raw))}, nil
}

func (a *stopAuthority) times(digest string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.answered[digest]
}

type stopRig struct {
	t         *testing.T
	dir       string
	q         *DurableQueue
	sink      *DurableAuthoritySink
	worker    *DeliveryWorker
	authority *stopAuthority
	cpE1      []byte
	envE2     []byte
	cpB       []byte
}

// newStopRig queues device A's checkpoint of epoch E1 and envelope of epoch E2
// and device B's checkpoint, declaring versioned the devices given.
func newStopRig(t *testing.T, versioned []string, bounds QueueOptions) *stopRig {
	t.Helper()
	r := &stopRig{t: t, dir: filepath.Join(t.TempDir(), "queue")}
	r.cpE1 = deviceCheckpoint(stopDeviceA, 1)
	r.envE2 = fmt.Appendf(nil, `{"v":1,"anchor_epoch_id":%q,"device_id":%q,"local_seq":2,"signature":"ed25519:opaque"}`, otherEpoch, stopDeviceA)
	r.cpB = deviceCheckpoint(stopDeviceB, 1)
	r.q = r.open(versioned, bounds)
	for _, item := range []struct {
		kind    ArtifactType
		payload []byte
	}{{ArtifactCheckpoint, r.cpE1}, {ArtifactDeliveryEnvelope, r.envE2}, {ArtifactCheckpoint, r.cpB}} {
		if _, err := r.q.Enqueue(item.kind, item.payload); err != nil {
			t.Fatal(err)
		}
	}
	sink, err := OpenDurableAuthoritySink(QueueOptions{
		Directory: filepath.Join(t.TempDir(), "return"), MaxItems: 10, MaxBytes: 1 << 24, VersionedDevices: versioned,
	})
	if err != nil {
		t.Fatal(err)
	}
	r.sink = sink
	return r
}

func (r *stopRig) open(versioned []string, bounds QueueOptions) *DurableQueue {
	r.t.Helper()
	q, err := OpenDurableQueue(QueueOptions{
		Directory: r.dir, MaxItems: 100, MaxBytes: 1 << 26, Devices: []string{stopDeviceA, stopDeviceB},
		VersionedDevices: versioned, StoppedMaxItems: bounds.StoppedMaxItems, StoppedDeviceMaxItems: bounds.StoppedDeviceMaxItems,
	})
	if err != nil {
		r.t.Fatal(err)
	}
	return q
}

// run answers cp-e1 with status and the body respond builds, then runs the
// worker until cp-e1 is answered and device B's checkpoint retired.
func (r *stopRig) run(status int, respond func(digest string) map[string]any) {
	r.t.Helper()
	r.authority = &stopAuthority{target: payloadDigest(r.cpE1), status: status, respond: respond, answered: map[string]int{}}
	channel, err := NewHTTPChannel(HTTPChannelOptions{
		Endpoint: fakeAuthorityURL, ClientID: "site-a-gateway", Secret: stopSecret,
		HTTPClient: &http.Client{Transport: r.authority},
	})
	if err != nil {
		r.t.Fatal(err)
	}
	r.worker, err = NewDeliveryWorker(r.q, channel, r.sink, DeliveryWorkerOptions{
		RetryInterval: time.Hour, BlockedReminderInterval: time.Hour, Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		r.t.Fatal(err)
	}
	running := startWorker(r.t, r.worker)
	waitFor(r.t, "cp-e1 answered and device B delivered", func() bool {
		return r.authority.times(payloadDigest(r.cpE1)) > 0 && r.q.LenDevice(stopDeviceB) == 0
	})
	// Device A's remaining lane work settles: its envelope is attempted, or
	// stopped, before anything is read.
	waitFor(r.t, "device A settled", func() bool {
		if r.q.IsStopped(artifactID(ArtifactDeliveryEnvelope, r.envE2)) {
			return true
		}
		entry, ok := laneState(r.worker, stopDeviceA)
		return ok && entry.State != ""
	})
	running.stop()
}

func refusedWith(artifacts []AuthorityArtifact, stop map[string]any) func(string) map[string]any {
	return func(digest string) map[string]any {
		entries := []any{}
		for _, a := range artifacts {
			entries = append(entries, map[string]any{"artifact_type": string(a.Type), "artifact_b64": base64.StdEncoding.EncodeToString(a.Payload)})
		}
		out := map[string]any{"v": 1, "outcome": "refused", "reason": "conflict", "retriable": false, "artifact_digest": digest, "authority_artifacts": entries}
		if stop != nil {
			out["stop"] = stop
		}
		return out
	}
}

// TestAVerifiedStopWithItsDispositionMovesCustody drives the real worker,
// HTTP channel, return sink and queue: a 409 refusal carrying an evidence
// disposition and a verified stop projection naming it. The disposition is
// staged byte for byte; the entries the stop covers move into stopped custody
// in order, are never archived, held or sent again, and survive a restart;
// every entry outside the scope keeps delivering; and the projection reports
// the stopped lanes, reprovisioning_required, and nothing pending for them.
func TestAVerifiedStopWithItsDispositionMovesCustody(t *testing.T) {
	for _, tc := range []struct {
		scope       string
		wantStopped []string
		wantPending int
	}{
		{StopScopeEpoch, []string{"evidence"}, 1},
		{StopScopeIdentity, []string{"evidence"}, 0},
	} {
		t.Run(tc.scope, func(t *testing.T) {
			r := newStopRig(t, []string{stopDeviceA, stopDeviceB}, QueueOptions{})
			disposition := stopDisposition(stopDeviceA, tc.scope)
			stop := signedStop(t, stopSecret, map[string]any{
				"device_id": stopDeviceA, "scope": tc.scope, "anchor_epoch_id": testEpoch,
				"artifact_digest": payloadDigest(r.cpE1), "disposition_digest": payloadDigest(disposition),
			})
			r.run(http.StatusConflict, refusedWith([]AuthorityArtifact{{Type: AuthorityEvidenceDisposition, Payload: disposition}}, stop))

			// Staged byte for byte, and nothing else.
			head, ok := r.sink.queue.Peek()
			if r.sink.Len() != 1 || !ok || head.Type != artifactEvidenceDisposition || !bytes.Equal(head.Payload, disposition) {
				t.Fatalf("staged %d, head %+v; want the disposition's exact bytes", r.sink.Len(), head)
			}
			status := r.worker.Status()
			if len(status.StoppedCustody) != len(tc.wantStopped) || status.Pending != tc.wantPending {
				t.Fatalf("status %+v", status)
			}
			got := status.StoppedCustody[0]
			wantCount := 1
			if tc.scope == StopScopeIdentity {
				wantCount = 2
			}
			if got.DeviceID != stopDeviceA || string(got.Lane) != tc.wantStopped[0] || got.Scope != tc.scope || got.Count != wantCount {
				t.Fatalf("stopped custody %+v", got)
			}
			if !slices.Contains(status.Faults, faults.ReprovisioningRequired) || slices.Contains(status.Faults, faults.StoppedCustodyFull) ||
				!status.Degraded || status.Blocked {
				t.Fatalf("status %+v", status)
			}
			// Stopped, never archived or held, and sent exactly once.
			if len(r.q.Incidents()) != 0 || r.q.Len() != 2 {
				t.Fatalf("incidents %v, %d retained", r.q.Incidents(), r.q.Len())
			}
			if _, held := r.q.HoldFor(artifactID(ArtifactCheckpoint, r.cpE1)); held {
				t.Fatal("the stopped entry was held")
			}
			// The 409 the stop rode on reports no refusal of the stopped head.
			if status.LastError == "channel_permanent_refusal" || (tc.scope == StopScopeIdentity && status.LastError != "") {
				t.Fatalf("last_error %q after the head moved into stopped custody", status.LastError)
			}
			if n := r.authority.times(payloadDigest(r.cpE1)); n != 1 {
				t.Fatalf("cp-e1 sent %d times", n)
			}
			for _, entry := range status.Devices {
				if entry.DeviceID == stopDeviceA && entry.Pending != tc.wantPending {
					t.Fatalf("device entry %+v counts stopped custody", entry)
				}
			}
			// A restart reads the same stopped custody back.
			reopened := r.open([]string{stopDeviceA, stopDeviceB}, QueueOptions{})
			s := reopened.statusSnapshot()
			if len(s.stopped) != 1 || s.stopped[0] != got || s.pending != tc.wantPending || reopened.Len() != 2 {
				t.Fatalf("after a restart %+v", s)
			}
		})
	}
}

// TestNothingButAVerifiedStopWithItsDispositionMovesCustody holds the
// negatives through the same real path: a stop whose MAC does not verify, one
// naming a disposition the response does not carry, one under another
// gateway's secret, one with no disposition at all, and a disposition alone.
// None moves custody. A response the stop makes unrecognised stages nothing and
// backs off; a disposition alone is staged and the response's own outcome
// applies.
func TestNothingButAVerifiedStopWithItsDispositionMovesCustody(t *testing.T) {
	for _, tc := range []struct {
		name      string
		versioned []string
		build     func(t *testing.T, r *stopRig, disposition []byte) ([]AuthorityArtifact, map[string]any)
		staged    int
		lastError string
	}{
		{"a stop whose MAC does not verify", []string{stopDeviceA}, func(t *testing.T, r *stopRig, d []byte) ([]AuthorityArtifact, map[string]any) {
			stop := signedStop(t, stopSecret, map[string]any{"device_id": stopDeviceA, "scope": StopScopeIdentity, "anchor_epoch_id": testEpoch,
				"artifact_digest": payloadDigest(r.cpE1), "disposition_digest": payloadDigest(d)})
			stop["mac"] = "hmac-sha256:" + strings.Repeat("0", 64)
			return []AuthorityArtifact{{Type: AuthorityEvidenceDisposition, Payload: d}}, stop
		}, 0, "malformed_channel_response"},
		{"an epoch stop widened to identity after the MAC", []string{stopDeviceA}, func(t *testing.T, r *stopRig, d []byte) ([]AuthorityArtifact, map[string]any) {
			stop := signedStop(t, stopSecret, map[string]any{"device_id": stopDeviceA, "scope": StopScopeEpoch, "anchor_epoch_id": testEpoch,
				"artifact_digest": payloadDigest(r.cpE1), "disposition_digest": payloadDigest(d)})
			stop["scope"] = StopScopeIdentity
			return []AuthorityArtifact{{Type: AuthorityEvidenceDisposition, Payload: d}}, stop
		}, 0, "malformed_channel_response"},
		{"a stop naming a disposition the response does not carry", []string{stopDeviceA}, func(t *testing.T, r *stopRig, d []byte) ([]AuthorityArtifact, map[string]any) {
			stop := signedStop(t, stopSecret, map[string]any{"device_id": stopDeviceA, "scope": StopScopeIdentity, "anchor_epoch_id": testEpoch,
				"artifact_digest": payloadDigest(r.cpE1), "disposition_digest": payloadDigest(stopDisposition(stopDeviceA, StopScopeEpoch))})
			return []AuthorityArtifact{{Type: AuthorityEvidenceDisposition, Payload: d}}, stop
		}, 0, "malformed_channel_response"},
		{"a stop naming a disposition digest carried as another type", []string{stopDeviceA}, func(t *testing.T, r *stopRig, d []byte) ([]AuthorityArtifact, map[string]any) {
			receipt := validReceiptBytes(stopDeviceA, 1, 1)
			stop := signedStop(t, stopSecret, map[string]any{"device_id": stopDeviceA, "scope": StopScopeIdentity, "anchor_epoch_id": testEpoch,
				"artifact_digest": payloadDigest(r.cpE1), "disposition_digest": payloadDigest(receipt)})
			return []AuthorityArtifact{{Type: AuthorityDeliveryReceipt, Payload: receipt}}, stop
		}, 0, "malformed_channel_response"},
		{"a stop with no disposition", []string{stopDeviceA}, func(t *testing.T, r *stopRig, d []byte) ([]AuthorityArtifact, map[string]any) {
			stop := signedStop(t, stopSecret, map[string]any{"device_id": stopDeviceA, "scope": StopScopeIdentity, "anchor_epoch_id": testEpoch,
				"artifact_digest": payloadDigest(r.cpE1), "disposition_digest": payloadDigest(d)})
			return nil, stop
		}, 0, "malformed_channel_response"},
		{"a stop MACed over another key_id", []string{stopDeviceA}, func(t *testing.T, r *stopRig, d []byte) ([]AuthorityArtifact, map[string]any) {
			stop := signedStop(t, stopSecret, map[string]any{"device_id": stopDeviceA, "scope": StopScopeIdentity, "anchor_epoch_id": testEpoch,
				"artifact_digest": payloadDigest(r.cpE1), "disposition_digest": payloadDigest(d), "key_id": "sha256:" + strings.Repeat("3", 64)})
			return []AuthorityArtifact{{Type: AuthorityEvidenceDisposition, Payload: d}}, stop
		}, 0, "malformed_channel_response"},
		{"a stop under another gateway's secret", []string{stopDeviceA}, func(t *testing.T, r *stopRig, d []byte) ([]AuthorityArtifact, map[string]any) {
			stop := signedStop(t, "another-gateways-ingest-secret-with-32-bytes", map[string]any{"device_id": stopDeviceA, "scope": StopScopeIdentity,
				"anchor_epoch_id": testEpoch, "artifact_digest": payloadDigest(r.cpE1), "disposition_digest": payloadDigest(d)})
			return []AuthorityArtifact{{Type: AuthorityEvidenceDisposition, Payload: d}}, stop
		}, 0, "malformed_channel_response"},
		{"a disposition alone", []string{stopDeviceA}, func(t *testing.T, r *stopRig, d []byte) ([]AuthorityArtifact, map[string]any) {
			return []AuthorityArtifact{{Type: AuthorityEvidenceDisposition, Payload: d}}, nil
		}, 1, "channel_permanent_refusal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newStopRig(t, tc.versioned, QueueOptions{})
			disposition := stopDisposition(stopDeviceA, StopScopeIdentity)
			artifacts, stop := tc.build(t, r, disposition)
			r.run(http.StatusConflict, refusedWith(artifacts, stop))
			status := r.worker.Status()
			if len(status.StoppedCustody) != 0 || slices.Contains(status.Faults, faults.ReprovisioningRequired) || r.q.IsStopped(artifactID(ArtifactCheckpoint, r.cpE1)) {
				t.Fatalf("custody moved: %+v", status)
			}
			if r.sink.Len() != tc.staged {
				t.Fatalf("staged %d, want %d", r.sink.Len(), tc.staged)
			}
			if status.Pending != 2 || r.q.Len() != 2 {
				t.Fatalf("pending %d, retained %d; want device A's two entries active", status.Pending, r.q.Len())
			}
			if status.LastError != tc.lastError {
				t.Fatalf("last_error %q, want %q", status.LastError, tc.lastError)
			}
		})
	}
}

// TestAVerifiedStopForALegacyDeviceKeepsItsDisposition holds a verified stop
// for a device that declares gateway-api/v1: its disposition is staged as any
// is, kept outside every lane since the device's declared carriage cannot
// carry it, and the stop moves custody, so the gateway reports both
// reprovisioning_required and return_path_incompatible.
func TestAVerifiedStopForALegacyDeviceKeepsItsDisposition(t *testing.T) {
	r := newStopRig(t, nil, QueueOptions{})
	disposition := stopDisposition(stopDeviceA, StopScopeIdentity)
	stop := signedStop(t, stopSecret, map[string]any{"device_id": stopDeviceA, "scope": StopScopeIdentity, "anchor_epoch_id": testEpoch,
		"artifact_digest": payloadDigest(r.cpE1), "disposition_digest": payloadDigest(disposition)})
	r.run(http.StatusConflict, refusedWith([]AuthorityArtifact{{Type: AuthorityEvidenceDisposition, Payload: disposition}}, stop))
	if _, inLane := r.sink.queue.PeekDevice(stopDeviceA); r.sink.Len() != 1 || inLane || !r.sink.KeepsIncompatible() {
		t.Fatalf("staged %d, in a lane %v, kept %v; want the disposition kept outside every lane", r.sink.Len(), inLane, r.sink.KeepsIncompatible())
	}
	status := r.worker.Status()
	if len(status.StoppedCustody) != 1 || status.StoppedCustody[0].Count != 2 ||
		!slices.Equal(status.Faults, []string{faults.ReprovisioningRequired, faults.ReturnPathIncompatible}) {
		t.Fatalf("status %+v", status)
	}
}

// TestAStopBeyondTheBoundStillMovesCustody holds custody already accepted
// moving into stopped custody whatever the bound: an identity stop over two
// entries under a one-entry device bound moves both and raises
// stopped_custody_full.
func TestAStopBeyondTheBoundStillMovesCustody(t *testing.T) {
	r := newStopRig(t, []string{stopDeviceA, stopDeviceB}, QueueOptions{StoppedDeviceMaxItems: 1, StoppedMaxItems: 10})
	disposition := stopDisposition(stopDeviceA, StopScopeIdentity)
	stop := signedStop(t, stopSecret, map[string]any{"device_id": stopDeviceA, "scope": StopScopeIdentity, "anchor_epoch_id": testEpoch,
		"artifact_digest": payloadDigest(r.cpE1), "disposition_digest": payloadDigest(disposition)})
	r.run(http.StatusConflict, refusedWith([]AuthorityArtifact{{Type: AuthorityEvidenceDisposition, Payload: disposition}}, stop))
	status := r.worker.Status()
	if len(status.StoppedCustody) != 1 || status.StoppedCustody[0].Count != 2 ||
		!slices.Contains(status.Faults, faults.StoppedCustodyFull) || !slices.Contains(status.Faults, faults.ReprovisioningRequired) {
		t.Fatalf("status %+v", status)
	}
}

// stopIngress is a runtime ingress over a queue device A's epoch E1 is
// stopped in, recording what it publishes and how many custody returns the
// sink held at each publication.
type stopIngress struct {
	*RuntimeIngress
	q    *DurableQueue
	sink *DurableAuthoritySink
	mu   sync.Mutex
	acks []struct {
		ack    outboundAck
		staged int
	}
}

func newStopIngress(t *testing.T, totalItems, deviceItems int, totalBytes int64) *stopIngress {
	t.Helper()
	q, err := OpenDurableQueue(QueueOptions{
		Directory: filepath.Join(t.TempDir(), "outbound"), MaxItems: 100, MaxBytes: 1 << 24,
		Devices: []string{stopDeviceA, stopDeviceB}, VersionedDevices: []string{stopDeviceA, stopDeviceB},
		StoppedMaxItems: totalItems, StoppedDeviceMaxItems: deviceItems, StoppedMaxBytes: totalBytes,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := q.ApplyStop(Stop{DeviceID: stopDeviceA, Scope: StopScopeEpoch, AnchorEpochID: testEpoch}); err != nil {
		t.Fatal(err)
	}
	sink, err := OpenDurableAuthoritySink(QueueOptions{Directory: filepath.Join(t.TempDir(), "return"), MaxItems: 100, MaxBytes: 1 << 24})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := custody.NewSigner("published-test-custody-secret-with-enough-entropy-0123456789")
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCourier(q, signer)
	if err != nil {
		t.Fatal(err)
	}
	si := &stopIngress{q: q, sink: sink}
	now := func() time.Time { return time.UnixMilli(1787000000900) }
	h, err := NewRuntimeIngress(c, sink, testAckClock(t, now), func(_ context.Context, _ string, _ byte, _ bool, payload []byte) error {
		var ack outboundAck
		if err := json.Unmarshal(payload, &ack); err != nil {
			t.Error(err)
		}
		si.mu.Lock()
		si.acks = append(si.acks, struct {
			ack    outboundAck
			staged int
		}{ack, sink.Len()})
		si.mu.Unlock()
		return nil
	}, envCreds(t, rigSecret, ""), now)
	if err != nil {
		t.Fatal(err)
	}
	si.RuntimeIngress = h
	return si
}

// TestAnAdmissionInAStoppedScopeThroughTheIngress drives later admissions
// through the real runtime ingress into a device whose epoch is stopped. An
// envelope in the scope enters stopped custody, never sendable, and its
// custody acknowledgement is staged before queued is published; a checkpoint
// in the scope publishes queued alone; an admission outside the scope is
// active; and an admission beyond the device's stopped-custody bound receives
// neither acknowledgement, no custody, and evicts nothing. The bound reached
// is the device's in one case and the total in the other.
func TestAnAdmissionInAStoppedScopeThroughTheIngress(t *testing.T) {
	for _, bounds := range []struct {
		name          string
		total, device int
	}{{"device bound", 10, 2}, {"total bound", 2, 10}} {
		t.Run(bounds.name, func(t *testing.T) { testAdmissionInAStoppedScope(t, bounds.total, bounds.device) })
	}
}

func testAdmissionInAStoppedScope(t *testing.T, total, device int) {
	in := newStopIngress(t, total, device, 0)
	ctx := context.Background()
	envelope := deviceEnvelope(stopDeviceA, 1)
	if err := in.Handle(ctx, outboundTopic(stopDeviceA), carriageOf(stopDeviceA, ArtifactDeliveryEnvelope, envelope)); err != nil {
		t.Fatal(err)
	}
	if !in.q.IsStopped(artifactID(ArtifactDeliveryEnvelope, envelope)) {
		t.Fatal("the envelope in the stopped scope is not in stopped custody")
	}
	if _, ok := in.q.PeekLane(LaneKey{Device: stopDeviceA, Lane: LaneEvidence}); ok {
		t.Fatal("a stopped admission is sendable")
	}
	if len(in.acks) != 1 || in.acks[0].ack.Outcome != "queued" || in.acks[0].staged != 1 {
		t.Fatalf("acknowledgements %+v; want queued published after the custody acknowledgement was staged", in.acks)
	}
	checkpoint := deviceCheckpoint(stopDeviceA, 2)
	if err := in.Handle(ctx, outboundTopic(stopDeviceA), carriageOf(stopDeviceA, ArtifactCheckpoint, checkpoint)); err != nil {
		t.Fatal(err)
	}
	if len(in.acks) != 2 || in.acks[1].ack.Outcome != "queued" || in.acks[1].staged != 1 || !in.q.IsStopped(artifactID(ArtifactCheckpoint, checkpoint)) {
		t.Fatalf("acknowledgements %+v; want the checkpoint stopped and queued alone", in.acks)
	}
	// At the bound now: the next in-scope admission gets nothing.
	if !in.q.statusSnapshot().stoppedFull {
		t.Fatal("stopped custody at its bound is not reported full")
	}
	over := deviceEnvelope(stopDeviceA, 3)
	err := in.Handle(ctx, outboundTopic(stopDeviceA), carriageOf(stopDeviceA, ArtifactDeliveryEnvelope, over))
	if !errors.Is(err, ErrStoppedCustodyFull) {
		t.Fatalf("an admission beyond the bound = %v", err)
	}
	if len(in.acks) != 2 || in.sink.Len() != 1 || in.q.Len() != 2 {
		t.Fatalf("beyond the bound: %d acknowledgements, %d custody returns, %d retained", len(in.acks), in.sink.Len(), in.q.Len())
	}
	// Outside the scope: another epoch of the same device is active.
	active := fmt.Appendf(nil, `{"v":1,"anchor_epoch_id":%q,"device_id":%q,"local_seq":4,"signature":"ed25519:opaque"}`, otherEpoch, stopDeviceA)
	if err := in.Handle(ctx, outboundTopic(stopDeviceA), carriageOf(stopDeviceA, ArtifactDeliveryEnvelope, active)); err != nil {
		t.Fatal(err)
	}
	if head, ok := in.q.PeekLane(LaneKey{Device: stopDeviceA, Lane: LaneEvidence}); !ok || !bytes.Equal(head.Payload, active) {
		t.Fatal("an admission outside the stopped scope is not sendable")
	}
}

// TestADispositionIsForwardedByteForByteAndRetiredOnce stages a disposition
// for a device that declares gateway-evidence-carriage/v1, carries it to the
// runtime on the inbound route unchanged under its own artifact type, retires
// it on the runtime's applied acknowledgement, and never stages it again when
// a later response repeats it.
func TestADispositionIsForwardedByteForByteAndRetiredOnce(t *testing.T) {
	sink, err := OpenDurableAuthoritySink(QueueOptions{
		Directory: filepath.Join(t.TempDir(), "return"), MaxItems: 10, MaxBytes: 1 << 24, VersionedDevices: []string{stopDeviceA},
	})
	if err != nil {
		t.Fatal(err)
	}
	disposition := stopDisposition(stopDeviceA, "artifact")
	artifact := AuthorityArtifact{Type: AuthorityEvidenceDisposition, DeviceID: stopDeviceA, Payload: disposition}
	if err := sink.Store(context.Background(), artifact); err != nil {
		t.Fatal(err)
	}
	now := func() time.Time { return time.UnixMilli(1787000001000) }
	var published [][]byte
	publisher, err := NewReturnPublisher(sink, testAckClock(t, now), func(_ context.Context, topic string, _ byte, _ bool, payload []byte) error {
		if want, _ := contracts.EvidenceInboundTopic(stopDeviceA); topic != want {
			t.Errorf("published on %s", topic)
		}
		published = append(published, payload)
		return nil
	}, envCreds(t, rigSecret, ""), now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := publisher.publishDeviceHead(context.Background(), stopDeviceA); err != nil || len(published) != 1 {
		t.Fatalf("published %d: %v", len(published), err)
	}
	var inbound struct {
		DeviceID     string          `json:"device_id"`
		ArtifactType string          `json:"artifact_type"`
		Artifact     json.RawMessage `json:"artifact"`
	}
	if err := json.Unmarshal(published[0], &inbound); err != nil {
		t.Fatal(err)
	}
	if inbound.DeviceID != stopDeviceA || inbound.ArtifactType != "evidence_disposition" || !bytes.Equal(inbound.Artifact, disposition) {
		t.Fatalf("carried %s; want the disposition's exact bytes", published[0])
	}
	digest := sha256.Sum256(disposition)
	ack := inboundAck{
		DeviceID: stopDeviceA, ArtifactType: "evidence_disposition", ArtifactDigest: "sha256:" + hex.EncodeToString(digest[:]),
		Outcome: "applied", AcknowledgedAtMS: now().UnixMilli(),
	}
	auth, err := mqttauth.Sign(ack, contracts.EvidenceInboundAckMessageType, stopDeviceA, "", now().UnixMilli(), deviceSecret(rigSecret, stopDeviceA))
	if err != nil {
		t.Fatal(err)
	}
	ack.Auth = &auth
	raw, _ := json.Marshal(ack)
	topic, _ := contracts.EvidenceInboundAckTopic(stopDeviceA)
	if err := publisher.HandleAck(topic, raw); err != nil {
		t.Fatal(err)
	}
	if sink.Len() != 0 {
		t.Fatal("the applied disposition was not retired")
	}
	if err := sink.Store(context.Background(), artifact); err != nil || sink.Len() != 0 {
		t.Fatalf("a repeated disposition was staged again: %v, %d", err, sink.Len())
	}
	// The ledger holds it under its own record type, read back on open.
	reopened, err := OpenDurableAuthoritySink(QueueOptions{Directory: sink.queue.dir, MaxItems: 10, MaxBytes: 1 << 24, VersionedDevices: []string{stopDeviceA}})
	if err != nil {
		t.Fatal(err)
	}
	if !reopened.staged.has(stopDeviceA, newStagedKey(stagedDisposition, disposition)) {
		t.Fatal("the reopened ledger lost the disposition")
	}
}

// TestAStoppedEntryIsNeverRetiredArchivedOrHeld holds the queue's own refusal,
// whatever the caller: an entry in stopped custody cannot be removed, archived,
// held or backed off, and stays queued unchanged.
func TestAStoppedEntryIsNeverRetiredArchivedOrHeld(t *testing.T) {
	q, err := OpenDurableQueue(QueueOptions{
		Directory: filepath.Join(t.TempDir(), "outbound"), MaxItems: 10, MaxBytes: 1 << 24,
		Devices: []string{stopDeviceA}, VersionedDevices: []string{stopDeviceA},
	})
	if err != nil {
		t.Fatal(err)
	}
	cp := deviceCheckpoint(stopDeviceA, 1)
	queued, err := q.Enqueue(ArtifactCheckpoint, cp)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.ApplyStop(Stop{DeviceID: stopDeviceA, Scope: StopScopeIdentity, AnchorEpochID: testEpoch}); err != nil {
		t.Fatal(err)
	}
	digest := payloadDigest(cp)
	if err := q.Remove(queued.ID); !errors.Is(err, errEntryStopped) {
		t.Fatalf("Remove = %v", err)
	}
	if err := q.Archive(queued.ID, Retention{ArtifactDigest: digest, ArtifactType: ArtifactCheckpoint, DeviceID: stopDeviceA,
		AnchorEpochID: testEpoch, RefusalStatus: http.StatusConflict, Reason: "conflict"}); !errors.Is(err, errEntryStopped) {
		t.Fatalf("Archive = %v", err)
	}
	if err := q.Hold(HoldRecord{QueueRecord: queued.ID, ArtifactDigest: digest, ArtifactType: ArtifactCheckpoint,
		RefusalStatus: http.StatusConflict, Reason: "conflict", FirstHeldAtMS: 1}); !errors.Is(err, errEntryStopped) {
		t.Fatalf("Hold = %v", err)
	}
	if err := q.SetBackoff(BackoffRecord{QueueRecord: queued.ID, NotBeforeMS: 1, Attempts: 1}); !errors.Is(err, errEntryStopped) {
		t.Fatalf("SetBackoff = %v", err)
	}
	if _, backedOff := q.BackoffFor(queued.ID); backedOff {
		t.Fatal("a stopped entry backs off")
	}
	if _, held := q.HoldFor(queued.ID); held || q.Len() != 1 || len(q.Incidents()) != 0 || !q.IsStopped(queued.ID) {
		t.Fatalf("held %v, %d retained, incidents %v", held, q.Len(), q.Incidents())
	}
}

// refusedFor is refusedWith under another 4xx reason.
func refusedFor(reason string, artifacts []AuthorityArtifact, stop map[string]any) func(string) map[string]any {
	return func(digest string) map[string]any {
		out := refusedWith(artifacts, stop)(digest)
		out["reason"] = reason
		return out
	}
}

// TestAStopOnAHandoffOrBackoffRefusalMovesTheLaneOn holds stop-first on the
// response classes that do not hold: a 422 unknown_key (handoff) and a 409
// pending_registration_conflict (back-off), each carrying a verified epoch
// stop of the head's epoch, leave the lane neither waiting for a handoff nor
// backing off on the stopped head, and the entry of another epoch behind it is
// sent.
func TestAStopOnAHandoffOrBackoffRefusalMovesTheLaneOn(t *testing.T) {
	for _, tc := range []struct {
		status int
		reason string
	}{
		{http.StatusUnprocessableEntity, "unknown_key"},
		{http.StatusConflict, "pending_registration_conflict"},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			r := newStopRig(t, []string{stopDeviceA, stopDeviceB}, QueueOptions{})
			disposition := stopDisposition(stopDeviceA, StopScopeEpoch)
			stop := signedStop(t, stopSecret, map[string]any{"device_id": stopDeviceA, "scope": StopScopeEpoch, "anchor_epoch_id": testEpoch,
				"artifact_digest": payloadDigest(r.cpE1), "disposition_digest": payloadDigest(disposition)})
			r.authority = &stopAuthority{target: payloadDigest(r.cpE1), status: tc.status, answered: map[string]int{}, acceptRest: true,
				respond: refusedFor(tc.reason, []AuthorityArtifact{{Type: AuthorityEvidenceDisposition, Payload: disposition}}, stop)}
			channel, err := NewHTTPChannel(HTTPChannelOptions{
				Endpoint: fakeAuthorityURL, ClientID: "site-a-gateway", Secret: stopSecret,
				HTTPClient: &http.Client{Transport: r.authority},
			})
			if err != nil {
				t.Fatal(err)
			}
			r.worker, err = NewDeliveryWorker(r.q, channel, r.sink, DeliveryWorkerOptions{
				RetryInterval: time.Hour, BlockedReminderInterval: time.Hour, Logger: slog.New(slog.DiscardHandler),
			})
			if err != nil {
				t.Fatal(err)
			}
			running := startWorker(t, r.worker)
			defer running.stop()
			// Sent is what the lane moving on shows: the envelope's own
			// acceptance would need a receipt this scenario does not carry.
			waitFor(t, "the entry of another epoch sent", func() bool {
				return r.authority.times(payloadDigest(r.envE2)) > 0
			})
			if !r.q.IsStopped(artifactID(ArtifactCheckpoint, r.cpE1)) || r.authority.times(payloadDigest(r.cpE1)) != 1 {
				t.Fatalf("the head: stopped %v, sent %d times", r.q.IsStopped(artifactID(ArtifactCheckpoint, r.cpE1)), r.authority.times(payloadDigest(r.cpE1)))
			}
		})
	}
}

// failingAuthority answers device A's registration of epoch E1 only once its
// checkpoint's response has stopped that epoch and the registration lane has
// let the head go, and then with a failure; the
// checkpoint with a verified epoch stop and its disposition, sent only once
// the registration is in flight; and everything else 200 accepted.
type failingAuthority struct {
	q            *DurableQueue
	regE1, cpE1  string
	regE1ID      string
	stopResponse map[string]any
	fail         func(digest string) (*http.Response, error)
	worker       *DeliveryWorker
	inFlight     chan struct{}
	once         sync.Once
	mu           sync.Mutex
	answered     map[string]int
}

func (a *failingAuthority) RoundTrip(req *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(req.Body)
	digest := payloadDigest(body)
	a.mu.Lock()
	a.answered[digest]++
	a.mu.Unlock()
	reply := func(status int, out map[string]any) (*http.Response, error) {
		raw, _ := json.Marshal(out)
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}},
			Body: io.NopCloser(bytes.NewReader(raw))}, nil
	}
	switch digest {
	case a.regE1:
		a.once.Do(func() { close(a.inFlight) })
		deadline := time.Now().Add(10 * time.Second)
		lane := a.worker.lane(LaneKey{Device: stopDeviceA, Lane: LaneRegistration})
		released := func() bool {
			lane.mu.Lock()
			defer lane.mu.Unlock()
			return lane.attempted.ID == ""
		}
		for !(a.q.IsStopped(a.regE1ID) && released()) && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		return a.fail(digest)
	case a.cpE1:
		select {
		case <-a.inFlight:
		case <-time.After(10 * time.Second):
		}
		out := maps.Clone(a.stopResponse)
		out["artifact_digest"] = digest
		return reply(http.StatusConflict, out)
	}
	return reply(http.StatusOK, map[string]any{"v": 1, "outcome": "accepted", "reason": "", "retriable": false, "artifact_digest": digest, "authority_artifacts": []any{}})
}

func (a *failingAuthority) times(digest string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.answered[digest]
}

// TestAFailureOnAHeadAnotherLaneStoppedMovesTheLaneOn holds that no failure
// transition applies to a head already in stopped custody: device A's
// registration of epoch E1 is in flight when its evidence lane applies a
// verified stop of E1, and the registration's attempt then fails, by transport
// error, an unrecognised outcome, a receiver-state refusal or a terminal
// refusal. The registration lane neither backs off, waits, nor holds on the
// stopped head, nor reports its failure, and the registration of epoch E2
// behind it is sent.
func TestAFailureOnAHeadAnotherLaneStoppedMovesTheLaneOn(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail func(digest string) (*http.Response, error)
	}{
		{"transport error", func(string) (*http.Response, error) { return nil, errors.New("connection reset") }},
		{"unrecognised outcome", func(string) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusInternalServerError, Header: http.Header{"Content-Type": []string{"application/json"}},
				Body: io.NopCloser(strings.NewReader("{}"))}, nil
		}},
		{"receiver-state refusal", refusalReply(http.StatusUnprocessableEntity, "unknown_key")},
		{"terminal refusal", refusalReply(http.StatusConflict, "conflict")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q, err := OpenDurableQueue(QueueOptions{
				Directory: filepath.Join(t.TempDir(), "queue"), MaxItems: 100, MaxBytes: 1 << 26,
				Devices: []string{stopDeviceA}, VersionedDevices: []string{stopDeviceA},
			})
			if err != nil {
				t.Fatal(err)
			}
			regE1 := fmt.Appendf(nil, `{"v":1,"device_id":%q,"anchor_epoch_id":%q,"signature":"ed25519:opaque"}`, stopDeviceA, testEpoch)
			regE2 := fmt.Appendf(nil, `{"v":1,"device_id":%q,"anchor_epoch_id":%q,"signature":"ed25519:opaque"}`, stopDeviceA, otherEpoch)
			cpE1 := deviceCheckpoint(stopDeviceA, 1)
			for _, item := range []struct {
				kind    ArtifactType
				payload []byte
			}{{ArtifactAnchorRegistration, regE1}, {ArtifactAnchorRegistration, regE2}, {ArtifactCheckpoint, cpE1}} {
				if _, err := q.Enqueue(item.kind, item.payload); err != nil {
					t.Fatal(err)
				}
			}
			sink, err := OpenDurableAuthoritySink(QueueOptions{
				Directory: filepath.Join(t.TempDir(), "return"), MaxItems: 10, MaxBytes: 1 << 24, VersionedDevices: []string{stopDeviceA},
			})
			if err != nil {
				t.Fatal(err)
			}
			disposition := stopDisposition(stopDeviceA, StopScopeEpoch)
			stop := signedStop(t, stopSecret, map[string]any{"device_id": stopDeviceA, "scope": StopScopeEpoch, "anchor_epoch_id": testEpoch,
				"artifact_digest": payloadDigest(cpE1), "disposition_digest": payloadDigest(disposition)})
			authority := &failingAuthority{
				q: q, regE1: payloadDigest(regE1), cpE1: payloadDigest(cpE1), regE1ID: artifactID(ArtifactAnchorRegistration, regE1),
				stopResponse: refusedWith([]AuthorityArtifact{{Type: AuthorityEvidenceDisposition, Payload: disposition}}, stop)(""),
				fail:         tc.fail, inFlight: make(chan struct{}), answered: map[string]int{},
			}
			channel, err := NewHTTPChannel(HTTPChannelOptions{
				Endpoint: fakeAuthorityURL, ClientID: "site-a-gateway", Secret: stopSecret,
				HTTPClient: &http.Client{Transport: authority},
			})
			if err != nil {
				t.Fatal(err)
			}
			worker, err := NewDeliveryWorker(q, channel, sink, DeliveryWorkerOptions{
				RetryInterval: time.Hour, BlockedReminderInterval: time.Hour, Logger: slog.New(slog.DiscardHandler),
			})
			if err != nil {
				t.Fatal(err)
			}
			authority.worker = worker
			running := startWorker(t, worker)
			defer running.stop()
			waitFor(t, "the registration of epoch E2 sent", func() bool {
				return authority.times(payloadDigest(regE2)) > 0 && q.Len() == 2
			})
			if !q.IsStopped(authority.regE1ID) || authority.times(authority.regE1) != 1 {
				t.Fatalf("registration of E1: stopped %v, sent %d times", q.IsStopped(authority.regE1ID), authority.times(authority.regE1))
			}
			if entry, ok := laneEntry(worker, LaneKey{Device: stopDeviceA, Lane: LaneRegistration}); ok {
				t.Fatalf("the registration lane reports %+v on a stopped head", entry)
			}
			if _, held := q.HoldFor(authority.regE1ID); held {
				t.Fatal("the stopped head was held")
			}
		})
	}
}

// refusalReply is a refusal bound to the request's digest.
func refusalReply(status int, reason string) func(string) (*http.Response, error) {
	return func(digest string) (*http.Response, error) {
		raw, _ := json.Marshal(map[string]any{"v": 1, "outcome": "refused", "reason": reason, "retriable": false, "artifact_digest": digest, "authority_artifacts": []any{}})
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}},
			Body: io.NopCloser(bytes.NewReader(raw))}, nil
	}
}

// TestAByteBoundRefusalBelowEveryBoundRaisesNoFault pins a limit of the
// contract: stopped_custody_full is defined by retained stopped custody, so a
// covered admission refused by stopped_max_bytes while stopped custody holds
// nothing receives no custody acknowledgement and no queued, evicts nothing,
// and raises neither stopped_custody_full nor admission_failed. It shows only
// in the runtime's kept bytes and the gateway's log.
func TestAByteBoundRefusalBelowEveryBoundRaisesNoFault(t *testing.T) {
	in := newStopIngress(t, 10, 10, 64)
	recorder := faults.NewRecorder()
	in.SetFaultRecorder(recorder)
	envelope := deviceEnvelope(stopDeviceA, 1)
	err := in.Handle(context.Background(), outboundTopic(stopDeviceA), carriageOf(stopDeviceA, ArtifactDeliveryEnvelope, envelope))
	if !errors.Is(err, ErrStoppedCustodyFull) {
		t.Fatalf("an admission over the byte bound = %v", err)
	}
	if len(in.acks) != 0 || in.sink.Len() != 0 || in.q.Len() != 0 {
		t.Fatalf("%d acknowledgements, %d custody returns, %d retained; want none", len(in.acks), in.sink.Len(), in.q.Len())
	}
	if in.q.statusSnapshot().stoppedFull || slices.Contains(recorder.Active(), faults.AdmissionFailed) {
		t.Fatalf("stopped_custody_full %v, faults %v; want neither", in.q.statusSnapshot().stoppedFull, recorder.Active())
	}
}

// TestAHoldOnAStoppedHeadPublishesNothing holds that a lane asked to hold a
// head already in stopped custody reports it stopped and publishes neither a
// hold nor its failure, not even before the queue refuses the hold.
func TestAHoldOnAStoppedHeadPublishesNothing(t *testing.T) {
	r := newStopRig(t, []string{stopDeviceA, stopDeviceB}, QueueOptions{})
	queued, ok := r.q.PeekLane(LaneKey{Device: stopDeviceA, Lane: LaneEvidence})
	if !ok {
		t.Fatal("no head")
	}
	if err := r.q.ApplyStop(Stop{DeviceID: stopDeviceA, Scope: StopScopeIdentity, AnchorEpochID: testEpoch}); err != nil {
		t.Fatal(err)
	}
	channel, err := NewHTTPChannel(HTTPChannelOptions{Endpoint: fakeAuthorityURL, ClientID: "site-a-gateway", Secret: stopSecret})
	if err != nil {
		t.Fatal(err)
	}
	worker, err := NewDeliveryWorker(r.q, channel, r.sink, DeliveryWorkerOptions{RetryInterval: time.Hour, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	l := worker.lane(LaneKey{Device: stopDeviceA, Lane: LaneEvidence})
	if !l.hold(queued, http.StatusConflict, "conflict", true) {
		t.Fatal("the hold of a stopped head is not reported stopped")
	}
	l.mu.Lock()
	held, lastError := l.held, l.lastError
	l.mu.Unlock()
	if held != nil || lastError != "" {
		t.Fatalf("published held %+v, last_error %q", held, lastError)
	}
}

// TestAStopClearsTheFailureOfTheHeadItTakes holds that a head leaving its
// lane for stopped custody leaves with its failure: device A's registration of
// epoch E1 backs off on a 503, then its evidence lane applies a verified stop
// of E1. The registration lane reports neither the back-off nor its
// last_error, and the registration of epoch E2 behind it is sent.
func TestAStopClearsTheFailureOfTheHeadItTakes(t *testing.T) {
	q, err := OpenDurableQueue(QueueOptions{
		Directory: filepath.Join(t.TempDir(), "queue"), MaxItems: 100, MaxBytes: 1 << 26,
		Devices: []string{stopDeviceA}, VersionedDevices: []string{stopDeviceA},
	})
	if err != nil {
		t.Fatal(err)
	}
	regE1 := fmt.Appendf(nil, `{"v":1,"device_id":%q,"anchor_epoch_id":%q,"signature":"ed25519:opaque"}`, stopDeviceA, testEpoch)
	regE2 := fmt.Appendf(nil, `{"v":1,"device_id":%q,"anchor_epoch_id":%q,"signature":"ed25519:opaque"}`, stopDeviceA, otherEpoch)
	cpE1 := deviceCheckpoint(stopDeviceA, 1)
	for _, item := range []struct {
		kind    ArtifactType
		payload []byte
	}{{ArtifactAnchorRegistration, regE1}, {ArtifactAnchorRegistration, regE2}, {ArtifactCheckpoint, cpE1}} {
		if _, err := q.Enqueue(item.kind, item.payload); err != nil {
			t.Fatal(err)
		}
	}
	sink, err := OpenDurableAuthoritySink(QueueOptions{
		Directory: filepath.Join(t.TempDir(), "return"), MaxItems: 10, MaxBytes: 1 << 24, VersionedDevices: []string{stopDeviceA},
	})
	if err != nil {
		t.Fatal(err)
	}
	disposition := stopDisposition(stopDeviceA, StopScopeEpoch)
	stop := signedStop(t, stopSecret, map[string]any{"device_id": stopDeviceA, "scope": StopScopeEpoch, "anchor_epoch_id": testEpoch,
		"artifact_digest": payloadDigest(cpE1), "disposition_digest": payloadDigest(disposition)})
	var worker *DeliveryWorker
	var mu sync.Mutex
	answered := map[string]int{}
	times := func(digest string) int {
		mu.Lock()
		defer mu.Unlock()
		return answered[digest]
	}
	reply := func(status int, out map[string]any) (*http.Response, error) {
		raw, _ := json.Marshal(out)
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}},
			Body: io.NopCloser(bytes.NewReader(raw))}, nil
	}
	registration := LaneKey{Device: stopDeviceA, Lane: LaneRegistration}
	// The registration of E2 is answered only once the lane has been read
	// while it is in flight, so no later delivery clears what the stop left.
	release := make(chan struct{})
	channel, err := NewHTTPChannel(HTTPChannelOptions{
		Endpoint: fakeAuthorityURL, ClientID: "site-a-gateway", Secret: stopSecret,
		HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			body, _ := io.ReadAll(req.Body)
			digest := payloadDigest(body)
			mu.Lock()
			answered[digest]++
			mu.Unlock()
			switch digest {
			case payloadDigest(regE1):
				return reply(http.StatusServiceUnavailable, map[string]any{"v": 1, "outcome": "pending", "reason": "unavailable", "retriable": true, "artifact_digest": digest})
			case payloadDigest(cpE1):
				// Answered once the registration lane is backing off.
				deadline := time.Now().Add(10 * time.Second)
				for time.Now().Before(deadline) {
					if entry, ok := laneEntry(worker, registration); ok && entry.State == DeviceBackingOff {
						break
					}
					time.Sleep(time.Millisecond)
				}
				out := refusedWith([]AuthorityArtifact{{Type: AuthorityEvidenceDisposition, Payload: disposition}}, stop)(digest)
				return reply(http.StatusConflict, out)
			case payloadDigest(regE2):
				select {
				case <-release:
				case <-time.After(10 * time.Second):
				}
			}
			return reply(http.StatusOK, map[string]any{"v": 1, "outcome": "accepted", "reason": "", "retriable": false, "artifact_digest": digest, "authority_artifacts": []any{}})
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	worker, err = NewDeliveryWorker(q, channel, sink, DeliveryWorkerOptions{
		RetryInterval: time.Hour, BlockedReminderInterval: time.Hour, Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	running := startWorker(t, worker)
	defer running.stop()
	waitFor(t, "the registration of epoch E2 sent", func() bool { return times(payloadDigest(regE2)) > 0 })
	lane := worker.lane(registration)
	lane.mu.Lock()
	lastError, stall, attempts := lane.lastError, lane.stall, lane.attempts
	lane.mu.Unlock()
	close(release)
	if lastError != "" || stall != nil || attempts != 0 || times(payloadDigest(regE1)) != 1 {
		t.Fatalf("registration lane: last_error %q, stall %v, attempts %d; E1 sent %d times", lastError, stall, attempts, times(payloadDigest(regE1)))
	}
}

// TestAStopLeavesAnUnstagedReturnSetUnstaged pins a limit of the contract:
// when a stop covers an entry whose last attempt failed to stage its
// response, that response's own authority artifacts are never staged. Device
// A's checkpoint is refused with a receipt that has no canonical form, so the
// attempt stages nothing and backs off; its registration lane then carries a
// verified identity stop. The checkpoint is never sent again, even on a
// handoff, its bytes stay in stopped custody, and only the disposition is
// staged.
func TestAStopLeavesAnUnstagedReturnSetUnstaged(t *testing.T) {
	q, err := OpenDurableQueue(QueueOptions{
		Directory: filepath.Join(t.TempDir(), "queue"), MaxItems: 100, MaxBytes: 1 << 26,
		Devices: []string{stopDeviceA}, VersionedDevices: []string{stopDeviceA},
	})
	if err != nil {
		t.Fatal(err)
	}
	reg := fmt.Appendf(nil, `{"v":1,"device_id":%q,"anchor_epoch_id":%q,"signature":"ed25519:opaque"}`, stopDeviceA, otherEpoch)
	cpE1 := deviceCheckpoint(stopDeviceA, 1)
	var cpID string
	for _, item := range []struct {
		kind    ArtifactType
		payload []byte
	}{{ArtifactAnchorRegistration, reg}, {ArtifactCheckpoint, cpE1}} {
		queued, err := q.Enqueue(item.kind, item.payload)
		if err != nil {
			t.Fatal(err)
		}
		cpID = queued.ID
	}
	sink, err := OpenDurableAuthoritySink(QueueOptions{
		Directory: filepath.Join(t.TempDir(), "return"), MaxItems: 10, MaxBytes: 1 << 24, VersionedDevices: []string{stopDeviceA},
	})
	if err != nil {
		t.Fatal(err)
	}
	// 2^53 + 1: no canonical form, so staging refuses it.
	receipt := fmt.Appendf(nil, `{"v":1,"device_id":%q,"from_seq":1,"to_seq":1,"n":9007199254740993,"signature":"ed25519:authority"}`, stopDeviceA)
	disposition := stopDisposition(stopDeviceA, StopScopeIdentity)
	stop := signedStop(t, stopSecret, map[string]any{"device_id": stopDeviceA, "scope": StopScopeIdentity, "anchor_epoch_id": testEpoch,
		"artifact_digest": payloadDigest(reg), "disposition_digest": payloadDigest(disposition)})
	var worker *DeliveryWorker
	var mu sync.Mutex
	answered := map[string]int{}
	times := func(digest string) int {
		mu.Lock()
		defer mu.Unlock()
		return answered[digest]
	}
	reply := func(status int, out map[string]any) (*http.Response, error) {
		raw, _ := json.Marshal(out)
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}},
			Body: io.NopCloser(bytes.NewReader(raw))}, nil
	}
	channel, err := NewHTTPChannel(HTTPChannelOptions{
		Endpoint: fakeAuthorityURL, ClientID: "site-a-gateway", Secret: stopSecret,
		HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			body, _ := io.ReadAll(req.Body)
			digest := payloadDigest(body)
			mu.Lock()
			answered[digest]++
			mu.Unlock()
			if digest == payloadDigest(cpE1) {
				return reply(http.StatusConflict, refusedWith([]AuthorityArtifact{{Type: AuthorityDeliveryReceipt, Payload: receipt}}, nil)(digest))
			}
			// The registration's stop is answered once the checkpoint's
			// unstaged attempt has backed off.
			deadline := time.Now().Add(10 * time.Second)
			for time.Now().Before(deadline) {
				if entry, ok := laneState(worker, stopDeviceA); ok && entry.State == DeviceBackingOff {
					break
				}
				time.Sleep(time.Millisecond)
			}
			return reply(http.StatusConflict, refusedWith([]AuthorityArtifact{{Type: AuthorityEvidenceDisposition, Payload: disposition}}, stop)(digest))
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	worker, err = NewDeliveryWorker(q, channel, sink, DeliveryWorkerOptions{
		RetryInterval: time.Hour, BlockedReminderInterval: time.Hour, Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	running := startWorker(t, worker)
	defer running.stop()
	waitFor(t, "the checkpoint in stopped custody", func() bool { return q.IsStopped(cpID) })
	// The stop ends the evidence lane's back-off; a handoff then offers the
	// lane's head, which a stopped checkpoint never is.
	waitFor(t, "the evidence lane released", func() bool {
		_, listed := laneState(worker, stopDeviceA)
		return !listed
	})
	worker.NotifyDevice(stopDeviceA)
	running.stop()
	if n := times(payloadDigest(cpE1)); n != 1 {
		t.Fatalf("the checkpoint was sent %d times", n)
	}
	if head, ok := q.PeekLane(LaneKey{Device: stopDeviceA, Lane: LaneEvidence}); ok {
		t.Fatalf("the evidence lane offers %s", head.ID)
	}
	head, ok := sink.queue.Peek()
	if sink.Len() != 1 || !ok || head.Type != artifactEvidenceDisposition {
		t.Fatalf("staged %d, head %+v; want the disposition alone", sink.Len(), head)
	}
	q.mu.Lock()
	kept := q.entries[cpID].Payload
	q.mu.Unlock()
	if !bytes.Equal(kept, cpE1) || !q.IsStopped(cpID) {
		t.Fatal("the checkpoint's bytes are not kept in stopped custody")
	}
}

// TestAFailureOnAHeadNoLongerAttemptedChangesNothing holds that a lane
// applies a failure transition only while the head its attempt took is still
// the one it attempts: a receiver-state or terminal failure reported for a
// head the lane has let go records no wait, stall, back-off or failure.
func TestAFailureOnAHeadNoLongerAttemptedChangesNothing(t *testing.T) {
	r := newStopRig(t, []string{stopDeviceA, stopDeviceB}, QueueOptions{})
	channel, err := NewHTTPChannel(HTTPChannelOptions{Endpoint: fakeAuthorityURL, ClientID: "site-a-gateway", Secret: stopSecret})
	if err != nil {
		t.Fatal(err)
	}
	worker, err := NewDeliveryWorker(r.q, channel, r.sink, DeliveryWorkerOptions{RetryInterval: time.Hour, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	l := worker.lane(LaneKey{Device: stopDeviceA, Lane: LaneEvidence})
	gone := artifactID(ArtifactCheckpoint, r.cpE1)
	for _, err := range []error{errChannelReceiverState, errChannelPermanentRefusal} {
		l.failWithoutBackoff(gone, err, true)
		if l.scheduleBackoff(gone, errChannelUnavailable) != 0 {
			t.Fatal("a back-off was scheduled for a head the lane let go")
		}
		l.mu.Lock()
		stall, lastError, attempts, backoff := l.stall, l.lastError, l.attempts, l.backoffID
		l.mu.Unlock()
		if stall != nil || lastError != "" || attempts != 0 || backoff != "" {
			t.Fatalf("after %v: stall %v, last_error %q, attempts %d, back-off %q", err, stall, lastError, attempts, backoff)
		}
	}
}

// TestAStopDuringABackOffDecisionLeavesTheNextHeadFree probes the back-off
// decision itself: device A's registration of epoch E1 fails in transport,
// and on the lane's first clock reading after that failure, before the
// back-off is decided, an epoch stop of E1 is applied and announced. The lane
// sets no back-off for the head the stop took, and the registration of epoch
// E2 behind it is sent.
func TestAStopDuringABackOffDecisionLeavesTheNextHeadFree(t *testing.T) {
	q, err := OpenDurableQueue(QueueOptions{
		Directory: filepath.Join(t.TempDir(), "queue"), MaxItems: 100, MaxBytes: 1 << 26,
		Devices: []string{stopDeviceA}, VersionedDevices: []string{stopDeviceA},
	})
	if err != nil {
		t.Fatal(err)
	}
	regE1 := fmt.Appendf(nil, `{"v":1,"device_id":%q,"anchor_epoch_id":%q,"signature":"ed25519:opaque"}`, stopDeviceA, testEpoch)
	regE2 := fmt.Appendf(nil, `{"v":1,"device_id":%q,"anchor_epoch_id":%q,"signature":"ed25519:opaque"}`, stopDeviceA, otherEpoch)
	for _, payload := range [][]byte{regE1, regE2} {
		if _, err := q.Enqueue(ArtifactAnchorRegistration, payload); err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	answered := map[string]int{}
	failed, fired := false, false
	times := func(digest string) int {
		mu.Lock()
		defer mu.Unlock()
		return answered[digest]
	}
	channel, err := NewHTTPChannel(HTTPChannelOptions{
		Endpoint: fakeAuthorityURL, ClientID: "site-a-gateway", Secret: stopSecret,
		HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			body, _ := io.ReadAll(req.Body)
			digest := payloadDigest(body)
			mu.Lock()
			answered[digest]++
			if digest == payloadDigest(regE1) {
				failed = true
				mu.Unlock()
				return nil, errors.New("connection reset")
			}
			mu.Unlock()
			raw, _ := json.Marshal(map[string]any{"v": 1, "outcome": "accepted", "reason": "", "retriable": false, "artifact_digest": digest, "authority_artifacts": []any{}})
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}},
				Body: io.NopCloser(bytes.NewReader(raw))}, nil
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	var worker *DeliveryWorker
	system := systemClock()
	probe := clock{mono: system.mono, wall: func() time.Time {
		mu.Lock()
		fire := failed && !fired
		fired = fired || fire
		mu.Unlock()
		if fire {
			if err := q.ApplyStop(Stop{DeviceID: stopDeviceA, Scope: StopScopeEpoch, AnchorEpochID: testEpoch}); err != nil {
				t.Error(err)
			}
			worker.stopApplied(stopDeviceA)
		}
		return system.wall()
	}}
	worker, err = NewDeliveryWorker(q, channel, nil, DeliveryWorkerOptions{
		RetryInterval: time.Hour, BlockedReminderInterval: time.Hour, Logger: slog.New(slog.DiscardHandler), clock: probe,
	})
	if err != nil {
		t.Fatal(err)
	}
	running := startWorker(t, worker)
	defer running.stop()
	waitFor(t, "the registration of epoch E2 sent", func() bool { return times(payloadDigest(regE2)) > 0 })
	mu.Lock()
	didFire := fired
	mu.Unlock()
	if !didFire || times(payloadDigest(regE1)) != 1 {
		t.Fatalf("probe fired %v; E1 sent %d times", didFire, times(payloadDigest(regE1)))
	}
}

// TestAStopsReleaseOfAStallIsNotLoggedAsDeliveryResuming: a stalled head a
// stop takes is logged as moved into stopped custody, never as delivery
// resuming; a head that leaves by delivery still logs the resume.
func TestAStopsReleaseOfAStallIsNotLoggedAsDeliveryResuming(t *testing.T) {
	for _, tc := range []struct {
		name          string
		release       func(l *deliveryLane)
		want, notWant string
	}{
		{"a stop", (*deliveryLane).settleStopped, stoppedReleaseMessage, resumedMessage},
		{"a delivery", func(l *deliveryLane) { l.settle(nil) }, resumedMessage, stoppedReleaseMessage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newStopRig(t, []string{stopDeviceA, stopDeviceB}, QueueOptions{})
			logs := &syncBuffer{}
			worker, err := NewDeliveryWorker(r.q, unusedChannel{}, r.sink, DeliveryWorkerOptions{
				RetryInterval: time.Hour, BlockedReminderInterval: time.Hour, Logger: slog.New(slog.NewJSONHandler(logs, nil)),
			})
			if err != nil {
				t.Fatal(err)
			}
			key := LaneKey{Device: stopDeviceA, Lane: LaneEvidence}
			head, ok := r.q.PeekLane(key)
			if !ok {
				t.Fatal("no head")
			}
			l := worker.lane(key)
			l.mu.Lock()
			l.attempted = head
			l.mu.Unlock()
			l.failWithoutBackoff(head.ID, errChannelReceiverState, true)
			if len(logs.records(t, stallMessage)) != 1 {
				t.Fatal("the head did not stall")
			}
			tc.release(l)
			if got := logs.records(t, tc.want); len(got) != 1 {
				t.Fatalf("%q lines = %v, want one", tc.want, got)
			}
			if got := logs.records(t, tc.notWant); len(got) != 0 {
				t.Fatalf("%q logged: %v", tc.notWant, got)
			}
		})
	}
}

// unusedChannel is a channel for a worker whose lanes never run.
type unusedChannel struct{}

func (unusedChannel) Deliver(context.Context, QueuedArtifact) (DeliveryResult, error) {
	return DeliveryResult{}, errors.New("not used")
}
