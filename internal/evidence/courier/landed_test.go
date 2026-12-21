// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/evidence/durable"
	"github.com/ori-platform/ori-gateway/internal/evidence/faults"
)

// A write whose rename lands but whose directory sync fails leaves its file
// in place, and a reopen reads it. Each test below makes one writer's sync
// fail and requires what the queue holds in memory to be what a reopened
// queue holds, so nothing the gateway serves or decides differs from what a
// restart would find.

var errSyncFails = errors.New("the sync fails after the rename lands")

func failSync(q *DurableQueue) { q.syncDirectory = func(string) error { return errSyncFails } }

func landedQueue(t *testing.T, opts QueueOptions) (*DurableQueue, QueueOptions) {
	t.Helper()
	if opts.Directory == "" {
		opts.Directory = filepath.Join(t.TempDir(), "queue")
	}
	if opts.MaxItems == 0 {
		opts.MaxItems, opts.MaxBytes = 10, 1<<24
	}
	opts.Faults, opts.FaultSource = faults.NewRecorder(), "outbound"
	q, err := OpenDurableQueue(opts)
	if err != nil {
		t.Fatal(err)
	}
	return q, opts
}

func reopen(t *testing.T, opts QueueOptions) *DurableQueue {
	t.Helper()
	opts.Faults = nil
	q, err := OpenDurableQueue(opts)
	if err != nil {
		t.Fatalf("the queue does not reopen: %v", err)
	}
	return q
}

// TestALandedEnqueueIsHeldAndAnsweredOnlyOnceDurable: the record is held, so
// the next entry takes the next sequence and the queue reopens; while the
// store holds store_unavailable the entry is not answered as queued, and
// once a probe has synced the directory it is.
func TestALandedEnqueueIsHeldAndAnsweredOnlyOnceDurable(t *testing.T) {
	q, opts := landedQueue(t, QueueOptions{})
	first := deviceCheckpoint("site-a-edge-01", 1)
	failSync(q)
	if _, err := q.Enqueue(ArtifactCheckpoint, first); !errors.Is(err, errRenamedUnsynced) {
		t.Fatalf("enqueue = %v", err)
	}
	q.syncDirectory = nil
	if q.Len() != 1 {
		t.Fatalf("held %d entries, want the landed one", q.Len())
	}
	if _, err := q.Enqueue(ArtifactCheckpoint, first); !errors.Is(err, errStoreUnavailable) {
		t.Fatalf("a retry before the directory is synced = %v, want store_unavailable", err)
	}
	if err := q.Probe(); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Enqueue(ArtifactCheckpoint, first); err != nil {
		t.Fatalf("a retry once durable = %v", err)
	}
	if _, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("site-a-edge-01", 2)); err != nil {
		t.Fatal(err)
	}
	if got := reopen(t, opts).Len(); got != 2 || q.Len() != 2 {
		t.Fatalf("held %d, a reopened queue %d; want 2", q.Len(), got)
	}
}

// TestALandedStoppedAdmissionIsHeldInStoppedCustody: an admission a stop
// covers whose record lands unsynced is in stopped custody, as a reopen
// finds it.
func TestALandedStoppedAdmissionIsHeldInStoppedCustody(t *testing.T) {
	q, opts := landedQueue(t, QueueOptions{
		Devices: []string{stopDeviceA}, VersionedDevices: []string{stopDeviceA}, StoppedMaxItems: 10, StoppedDeviceMaxItems: 10,
	})
	if err := q.ApplyStop(Stop{DeviceID: stopDeviceA, Scope: StopScopeEpoch, AnchorEpochID: testEpoch}); err != nil {
		t.Fatal(err)
	}
	cp := deviceCheckpoint(stopDeviceA, 1)
	failSync(q)
	if _, err := q.Enqueue(ArtifactCheckpoint, cp); !errors.Is(err, errRenamedUnsynced) {
		t.Fatalf("enqueue = %v", err)
	}
	q.syncDirectory = nil
	id := artifactID(ArtifactCheckpoint, cp)
	again := reopen(t, opts)
	if !q.IsStopped(id) || !again.IsStopped(id) || q.Len() != again.Len() {
		t.Fatalf("stopped %v, len %d; a reopened queue stopped %v, len %d", q.IsStopped(id), q.Len(), again.IsStopped(id), again.Len())
	}
}

// TestALandedHoldAndBackoffAreHeld: a hold and a back-off whose records land
// unsynced are held, as a reopen finds them.
func TestALandedHoldAndBackoffAreHeld(t *testing.T) {
	q, opts := landedQueue(t, QueueOptions{})
	held, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("site-a-edge-01", 1))
	if err != nil {
		t.Fatal(err)
	}
	waiting, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("site-a-edge-02", 1))
	if err != nil {
		t.Fatal(err)
	}
	failSync(q)
	if err := q.Hold(HoldRecord{
		QueueRecord: held.ID, ArtifactDigest: payloadDigest(held.Payload), ArtifactType: held.Type,
		RefusalStatus: http.StatusConflict, Reason: "conflict", FirstHeldAtMS: 1787000000000,
	}); !errors.Is(err, errRenamedUnsynced) {
		t.Fatalf("hold = %v", err)
	}
	if err := q.SetBackoff(BackoffRecord{QueueRecord: waiting.ID, NotBeforeMS: 1787000000000, Attempts: 3}); !errors.Is(err, errRenamedUnsynced) {
		t.Fatalf("back-off = %v", err)
	}
	q.syncDirectory = nil
	again := reopen(t, opts)
	hold, ok := q.HoldFor(held.ID)
	reopenedHold, reopenedOK := again.HoldFor(held.ID)
	if !ok || !reopenedOK || !reflect.DeepEqual(hold, reopenedHold) {
		t.Fatalf("hold %+v (%v), a reopened queue %+v (%v)", hold, ok, reopenedHold, reopenedOK)
	}
	backoff, ok := q.BackoffFor(waiting.ID)
	reopenedBackoff, reopenedOK := again.BackoffFor(waiting.ID)
	if !ok || !reopenedOK || !reflect.DeepEqual(backoff, reopenedBackoff) {
		t.Fatalf("back-off %+v (%v), a reopened queue %+v (%v)", backoff, ok, reopenedBackoff, reopenedOK)
	}
}

// TestALandedStopMovesCustody: a stop whose record lands unsynced has moved
// the custody it covers, as a reopen finds it.
func TestALandedStopMovesCustody(t *testing.T) {
	q, opts := landedQueue(t, QueueOptions{Devices: []string{stopDeviceA}, VersionedDevices: []string{stopDeviceA}})
	cp := deviceCheckpoint(stopDeviceA, 1)
	queued, err := q.Enqueue(ArtifactCheckpoint, cp)
	if err != nil {
		t.Fatal(err)
	}
	failSync(q)
	if err := q.ApplyStop(Stop{DeviceID: stopDeviceA, Scope: StopScopeIdentity, AnchorEpochID: testEpoch}); !errors.Is(err, errRenamedUnsynced) {
		t.Fatalf("stop = %v", err)
	}
	q.syncDirectory = nil
	if again := reopen(t, opts); !q.IsStopped(queued.ID) || !again.IsStopped(queued.ID) {
		t.Fatalf("stopped %v, in a reopened queue %v", q.IsStopped(queued.ID), again.IsStopped(queued.ID))
	}
}

// TestALandedRemovedCarriageRecordIsHeld: a removed device's carriage record
// that lands unsynced is held as gateway-api/v1, as a reopen finds it.
func TestALandedRemovedCarriageRecordIsHeld(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "return")
	opts := QueueOptions{Directory: dir, MaxItems: 10, MaxBytes: 1 << 20, Devices: []string{"site-b-edge-01"}}
	sink, err := OpenDurableAuthoritySink(opts)
	if err != nil {
		t.Fatal(err)
	}
	failSync(sink.queue)
	if err := sink.Store(context.Background(), AuthorityArtifact{Type: AuthorityEvidenceDisposition, DeviceID: carriageDevice, Payload: carriageDisposition(1)}); err == nil {
		t.Fatal("a store whose sync failed succeeded")
	}
	sink.queue.syncDirectory = nil
	again, err := OpenDurableAuthoritySink(opts)
	if err != nil {
		t.Fatal(err)
	}
	name := carriageRecordName(carriageDevice)
	if sink.queue.carriage[name] != carriageGatewayAPI || again.queue.carriage[name] != carriageGatewayAPI {
		t.Fatalf("carriage %q, in a reopened store %q; want %s", sink.queue.carriage[name], again.queue.carriage[name], carriageGatewayAPI)
	}
}

// TestALandedStopSettlesTheOtherLane: device A's registration of epoch E1 is
// held on a terminal refusal when its evidence lane's checkpoint is answered
// with a verified stop of E1 whose record lands unsynced. The stop has moved
// the held head into stopped custody, so the registration lane is settled
// and the registration of epoch E2 behind it is sent.
func TestALandedStopSettlesTheOtherLane(t *testing.T) {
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
	// The stop record's rename arms one failing directory sync.
	stopName := StopRecord{V: stopRecordVersion, DeviceID: stopDeviceA, Scope: StopScopeEpoch, AnchorEpochID: testEpoch}.name()
	var failNext, failed atomic.Bool
	q.renameFile = func(from, to string) error {
		if filepath.Base(to) == stopName {
			failNext.Store(true)
		}
		return os.Rename(from, to)
	}
	q.syncDirectory = func(dir string) error {
		if failNext.CompareAndSwap(true, false) {
			failed.Store(true)
			return errSyncFails
		}
		return durable.SyncDirectory(dir)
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
	authority := &holdThenStopAuthority{
		q: q, regE1: payloadDigest(regE1), regE1ID: artifactID(ArtifactAnchorRegistration, regE1), cpE1: payloadDigest(cpE1),
		stopResponse: refusedWith([]AuthorityArtifact{{Type: AuthorityEvidenceDisposition, Payload: disposition}}, stop)(""),
		answered:     map[string]int{},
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
	running := startWorker(t, worker)
	defer running.stop()
	waitFor(t, "the registration of epoch E2 sent", func() bool { return authority.times(payloadDigest(regE2)) > 0 })
	if !failed.Load() || !q.IsStopped(authority.regE1ID) {
		t.Fatalf("the stop's sync failed %v; the held registration stopped %v", failed.Load(), q.IsStopped(authority.regE1ID))
	}
}

// holdThenStopAuthority refuses device A's registration of epoch E1 409
// conflict, a terminal refusal its lane holds on; answers the checkpoint of
// E1, once that hold is recorded, with a verified stop of E1 and its
// disposition; and accepts everything else.
type holdThenStopAuthority struct {
	q              *DurableQueue
	regE1, regE1ID string
	cpE1           string
	stopResponse   map[string]any
	mu             sync.Mutex
	answered       map[string]int
}

func (a *holdThenStopAuthority) RoundTrip(req *http.Request) (*http.Response, error) {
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
		return refusalReply(http.StatusConflict, "conflict")(digest)
	case a.cpE1:
		for deadline := time.Now().Add(eventBound); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			if _, held := a.q.HoldFor(a.regE1ID); held {
				break
			}
		}
		out := map[string]any{}
		maps.Copy(out, a.stopResponse)
		out["artifact_digest"] = digest
		return reply(http.StatusConflict, out)
	}
	return reply(http.StatusOK, map[string]any{"v": 1, "outcome": "accepted", "reason": "", "retriable": false, "artifact_digest": digest, "authority_artifacts": []any{}})
}

func (a *holdThenStopAuthority) times(digest string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.answered[digest]
}

// TestALandedNewEntryIsAHandoff: a new outbound entry whose write lands
// unsynced is newly held, so its admission reports it new and its device's
// handoff generation advances once; the retry that finds it is not new.
func TestALandedNewEntryIsAHandoff(t *testing.T) {
	q, _ := landedQueue(t, QueueOptions{})
	courier, err := NewCourier(q, nil)
	if err != nil {
		t.Fatal(err)
	}
	const device = "site-a-edge-01"
	cp := deviceCheckpoint(device, 1)
	before := q.HandoffGeneration(device)
	failSync(q)
	admission, err := courier.Admit(ArtifactCheckpoint, cp)
	if !errors.Is(err, errRenamedUnsynced) || !admission.New {
		t.Fatalf("admission %+v, %v; want it new with the sync's error", admission, err)
	}
	q.syncDirectory = nil
	if got := q.HandoffGeneration(device); got != before+1 {
		t.Fatalf("handoff generation %d, want %d", got, before+1)
	}
	if err := q.Probe(); err != nil {
		t.Fatal(err)
	}
	if admission, err := courier.Admit(ArtifactCheckpoint, cp); err != nil || admission.New {
		t.Fatalf("the retry: %+v, %v; want it found, not new", admission, err)
	}
	if got := q.HandoffGeneration(device); got != before+1 {
		t.Fatalf("the retry advanced the handoff generation to %d", got)
	}
}

// TestALandedNewEntryIsHandedOffThroughIngress: a carriage whose new entry
// lands unsynced is a handoff, once, and is answered nothing; the runtime's
// retry, once a probe has synced the directory, is answered queued and is no
// second handoff.
func TestALandedNewEntryIsHandedOffThroughIngress(t *testing.T) {
	q, opts := landedQueue(t, QueueOptions{})
	courier, err := NewCourier(q, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.UnixMilli(1787000000950)
	var published []outboundAck
	in, err := NewRuntimeIngress(courier, testReturnSink(t, now), testAckClock(t, func() time.Time { return now }),
		func(_ context.Context, _ string, _ byte, _ bool, payload []byte) error {
			var ack outboundAck
			if err := json.Unmarshal(payload, &ack); err != nil {
				t.Fatal(err)
			}
			published = append(published, ack)
			return nil
		}, envCreds(t, "runtime-gateway-envelope-secret", ""), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	in.SetFaultRecorder(opts.Faults)
	var handoffs []HandoffKind
	in.SetHandoff(func(_ string, kind HandoffKind) { handoffs = append(handoffs, kind) })
	const device = "site-a-edge-01"
	carriage := carriageOf(device, ArtifactCheckpoint, deviceCheckpoint(device, 1))

	failSync(q)
	if err := in.Handle(context.Background(), outboundTopic(device), carriage); !errors.Is(err, errRenamedUnsynced) {
		t.Fatalf("the landed carriage returned %v", err)
	}
	q.syncDirectory = nil
	if !reflect.DeepEqual(handoffs, []HandoffKind{HandoffAdmitted}) || len(published) != 0 ||
		!opts.Faults.Holds(faults.AdmissionFailed, admissionQueueSource) {
		t.Fatalf("handoffs %v, published %d, admission_failed %v; want one admitted handoff, nothing published, admission_failed",
			handoffs, len(published), opts.Faults.Holds(faults.AdmissionFailed, admissionQueueSource))
	}
	if err := q.Probe(); err != nil {
		t.Fatal(err)
	}
	if err := in.Handle(context.Background(), outboundTopic(device), carriage); err != nil {
		t.Fatal(err)
	}
	if len(handoffs) != 1 || len(published) != 1 || published[0].Outcome != "queued" {
		t.Fatalf("the retry: handoffs %v, published %+v; want no second handoff and queued", handoffs, published)
	}
}

// TestAnEntryReadBackIsAnsweredOnlyOnceTheOpenHasSynced: an entry a reopen
// finds may never have been synced, and the probe that ends the open is the
// directory sync that makes it durable. When that probe fails, the store
// holds store_unavailable and a carriage of the same bytes is refused, never
// answered as already queued.
func TestAnEntryReadBackIsAnsweredOnlyOnceTheOpenHasSynced(t *testing.T) {
	q, opts := landedQueue(t, QueueOptions{})
	const device = "site-a-edge-01"
	cp := deviceCheckpoint(device, 1)
	failSync(q)
	if _, err := q.Enqueue(ArtifactCheckpoint, cp); !errors.Is(err, errRenamedUnsynced) {
		t.Fatalf("the landed enqueue returned %v", err)
	}
	probe := filepath.Join(opts.Directory, probeFileName)
	if err := os.Remove(probe); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(probe, 0o700); err != nil {
		t.Fatal(err)
	}
	opts.Faults = faults.NewRecorder()
	reopened, err := OpenDurableQueue(opts)
	if err != nil {
		t.Fatal(err)
	}
	if !opts.Faults.Holds(faults.StoreUnavailable, opts.FaultSource) {
		t.Fatal("an open whose probe failed does not hold store_unavailable")
	}
	courier, err := NewCourier(reopened, nil)
	if err != nil {
		t.Fatal(err)
	}
	if admission, err := courier.Admit(ArtifactCheckpoint, cp); err == nil || admission.New {
		t.Fatalf("the entry read back was answered: %+v, %v", admission, err)
	}
}

// TestAProbeMakesTheQueueDirectoryItselfDurable: the queue directory's own
// entry is in its parent, so a probe that cannot sync the parent does not
// clear store_unavailable, and an entry already held is not answered.
func TestAProbeMakesTheQueueDirectoryItselfDurable(t *testing.T) {
	q, opts := landedQueue(t, QueueOptions{})
	const device = "site-a-edge-01"
	cp := deviceCheckpoint(device, 1)
	if _, err := q.Enqueue(ArtifactCheckpoint, cp); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Dir(opts.Directory)
	var synced []string
	q.syncDirectory = func(dir string) error {
		synced = append(synced, dir)
		if dir == parent {
			return errSyncFails
		}
		return nil
	}
	opts.Faults.Note(faults.StoreUnavailable, opts.FaultSource, errSyncFails)
	if err := q.Probe(); !errors.Is(err, errSyncFails) {
		t.Fatalf("the probe returned %v", err)
	}
	if !opts.Faults.Holds(faults.StoreUnavailable, opts.FaultSource) || !slices.Contains(synced, parent) {
		t.Fatalf("store_unavailable %v, synced %v", opts.Faults.Holds(faults.StoreUnavailable, opts.FaultSource), synced)
	}
	courier, err := NewCourier(q, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := courier.Admit(ArtifactCheckpoint, cp); err == nil {
		t.Fatal("an entry was answered while its queue directory may not be durable")
	}
	q.syncDirectory = nil
	if err := q.Probe(); err != nil || opts.Faults.Holds(faults.StoreUnavailable, opts.FaultSource) {
		t.Fatalf("the probe after: %v", err)
	}
}
