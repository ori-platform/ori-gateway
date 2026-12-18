// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ori-platform/ori-gateway/internal/evidence/custody"
	"github.com/ori-platform/ori-gateway/internal/evidence/faults"
	"log/slog"
	"maps"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// deviceAuthority answers each device from its own refusal table, keyed by the
// device named in the request body, and counts attempts per device.
type deviceAuthority struct {
	mu       sync.Mutex
	status   map[string]fakeRefusal
	attempts map[string]int
}

func newDeviceAuthority() *deviceAuthority {
	return &deviceAuthority{status: map[string]fakeRefusal{}, attempts: map[string]int{}}
}

func (a *deviceAuthority) refuse(device string, r *fakeRefusal) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if r == nil {
		delete(a.status, device)
		return
	}
	a.status[device] = *r
}

func (a *deviceAuthority) count(device string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.attempts[device]
}

func (a *deviceAuthority) RoundTrip(req *http.Request) (*http.Response, error) {
	var body bytes.Buffer
	if _, err := body.ReadFrom(req.Body); err != nil {
		return nil, err
	}
	device := recordDevice(body.Bytes())
	a.mu.Lock()
	a.attempts[device]++
	r, refused := a.status[device]
	a.mu.Unlock()
	status, outcome, reason := http.StatusOK, "accepted", ""
	digest := payloadDigest(body.Bytes())
	if refused {
		status, reason = r.status, r.reason
		outcome = "refused"
		if status == http.StatusServiceUnavailable || status == http.StatusTooManyRequests {
			outcome = "pending"
		}
	}
	return vectorHTTPResponse(status, "json", &outcome, reason, status != http.StatusUnauthorized, false, "", digest, nil, nil, nil), nil
}

func deviceWorker(t *testing.T, q *DurableQueue, authority http.RoundTripper, logs *syncBuffer, retry time.Duration, clocks ...*manualClock) *DeliveryWorker {
	t.Helper()
	channel, err := NewHTTPChannel(HTTPChannelOptions{
		Endpoint: fakeAuthorityURL, ClientID: "site-a-gateway",
		Secret: "evidence-ingest-secret-with-at-least-32-bytes", HTTPClient: &http.Client{Transport: authority},
	})
	if err != nil {
		t.Fatal(err)
	}
	var handler slog.Handler = slog.DiscardHandler
	if logs != nil {
		handler = slog.NewJSONHandler(logs, nil)
	}
	opts := DeliveryWorkerOptions{
		RetryInterval: retry, MaxBackoff: 8 * retry, BlockedReminderInterval: time.Hour, Logger: slog.New(handler),
	}
	for _, c := range clocks {
		opts.clock = c.clock()
	}
	worker, err := NewDeliveryWorker(q, channel, &fakeAuthoritySink{}, opts)
	if err != nil {
		t.Fatal(err)
	}
	return worker
}

func TestHoldOnOneDeviceNeverDelaysAnother(t *testing.T) {
	q := openTestQueue(t, 100, 1<<24)
	authority := newDeviceAuthority()
	authority.refuse("dev-a", &fakeRefusal{status: http.StatusConflict, reason: "conflict"})
	// dev-a's refused artifact is the oldest in the whole queue.
	for i := 1; i <= 3; i++ {
		if _, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("dev-a", i)); err != nil {
			t.Fatal(err)
		}
		if _, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("dev-b", i)); err != nil {
			t.Fatal(err)
		}
	}
	worker := deviceWorker(t, q, authority, nil, 10*time.Millisecond)
	startWorker(t, worker)
	waitFor(t, "dev-b to drain", func() bool { return q.LenDevice("dev-b") == 0 })
	waitFor(t, "dev-a held", func() bool { e, ok := laneState(worker, "dev-a"); return ok && e.State == DeviceHeld })
	worker.NotifyDevice("dev-a")
	worker.NotifyDevice("dev-b")
	time.Sleep(30 * time.Millisecond)
	if got := authority.count("dev-a"); got != 1 {
		t.Fatalf("held device attempted %d times", got)
	}
	if q.LenDevice("dev-a") != 3 {
		t.Fatalf("held device lost evidence: %d queued", q.LenDevice("dev-a"))
	}
	status := worker.Status()
	if !status.Blocked || !status.Degraded || len(status.Devices) != 1 || status.Devices[0].DeviceID != "dev-a" {
		t.Fatalf("status = %#v", status)
	}
}

func TestBackoffOnOneDeviceNeverDelaysAnother(t *testing.T) {
	q := openTestQueue(t, 100, 1<<24)
	authority := newDeviceAuthority()
	authority.refuse("dev-a", &fakeRefusal{status: http.StatusServiceUnavailable, reason: "unavailable"})
	if _, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("dev-a", 1)); err != nil {
		t.Fatal(err)
	}
	worker := deviceWorker(t, q, authority, nil, time.Hour)
	startWorker(t, worker)
	waitFor(t, "dev-a backing off", func() bool { e, ok := laneState(worker, "dev-a"); return ok && e.State == DeviceBackingOff })
	if _, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("dev-b", 1)); err != nil {
		t.Fatal(err)
	}
	worker.NotifyDevice("dev-b")
	waitFor(t, "dev-b delivered during dev-a's back-off", func() bool { return q.LenDevice("dev-b") == 0 })
	status := worker.Status()
	if status.Blocked || !status.Degraded || len(status.Devices) != 1 || status.Devices[0].State != DeviceBackingOff {
		t.Fatalf("status = %#v", status)
	}
}

func TestHandoffForOneDeviceNeverRetriesAnother(t *testing.T) {
	q := openTestQueue(t, 100, 1<<24)
	authority := newDeviceAuthority()
	authority.refuse("dev-a", &fakeRefusal{status: http.StatusUnprocessableEntity, reason: "unknown_key"})
	if _, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("dev-a", 1)); err != nil {
		t.Fatal(err)
	}
	worker := deviceWorker(t, q, authority, nil, 10*time.Millisecond)
	startWorker(t, worker)
	waitFor(t, "dev-a waiting", func() bool { e, ok := laneState(worker, "dev-a"); return ok && e.State == DeviceWaitingHandoff })
	for i := 1; i <= 5; i++ {
		if _, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("dev-b", i)); err != nil {
			t.Fatal(err)
		}
		worker.NotifyDevice("dev-b")
	}
	waitFor(t, "dev-b drained", func() bool { return q.LenDevice("dev-b") == 0 })
	time.Sleep(20 * time.Millisecond)
	if got := authority.count("dev-a"); got != 1 {
		t.Fatalf("another device's handoff retried dev-a: %d attempts", got)
	}
	handOff(worker, "dev-a")
	waitFor(t, "dev-a's own handoff", func() bool { return authority.count("dev-a") == 2 })
}

func TestPerDeviceCapacityRefusesOnlyTheExhaustedDevice(t *testing.T) {
	q, err := OpenDurableQueue(QueueOptions{
		Directory: filepath.Join(t.TempDir(), "queue"), MaxItems: 4, MaxBytes: 4 * maxQueueRecordBytes,
		Devices: []string{"dev-a", "dev-b"}, ReserveDeviceShares: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	// A share of two items: one for evidence, one reserved for registration.
	if _, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("dev-a", 1)); err != nil {
		t.Fatal(err)
	}
	_, err = q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("dev-a", 2))
	var full *QueueFullError
	if !errors.As(err, &full) || full.Limit != "device item" {
		t.Fatalf("dev-a evidence into its registration reserve = %v", err)
	}
	if _, err := q.Enqueue(ArtifactAnchorRegistration, deviceRegistration("dev-a", 1)); err != nil {
		t.Fatalf("registration refused its reserve: %v", err)
	}
	if _, err := q.Enqueue(ArtifactAnchorRegistration, deviceRegistration("dev-a", 2)); !errors.As(err, &full) || full.Limit != "device item" {
		t.Fatalf("dev-a past its whole share = %v", err)
	}
	if _, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("dev-b", 1)); err != nil {
		t.Fatalf("dev-b refused while dev-a is full: %v", err)
	}
	if _, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("dev-c", 1)); !errors.Is(err, faults.ErrUnconfiguredDevice) || errors.Is(err, ErrQueueFull) {
		t.Fatalf("unconfigured device = %v, want faults.ErrUnconfiguredDevice and never queue_full", err)
	}
	// An idempotent re-admission of held bytes still succeeds at the limit.
	if _, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("dev-a", 1)); err != nil {
		t.Fatalf("idempotent re-admission refused: %v", err)
	}
}

func TestPerDeviceByteShareRefusesOnlyTheExhaustedDevice(t *testing.T) {
	q, err := OpenDurableQueue(QueueOptions{
		Directory: filepath.Join(t.TempDir(), "queue"), MaxItems: 100, MaxBytes: 2 * MinDeviceShareBytes,
		Devices: []string{"dev-a", "dev-b"}, ReserveDeviceShares: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	big := func(device string, n int) []byte {
		prefix := `{"v":1,"anchor_epoch_id":"sha256:7f1b65b8b24f69807441d80c8901207cf22657a9630b12901418a99efbd36f0a","device_id":"` + device + `","high_water_seq":` + string(rune('0'+n)) + `,"pad":"`
		return []byte(prefix + strings.Repeat("x", maxArtifactBytes-len(prefix)-2) + `"}`)
	}
	bigRegistration := func(device string, n int) []byte {
		prefix := `{"v":1,"device_id":"` + device + `","anchor_epoch_id":"e` + string(rune('0'+n)) + `","pad":"`
		return []byte(prefix + strings.Repeat("x", maxArtifactBytes-len(prefix)-2) + `"}`)
	}
	if _, err := q.Enqueue(ArtifactCheckpoint, big("dev-a", 1)); err != nil {
		t.Fatal(err)
	}
	var full *QueueFullError
	if _, err := q.Enqueue(ArtifactCheckpoint, big("dev-a", 2)); !errors.As(err, &full) || full.Limit != "device byte" {
		t.Fatalf("dev-a evidence into its registration byte reserve = %v", err)
	}
	if _, err := q.Enqueue(ArtifactAnchorRegistration, bigRegistration("dev-a", 1)); err != nil {
		t.Fatalf("a maximum-size registration refused its byte reserve: %v", err)
	}
	if _, err := q.Enqueue(ArtifactCheckpoint, big("dev-b", 1)); err != nil {
		t.Fatalf("dev-b refused while dev-a's bytes are full: %v", err)
	}
}

// TestQueueRefusesAShareWithoutRoomForTheReserveAndOneRecord: each share must
// hold two items and the encoded bytes of one maximum-size registration record
// plus one maximum-size evidence record, and a share exactly at that bound
// opens.
func TestQueueRefusesAShareWithoutRoomForTheReserveAndOneRecord(t *testing.T) {
	devices := []string{"dev-a", "dev-b"}
	for name, tc := range map[string]struct {
		items int
		bytes int64
		opens bool
	}{
		"exact":              {4, 2 * MinDeviceShareBytes, true},
		"one byte short":     {4, 2*MinDeviceShareBytes - 2, false},
		"one item per share": {3, 2 * MinDeviceShareBytes, false},
	} {
		_, err := OpenDurableQueue(QueueOptions{
			Directory: filepath.Join(t.TempDir(), "queue"), MaxItems: tc.items, MaxBytes: tc.bytes, Devices: devices, ReserveDeviceShares: true,
		})
		if tc.opens != (err == nil) || (err != nil && !strings.Contains(err.Error(), "per-device queue share")) {
			t.Fatalf("%s: open = %v", name, err)
		}
	}
}

// TestMaxQueueRecordBytesIsExact: the largest record the queue can write is
// exactly maxQueueRecordBytes: a maximum-size firmware registration, the
// longer registration type, with the largest queue_seq and enqueued_at_ms. No
// runtime registration or evidence record is larger.
func TestMaxQueueRecordBytesIsExact(t *testing.T) {
	payload := bytes.Repeat([]byte("x"), maxArtifactBytes)
	for _, kind := range []ArtifactType{ArtifactFirmwareAnchorRegistration, ArtifactAnchorRegistration, ArtifactDeliveryEnvelope, ArtifactCheckpoint} {
		encoded, err := json.Marshal(queueRecord{
			V: queueRecordVersion, ID: artifactID(kind, payload), Type: kind,
			QueueSeq: math.MaxInt64, EnqueuedAtMS: math.MaxInt64, Payload: payload,
		})
		if err != nil {
			t.Fatal(err)
		}
		n := int64(len(encoded))
		switch kind {
		case ArtifactFirmwareAnchorRegistration:
			if n != maxQueueRecordBytes {
				t.Fatalf("maximum registration record is %d bytes, bound %d", n, maxQueueRecordBytes)
			}
		case ArtifactAnchorRegistration:
			if n >= maxQueueRecordBytes || n <= maxEvidenceRecordBytes {
				t.Fatalf("runtime registration record is %d bytes, outside (%d, %d)", n, maxEvidenceRecordBytes, maxQueueRecordBytes)
			}
		case ArtifactDeliveryEnvelope:
			if n != maxEvidenceRecordBytes {
				t.Fatalf("maximum envelope record is %d bytes, bound %d", n, maxEvidenceRecordBytes)
			}
		default:
			if n > maxEvidenceRecordBytes {
				t.Fatalf("%s record is %d bytes, above the evidence bound %d", kind, n, maxEvidenceRecordBytes)
			}
		}
	}
	// One maximum registration record plus one maximum evidence record
	// (evidence-transport/v2, gateway-config/v2), each measured above.
	if MinDeviceShareBytes != maxQueueRecordBytes+maxEvidenceRecordBytes {
		t.Fatalf("the least byte share %d is not one registration plus one evidence record", MinDeviceShareBytes)
	}
	if MinDeviceShareBytes != 2796613 {
		t.Fatalf("the least byte share is %d; docs/OPERATIONS.md and gateway.yaml.example state 2,796,613 and must change with it", MinDeviceShareBytes)
	}
}

func TestAdmissionRefusesAnArtifactOverTheTransportMaximum(t *testing.T) {
	q := openTestQueue(t, 10, 4*maxQueueRecordBytes)
	signer, err := custody.NewSigner("published-test-custody-secret-with-enough-entropy-0123456789")
	if err != nil {
		t.Fatal(err)
	}
	courier, err := NewCourier(q, signer)
	if err != nil {
		t.Fatal(err)
	}
	prefix := `{"v":1,"anchor_epoch_id":"sha256:7f1b65b8b24f69807441d80c8901207cf22657a9630b12901418a99efbd36f0a","device_id":"site-a-edge-01","local_seq":1,"pad":"`
	exact := []byte(prefix + strings.Repeat("x", maxArtifactBytes-len(prefix)-2) + `"}`)
	if len(exact) != maxArtifactBytes {
		t.Fatalf("fixture is %d bytes", len(exact))
	}
	over := append(append([]byte(nil), exact[:len(exact)-2]...), []byte(`x"}`)...)
	admission, err := courier.Admit(ArtifactDeliveryEnvelope, over)
	if err == nil || admission.Custody != nil || q.Len() != 0 {
		t.Fatalf("over-size admission = %#v, %v; queued %d", admission, err, q.Len())
	}
	if admission, err := courier.Admit(ArtifactDeliveryEnvelope, exact); err != nil || admission.Custody == nil {
		t.Fatalf("maximum-size admission = %v", err)
	}
}

// TestGatewayWideQueueOpensPerDevice is the migration: a queue and hold
// written while order and capacity were gateway-wide open unchanged, the
// old hold becomes its device's hold, and the other device delivers.
func TestGatewayWideQueueOpensPerDevice(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queue")
	old := openTestQueueAt(t, dir, 100, 1<<24) // no Devices: one gateway-wide share
	for i := 1; i <= 5; i++ {
		if _, err := old.Enqueue(ArtifactCheckpoint, deviceCheckpoint("dev-a", i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := old.Enqueue(ArtifactCheckpoint, deviceCheckpoint("dev-b", 1)); err != nil {
		t.Fatal(err)
	}
	head, _ := old.Peek()
	if err := old.Hold(HoldRecord{
		QueueRecord: head.ID, ArtifactDigest: payloadDigest(head.Payload), ArtifactType: head.Type,
		RefusalStatus: http.StatusConflict, Reason: "conflict", FirstHeldAtMS: 1787000000000,
	}); err != nil {
		t.Fatal(err)
	}

	// Reopened with per-device shares of 3 items: dev-a already holds 5.
	q, err := OpenDurableQueue(QueueOptions{
		Directory: dir, MaxItems: 6, MaxBytes: 2 * maxQueueRecordBytes * 3, Devices: []string{"dev-a", "dev-b"}, ReserveDeviceShares: true,
	})
	if err != nil {
		t.Fatalf("a gateway-wide queue over a device's share refused to open: %v", err)
	}
	var full *QueueFullError
	if _, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("dev-a", 6)); !errors.As(err, &full) {
		t.Fatalf("dev-a over its share admitted: %v", err)
	}
	authority := newDeviceAuthority()
	worker := deviceWorker(t, q, authority, nil, 10*time.Millisecond)
	if e, ok := laneState(worker, "dev-a"); !ok || e.State != DeviceHeld || e.Held.FirstHeldAt.UnixMilli() != 1787000000000 {
		t.Fatalf("the gateway-wide hold did not become dev-a's: %#v", e)
	}
	startWorker(t, worker)
	waitFor(t, "dev-b delivered", func() bool { return q.LenDevice("dev-b") == 0 })
	time.Sleep(20 * time.Millisecond)
	if authority.count("dev-a") != 0 || q.LenDevice("dev-a") != 5 {
		t.Fatalf("dev-a attempts %d, queued %d", authority.count("dev-a"), q.LenDevice("dev-a"))
	}
}

func TestRestartNeverRestoresAnEarlierBackoff(t *testing.T) {
	q := openTestQueue(t, 10, 1<<20)
	if _, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("dev-a", 1)); err != nil {
		t.Fatal(err)
	}
	worker := deviceWorker(t, q, newDeviceAuthority(), nil, time.Second)
	lane := worker.lane(LaneKey{Device: "dev-a", Lane: LaneEvidence})
	head, _, ok := lane.head()
	if !ok {
		t.Fatal("no head")
	}
	lane.attempted = head
	// A deadline on a whole millisecond is kept exactly by any encoding, so
	// one back-off proves nothing; across many, one falls between. Each is a
	// first back-off, well inside the restore's bound.
	for range 20 {
		lane.clearBackoff()
		lane.scheduleBackoff(head.ID, errChannelRefused)
		scheduled := worker.nextAttempt("dev-a")
		restored := deviceWorker(t, q, newDeviceAuthority(), nil, time.Second).nextAttempt("dev-a")
		if restored.Before(scheduled) {
			t.Fatalf("a restart brought the back-off forward by %s", scheduled.Sub(restored))
		}
	}
}

func TestATimerNeverSendsBeforeTheWallClockBackoff(t *testing.T) {
	q := openTestQueue(t, 10, 1<<20)
	if _, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("dev-a", 1)); err != nil {
		t.Fatal(err)
	}
	authority := newDeviceAuthority()
	authority.refuse("dev-a", &fakeRefusal{status: http.StatusServiceUnavailable, reason: "unavailable"})
	worker := deviceWorker(t, q, authority, nil, 300*time.Millisecond)
	startWorker(t, worker)
	waitFor(t, "the back-off", func() bool { return worker.nextAttempt("dev-a").After(time.Now()) })
	time.Sleep(50 * time.Millisecond)
	// A wall clock running slow against the timer: the deadline moves later
	// than the timer already armed for it.
	lane := worker.lane(LaneKey{Device: "dev-a", Lane: LaneEvidence})
	lane.mu.Lock()
	deadline := lane.notBefore.Add(400 * time.Millisecond)
	lane.notBefore = deadline
	lane.mu.Unlock()
	for time.Now().Before(deadline) {
		if authority.count("dev-a") != 1 {
			t.Fatalf("retried %s before the back-off", time.Until(deadline))
		}
		time.Sleep(time.Millisecond)
	}
	waitFor(t, "the retry after the back-off", func() bool { return authority.count("dev-a") == 2 })
}

// rateLimiter answers the first refusals requests with a 429 whose
// Retry-After is retryAfterS seconds, and accepts after that. It records when
// each request arrived, on both clocks.
type rateLimiter struct {
	mu          sync.Mutex
	refusals    int
	retryAfterS int
	arrived     []time.Time
}

func (a *rateLimiter) RoundTrip(req *http.Request) (*http.Response, error) {
	var body bytes.Buffer
	if _, err := body.ReadFrom(req.Body); err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.arrived = append(a.arrived, time.Now())
	refuse := len(a.arrived) <= a.refusals
	a.mu.Unlock()
	digest := payloadDigest(body.Bytes())
	if refuse {
		outcome := "pending"
		return vectorHTTPResponse(http.StatusTooManyRequests, "json", &outcome, "rate_limited", true, false,
			strconv.Itoa(a.retryAfterS), digest, nil, nil, nil), nil
	}
	outcome := "accepted"
	return vectorHTTPResponse(http.StatusOK, "json", &outcome, "", true, false, "", digest, nil, nil, nil), nil
}

func (a *rateLimiter) arrivals() []time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]time.Time(nil), a.arrived...)
}

// steppedClock is the system clock with a wall clock a test can step; its
// monotonic clock runs undisturbed.
type steppedClock struct {
	mu     sync.Mutex
	offset time.Duration
}

func (c *steppedClock) step(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.offset += d
}

func (c *steppedClock) clock() clock {
	origin := time.Now()
	return clock{
		wall: func() time.Time {
			c.mu.Lock()
			defer c.mu.Unlock()
			return time.Now().Round(0).Add(c.offset)
		},
		mono: func() time.Duration { return time.Since(origin) },
	}
}

// manualClock moves, wall and monotonic together, only when the test advances
// it. A back-off measured on it cannot elapse while a slow machine stops,
// reopens or restarts a worker, so an attempt the test sees before advancing
// it past the deadline is early, however long the machine took.
type manualClock struct {
	mu sync.Mutex
	at time.Duration
}

// manualEpoch is a whole millisecond, as a persisted deadline is.
var manualEpoch = time.UnixMilli(1_787_000_000_000)

func (c *manualClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at += d
}

func (c *manualClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return manualEpoch.Add(c.at)
}

func (c *manualClock) clock() clock {
	return clock{
		wall: c.now,
		mono: func() time.Duration {
			c.mu.Lock()
			defer c.mu.Unlock()
			return c.at
		},
	}
}

// boundedWorker backs off from 100ms to a 200ms bound, well under a
// Retry-After of a second or more.
func boundedWorker(t *testing.T, q *DurableQueue, authority http.RoundTripper, clocks ...*steppedClock) *DeliveryWorker {
	t.Helper()
	channel, err := NewHTTPChannel(HTTPChannelOptions{
		Endpoint: fakeAuthorityURL, ClientID: "site-a-gateway",
		Secret: "evidence-ingest-secret-with-at-least-32-bytes", HTTPClient: &http.Client{Transport: authority},
	})
	if err != nil {
		t.Fatal(err)
	}
	opts := DeliveryWorkerOptions{
		RetryInterval: 100 * time.Millisecond, MaxBackoff: 200 * time.Millisecond,
		BlockedReminderInterval: time.Hour, Logger: slog.New(slog.DiscardHandler),
	}
	for _, c := range clocks {
		opts.clock = c.clock()
	}
	worker, err := NewDeliveryWorker(q, channel, &fakeAuthoritySink{}, opts)
	if err != nil {
		t.Fatal(err)
	}
	return worker
}

// awaitRetry hands the device off throughout the wait and returns when the
// retry arrived. A wait that ends without one fails.
func awaitRetry(t *testing.T, worker *DeliveryWorker, authority *rateLimiter, within time.Duration) time.Time {
	t.Helper()
	give := time.Now().Add(within)
	for len(authority.arrivals()) < 2 && time.Now().Before(give) {
		worker.NotifyDevice("dev-a")
		time.Sleep(5 * time.Millisecond)
	}
	arrived := authority.arrivals()
	if len(arrived) != 2 {
		t.Fatalf("%d attempts, want the refused one and its retry", len(arrived))
	}
	return arrived[1]
}

// refusedBackoff starts a worker that is refused once with a Retry-After of
// retryAfterS seconds, and returns once the back-off is persisted.
func refusedBackoff(t *testing.T, q *DurableQueue, retryAfterS int, clocks ...*steppedClock) (*DeliveryWorker, *runningWorker, *rateLimiter, BackoffRecord) {
	t.Helper()
	entry, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("dev-a", 1))
	if err != nil {
		t.Fatal(err)
	}
	authority := &rateLimiter{refusals: 1, retryAfterS: retryAfterS}
	worker := boundedWorker(t, q, authority, clocks...)
	running := startWorker(t, worker)
	waitFor(t, "the back-off", func() bool { _, ok := q.BackoffFor(entry.ID); return ok })
	record, _ := q.BackoffFor(entry.ID)
	if record.V != 2 || record.RetryAfterMS == nil || *record.RetryAfterMS != int64(retryAfterS)*1000 {
		t.Fatalf("persisted back-off = %#v", record)
	}
	return worker, running, authority, record
}

func TestRetryAfterBeyondTheBoundIsWaitedInFull(t *testing.T) {
	worker, _, authority, record := refusedBackoff(t, openTestQueue(t, 10, 1<<20), 1)
	refused := authority.arrivals()[0]
	notBefore := time.UnixMilli(record.NotBeforeMS)
	if notBefore.Before(refused.Round(0).Add(time.Second)) {
		t.Fatalf("persisted %s, refused at %s", notBefore, refused)
	}
	retried := awaitRetry(t, worker, authority, 3*time.Second)
	if retried.Round(0).Before(notBefore) || retried.Sub(refused) < time.Second {
		t.Fatalf("retried %s after the refusal, before the Retry-After", retried.Sub(refused))
	}
}

func TestRetryAfterBeyondTheBoundSurvivesARestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queue")
	_, running, authority, record := refusedBackoff(t, openTestQueueAt(t, dir, 100, 1<<24), 1)
	running.stop()
	notBefore := time.UnixMilli(record.NotBeforeMS)

	next := boundedWorker(t, openTestQueueAt(t, dir, 100, 1<<24), authority)
	if restored := next.nextAttempt("dev-a"); !restored.Equal(notBefore) {
		t.Fatalf("restored deadline %s, persisted %s", restored.Format(time.RFC3339Nano), notBefore.Format(time.RFC3339Nano))
	}
	startWorker(t, next)
	if retried := awaitRetry(t, next, authority, 3*time.Second); retried.Round(0).Before(notBefore) {
		t.Fatalf("retried %s before the Retry-After", notBefore.Sub(retried.Round(0)))
	}
}

func TestAForwardWallClockNeverShortensARetryAfter(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(map[bool]string{false: "in one process", true: "across a restart"}[restart], func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "queue")
			wall := &steppedClock{}
			worker, running, authority, _ := refusedBackoff(t, openTestQueueAt(t, dir, 100, 1<<24), 2, wall)
			if restart {
				running.stop()
				worker = boundedWorker(t, openTestQueueAt(t, dir, 100, 1<<24), authority, wall)
				startWorker(t, worker)
			}
			// The wall clock steps most of the Retry-After forward; the
			// monotonic clock still holds the whole of it.
			wall.step(1800 * time.Millisecond)
			refused := authority.arrivals()[0]
			if retried := awaitRetry(t, worker, authority, 4*time.Second); retried.Sub(refused) < 2*time.Second {
				t.Fatalf("retried %s after a Retry-After of 2s", retried.Sub(refused))
			}
		})
	}
}

func TestABackwardsWallClockIsBoundedByTheRetryAfter(t *testing.T) {
	wall := &steppedClock{}
	worker, _, authority, _ := refusedBackoff(t, openTestQueue(t, 10, 1<<20), 1, wall)
	// An hour backwards stretches the wall-clock deadline by an hour; the wait
	// is bounded by the longest the back-off could have been, the Retry-After.
	wall.step(-time.Hour)
	refused := authority.arrivals()[0]
	retried := awaitRetry(t, worker, authority, 4*time.Second)
	if waited := retried.Sub(refused); waited < time.Second || waited > 3*time.Second {
		t.Fatalf("retried %s after a Retry-After of 1s", waited)
	}
}

func TestABackwardsClockNeverShortensARetryAfter(t *testing.T) {
	const far = time.Hour
	for _, tc := range []struct {
		name       string
		retryAfter time.Duration
		bound      time.Duration
	}{
		{"with a Retry-After beyond the bound", 1500 * time.Millisecond, 1500 * time.Millisecond},
		{"without one", 0, 200 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A clamp is the clock's reading when it was taken, plus the
			// bound, rounded up to the millisecond; that reading lies in
			// [from, to], so the clamp is measured against the readings that
			// bracket it, never a later one the machine's load moved.
			within := func(got, from, to time.Time) bool {
				return !got.Before(from.Add(tc.bound)) && !got.After(to.Add(tc.bound+time.Millisecond))
			}
			// A deadline an hour away is one a clock that moved backwards
			// produced: restored, it is clamped to the longest wait the
			// back-off could have.
			q := openTestQueue(t, 10, 1<<20)
			entry, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("dev-a", 1))
			if err != nil {
				t.Fatal(err)
			}
			record := BackoffRecord{QueueRecord: entry.ID, NotBeforeMS: time.Now().Add(far).UnixMilli(), Attempts: 1}
			if tc.retryAfter > 0 {
				ms := tc.retryAfter.Milliseconds()
				record.RetryAfterMS = &ms
			}
			if err := q.SetBackoff(record); err != nil {
				t.Fatal(err)
			}
			from := time.Now().Round(0)
			worker := boundedWorker(t, q, &rateLimiter{})
			to := time.Now().Round(0)
			if got := worker.nextAttempt("dev-a"); !within(got, from, to) {
				t.Fatalf("restored deadline %s after a reading in [%s, %s], want %s", got.Sub(from), from, to, tc.bound)
			}
			// And in this process, where every timer and handoff asks.
			lane := worker.lane(LaneKey{Device: "dev-a", Lane: LaneEvidence})
			lane.mu.Lock()
			lane.notBefore, lane.retryAfter = time.Now().Round(0).Add(far), tc.retryAfter
			lane.mu.Unlock()
			// The wait is taken from the clamp's own reading: the bound,
			// and at most the millisecond the clamp rounds up.
			from = time.Now().Round(0)
			wait := lane.untilDue()
			to = time.Now().Round(0)
			if wait > tc.bound+time.Millisecond || wait < tc.bound {
				t.Fatalf("waits %s, want %s", wait, tc.bound)
			}
			if got := worker.nextAttempt("dev-a"); !within(got, from, to) {
				t.Fatalf("deadline %s after a reading in [%s, %s], want %s", got.Sub(from), from, to, tc.bound)
			}
		})
	}
}

// clampWorker backs off from 250ms to a 2s bound, reading the given clock.
func clampWorker(t *testing.T, q *DurableQueue, wall *steppedClock) *DeliveryWorker {
	t.Helper()
	worker, err := NewDeliveryWorker(q, &fakeEvidenceChannel{}, nil, DeliveryWorkerOptions{
		RetryInterval: 250 * time.Millisecond, MaxBackoff: 2 * time.Second, BlockedReminderInterval: time.Hour,
		Logger: slog.New(slog.DiscardHandler), clock: wall.clock(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return worker
}

// clampCases are an ordinary back-off, bounded by the back-off bound, and an
// active Retry-After beyond it, bounded by the Retry-After.
var clampCases = []struct {
	name       string
	retryAfter time.Duration
	bound      time.Duration
}{
	{"an ordinary back-off", 0, 2 * time.Second},
	{"an active Retry-After", 3 * time.Second, 3 * time.Second},
}

// clampRecord persists a back-off for a fresh artifact, due in the given time
// on the wall clock, with three attempts and the case's floor.
func clampRecord(t *testing.T, q *DurableQueue, wall *steppedClock, in, retryAfter time.Duration) BackoffRecord {
	t.Helper()
	entry, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("dev-a", 1))
	if err != nil {
		t.Fatal(err)
	}
	record := BackoffRecord{QueueRecord: entry.ID, NotBeforeMS: wall.clock().wall().Add(in).UnixMilli(), Attempts: 3}
	if retryAfter > 0 {
		ms := retryAfter.Milliseconds()
		record.RetryAfterMS = &ms
	}
	if err := q.SetBackoff(record); err != nil {
		t.Fatal(err)
	}
	record, _ = q.BackoffFor(entry.ID)
	return record
}

// clampByPath clamps a back-off after the wall clock moved an hour
// backwards, either as it is restored or as this process asks, and returns
// the clamped deadline and the worker that holds it, with the readings of the
// worker's own clock that bracket the moment it was clamped: the clamp is that
// moment plus the bound, and the moment lies in [from, to], so the test
// measures the clamp against the clock under test, never against a later read.
func clampByPath(t *testing.T, q *DurableQueue, wall *steppedClock, path string, retryAfter time.Duration) (_ *DeliveryWorker, clamp time.Time, _ BackoffRecord, from, to time.Time) {
	t.Helper()
	var worker *DeliveryWorker
	var record BackoffRecord
	switch path {
	case "restored":
		record = clampRecord(t, q, wall, time.Hour, retryAfter)
		from = wall.clock().wall()
		worker = clampWorker(t, q, wall)
	case "in process":
		record = clampRecord(t, q, wall, time.Second, retryAfter)
		worker = clampWorker(t, q, wall)
		wall.step(-time.Hour)
		from = wall.clock().wall()
		worker.lane(LaneKey{Device: "dev-a", Lane: LaneEvidence}).untilDue()
	}
	clamp = worker.nextAttempt("dev-a")
	return worker, clamp, record, from, wall.clock().wall()
}

func TestABackwardsClampSurvivesARestart(t *testing.T) {
	for _, tc := range clampCases {
		for _, path := range []string{"restored", "in process"} {
			t.Run(tc.name+", "+path, func(t *testing.T) {
				dir := filepath.Join(t.TempDir(), "queue")
				q := openTestQueueAt(t, dir, 10, 1<<20)
				wall := &steppedClock{}
				_, clamp, original, from, to := clampByPath(t, q, wall, path, tc.retryAfter)
				// Exact: the clamp is the clock's reading when it was clamped,
				// rounded up to the millisecond, plus the bound, whatever the
				// machine's load made of the time between.
				if clamp.Before(from.Add(tc.bound)) || clamp.After(to.Add(tc.bound+time.Millisecond)) {
					t.Fatalf("clamped to %s, want %s after a reading in [%s, %s]", clamp, tc.bound, from, to)
				}
				// The clamp is durable, with the attempts, floor and version
				// of the record it replaced.
				persisted, _ := q.BackoffFor(original.QueueRecord)
				if persisted.NotBeforeMS != clamp.UnixMilli() || persisted.Attempts != 3 || persisted.V != original.V ||
					(persisted.RetryAfterMS == nil) != (original.RetryAfterMS == nil) ||
					(persisted.RetryAfterMS != nil && *persisted.RetryAfterMS != *original.RetryAfterMS) {
					t.Fatalf("persisted %#v after clamping %#v to %d", persisted, original, clamp.UnixMilli())
				}
				// A restart before it expires restores this clamp, not a
				// fresh bound from the deadline it replaced.
				time.Sleep(300 * time.Millisecond)
				next := clampWorker(t, openTestQueueAt(t, dir, 10, 1<<20), wall)
				if restored := next.nextAttempt("dev-a"); !restored.Equal(clamp) {
					t.Fatalf("restored %s after the restart, clamped to %s", restored.Sub(clamp), clamp)
				}
			})
		}
	}
}

func TestAClampThatCannotBePersistedStaysInForce(t *testing.T) {
	for _, tc := range clampCases {
		for _, path := range []string{"restored", "in process"} {
			t.Run(tc.name+", "+path, func(t *testing.T) {
				dir := filepath.Join(t.TempDir(), "queue")
				recorder := faults.NewRecorder()
				q, err := OpenDurableQueue(QueueOptions{
					Directory: dir, MaxItems: 10, MaxBytes: 1 << 20, Faults: recorder, FaultSource: "queue",
				})
				if err != nil {
					t.Fatal(err)
				}
				wall := &steppedClock{}
				far := time.Hour
				if path == "in process" {
					far = time.Second
				}
				original := clampRecord(t, q, wall, far, tc.retryAfter)
				unwritable(t, dir)
				// The clamp is measured between the readings of the clock
				// under test that bracket it, as clampByPath measures it.
				from := wall.clock().wall()
				worker := clampWorker(t, q, wall)
				if path == "in process" {
					wall.step(-time.Hour)
					from = wall.clock().wall()
					worker.lane(LaneKey{Device: "dev-a", Lane: LaneEvidence}).untilDue()
				}
				to := wall.clock().wall()
				if clamp := worker.nextAttempt("dev-a"); clamp.Before(from.Add(tc.bound)) || clamp.After(to.Add(tc.bound+time.Millisecond)) {
					t.Fatalf("clamped %s after a reading in [%s, %s], want the %s clamp in this process", clamp.Sub(from), from, to, tc.bound)
				}
				if persisted, _ := q.BackoffFor(original.QueueRecord); persisted.NotBeforeMS != original.NotBeforeMS {
					t.Fatalf("persisted %#v although the write was made to fail", persisted)
				}
				if active := recorder.Active(); !slices.Contains(active, faults.StoreUnavailable) {
					t.Fatalf("faults %v, want %s", active, faults.StoreUnavailable)
				}
			})
		}
	}
}

func TestBackoffRecordVersions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queue")
	q := openTestQueueAt(t, dir, 10, 1<<20)
	entry, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("dev-a", 1))
	if err != nil {
		t.Fatal(err)
	}
	notBefore := time.Now().Add(time.Minute).UnixMilli()
	read := func() map[string]any {
		raw, err := os.ReadFile(filepath.Join(dir, backoffFilePrefix+entry.ID))
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]any
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		return fields
	}
	// Without a Retry-After the record is the version an older gateway reads.
	if err := q.SetBackoff(BackoffRecord{QueueRecord: entry.ID, NotBeforeMS: notBefore, Attempts: 1}); err != nil {
		t.Fatal(err)
	}
	if fields := read(); fields["v"] != float64(1) || fields["retry_after_ms"] != nil {
		t.Fatalf("written without a Retry-After: %v", fields)
	}
	// With one it is version 2, and only version 2 carries it.
	ms := int64(90_000)
	if err := q.SetBackoff(BackoffRecord{QueueRecord: entry.ID, NotBeforeMS: notBefore, Attempts: 1, RetryAfterMS: &ms}); err != nil {
		t.Fatal(err)
	}
	if fields := read(); fields["v"] != float64(2) || fields["retry_after_ms"] != float64(90_000) {
		t.Fatalf("written with a Retry-After: %v", fields)
	}
	for name, body := range map[string]string{
		"version 1": `{"v":1,"queue_record":"%s","not_before_ms":%d,"attempts":1}`,
		"version 2": `{"v":2,"queue_record":"%s","not_before_ms":%d,"attempts":1,"retry_after_ms":90000}`,
	} {
		t.Run(name, func(t *testing.T) {
			raw := fmt.Sprintf(body, entry.ID, notBefore)
			if err := os.WriteFile(filepath.Join(dir, backoffFilePrefix+entry.ID), []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			reopened, err := OpenDurableQueue(QueueOptions{Directory: dir, MaxItems: 10, MaxBytes: 1 << 20})
			if err != nil {
				t.Fatal(err)
			}
			record, ok := reopened.BackoffFor(entry.ID)
			wantFloor := name == "version 2"
			if !ok || record.NotBeforeMS != notBefore || (record.RetryAfterMS != nil) != wantFloor {
				t.Fatalf("read %#v", record)
			}
			// A version 1 record restores no floor, so its wait is bounded
			// by the back-off bound; version 2 restores its Retry-After.
			lane := boundedWorker(t, reopened, &rateLimiter{}).lane(LaneKey{Device: "dev-a", Lane: LaneEvidence})
			lane.mu.Lock()
			floor := lane.retryAfter
			lane.mu.Unlock()
			if (floor == 90*time.Second) != wantFloor {
				t.Fatalf("restored floor %s", floor)
			}
		})
	}
}

// TestARestoredBackoffNeverOutranksARestoredHold restarts a gateway holding one
// device's lane on a 507 while another device's lane backs off on a 503
// retention_capacity_unavailable: the hold's recorded event still names the
// gateway's last failure, since the restored back-off observed none.
func TestARestoredBackoffNeverOutranksARestoredHold(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queue")
	q := openTestQueueAt(t, dir, 100, 1<<24)
	authority := newDeviceAuthority()
	authority.refuse("dev-a", &fakeRefusal{status: http.StatusInsufficientStorage, reason: "retention_capacity_exhausted"})
	authority.refuse("dev-b", &fakeRefusal{status: http.StatusServiceUnavailable, reason: "retention_capacity_unavailable"})
	if _, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("dev-a", 1)); err != nil {
		t.Fatal(err)
	}
	b, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("dev-b", 1))
	if err != nil {
		t.Fatal(err)
	}
	clk := &manualClock{}
	worker := deviceWorker(t, q, authority, nil, time.Second, clk)
	running := startWorker(t, worker)
	waitFor(t, "the hold and the back-off", func() bool {
		_, backingOff := q.BackoffFor(b.ID)
		a, held := laneState(worker, "dev-a")
		return backingOff && held && a.State == DeviceHeld
	})
	running.stop()

	next := deviceWorker(t, openTestQueueAt(t, dir, 100, 1<<24), authority, nil, time.Second, clk)
	status := next.Status()
	if status.LastError != "channel_capacity_exhausted" {
		t.Fatalf("restored gateway reported %q, want channel_capacity_exhausted", status.LastError)
	}
	if e, ok := laneState(next, "dev-b"); !ok || e.State != DeviceBackingOff {
		t.Fatalf("restart forgot dev-b's back-off: %#v", e)
	}
}

func TestBackoffSurvivesARestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queue")
	q := openTestQueueAt(t, dir, 100, 1<<24)
	authority := newDeviceAuthority()
	authority.refuse("dev-a", &fakeRefusal{status: http.StatusServiceUnavailable, reason: "unavailable"})
	entry, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("dev-a", 1))
	if err != nil {
		t.Fatal(err)
	}
	// Both processes read one clock that moves only when the test advances
	// it, so stopping, reopening and restarting take no time on it.
	clk := &manualClock{}
	worker := deviceWorker(t, q, authority, nil, time.Second, clk)
	running := startWorker(t, worker)
	waitFor(t, "the back-off", func() bool { _, ok := q.BackoffFor(entry.ID); return ok })
	running.stop()
	record, _ := q.BackoffFor(entry.ID)
	notBefore := time.UnixMilli(record.NotBeforeMS)
	if record.Attempts != 1 || !notBefore.After(clk.now()) {
		t.Fatalf("persisted back-off = %#v", record)
	}

	reopened := openTestQueueAt(t, dir, 100, 1<<24)
	next := deviceWorker(t, reopened, authority, nil, time.Second, clk)
	if e, ok := laneState(next, "dev-a"); !ok || e.State != DeviceBackingOff {
		t.Fatalf("restart forgot the back-off: %#v", e)
	}
	// The record keeps when, not why or when it failed: until an attempt the
	// lane is backing off and degrades the gateway, but names no failure.
	if status := next.Status(); status.LastError != "" || !status.LastFailureAt.IsZero() || !status.Degraded {
		t.Fatalf("restored back-off reported %q at %v, degraded %v; want no observed failure, degraded",
			status.LastError, status.LastFailureAt, status.Degraded)
	}
	startWorker(t, next)
	next.NotifyDevice("dev-a")
	// The clock has not moved, so any attempt is the restart resending early.
	time.Sleep(100 * time.Millisecond)
	if authority.count("dev-a") != 1 {
		t.Fatalf("restart resent before the back-off elapsed: %d attempts", authority.count("dev-a"))
	}
	// A millisecond short of the persisted deadline still forbids it.
	clk.advance(notBefore.Sub(clk.now()) - time.Millisecond)
	next.NotifyDevice("dev-a")
	time.Sleep(50 * time.Millisecond)
	if authority.count("dev-a") != 1 {
		t.Fatalf("restart resent a millisecond before the back-off elapsed: %d attempts", authority.count("dev-a"))
	}
	// At the deadline the restored back-off's own timer retries it, with no
	// handoff to prompt it.
	authority.refuse("dev-a", nil)
	clk.advance(time.Millisecond)
	waitFor(t, "the timer's retry at the persisted deadline", func() bool { return reopened.Len() == 0 })
	if _, err := os.Stat(filepath.Join(dir, backoffFilePrefix+entry.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("retirement left the back-off record: %v", err)
	}
}

// TestARestoredBackoffKeepsItsAttemptCount refuses the restored head again
// after a restart: its back-off grows from the persisted attempts, never from
// the base.
func TestARestoredBackoffKeepsItsAttemptCount(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queue")
	q := openTestQueueAt(t, dir, 100, 1<<24)
	authority := newDeviceAuthority()
	authority.refuse("dev-a", &fakeRefusal{status: http.StatusServiceUnavailable, reason: "unavailable"})
	entry, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("dev-a", 1))
	if err != nil {
		t.Fatal(err)
	}
	clk := &manualClock{}
	running := startWorker(t, deviceWorker(t, q, authority, nil, time.Second, clk))
	waitFor(t, "the back-off", func() bool { _, ok := q.BackoffFor(entry.ID); return ok })
	running.stop()
	record, _ := q.BackoffFor(entry.ID)
	if record.Attempts != 1 {
		t.Fatalf("persisted back-off = %#v, want one attempt", record)
	}

	reopened := openTestQueueAt(t, dir, 100, 1<<24)
	startWorker(t, deviceWorker(t, reopened, authority, nil, time.Second, clk))
	clk.advance(time.UnixMilli(record.NotBeforeMS).Sub(clk.now()))
	waitFor(t, "the restored head refused again", func() bool { return authority.count("dev-a") == 2 })
	waitFor(t, "the second back-off persisted", func() bool {
		next, ok := reopened.BackoffFor(entry.ID)
		return ok && next.NotBeforeMS > record.NotBeforeMS
	})
	if next, _ := reopened.BackoffFor(entry.ID); next.Attempts != 2 {
		t.Fatalf("restored back-off persisted %d attempts after its retry, want 2: it restarted from the base", next.Attempts)
	}
}

func TestInvalidBackoffRefusesTheQueue(t *testing.T) {
	for name, body := range map[string]string{
		"corrupt":              "{",
		"zero attempts":        `{"v":1,"queue_record":"%s","not_before_ms":1,"attempts":0}`,
		"unknown version":      `{"v":3,"queue_record":"%s","not_before_ms":1,"attempts":1}`,
		"v1 with a floor":      `{"v":1,"queue_record":"%s","not_before_ms":1,"attempts":1,"retry_after_ms":1000}`,
		"v2 without one":       `{"v":2,"queue_record":"%s","not_before_ms":1,"attempts":1}`,
		"zero floor":           `{"v":2,"queue_record":"%s","not_before_ms":1,"attempts":1,"retry_after_ms":0}`,
		"unknown field":        `{"v":1,"queue_record":"%s","not_before_ms":1,"attempts":1,"x":1}`,
		"names another":        `{"v":1,"queue_record":"` + strings.Repeat("0", 64) + `","not_before_ms":1,"attempts":1}`,
		"negative before":      `{"v":1,"queue_record":"%s","not_before_ms":-1,"attempts":1}`,
		"negative retry-after": `{"v":2,"queue_record":"%s","not_before_ms":1,"attempts":1,"retry_after_ms":-1}`,
		"retry-after unparsed": `{"v":2,"queue_record":"%s","not_before_ms":1,"attempts":1,"retry_after_ms":2147483648000}`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "queue")
			q := openTestQueueAt(t, dir, 10, 1<<20)
			entry, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("dev-a", 1))
			if err != nil {
				t.Fatal(err)
			}
			raw := strings.ReplaceAll(body, "%s", entry.ID)
			if err := os.WriteFile(filepath.Join(dir, backoffFilePrefix+entry.ID), []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := OpenDurableQueue(QueueOptions{Directory: dir, MaxItems: 10, MaxBytes: 1 << 20}); err == nil ||
				!strings.Contains(err.Error(), entry.ID) {
				t.Fatalf("open = %v", err)
			}
		})
	}
}

// TestEveryBackoffWaitsAtLeastTheDeliveryInterval: the worker raises a base or
// bound below the delivery interval to meet bound >= base >= interval, and a
// Retry-After is an additional floor.
func TestEveryBackoffWaitsAtLeastTheDeliveryInterval(t *testing.T) {
	q := openTestQueue(t, 10, 1<<20)
	w, err := NewDeliveryWorker(q, &fakeEvidenceChannel{}, nil, DeliveryWorkerOptions{
		RetryInterval: 50 * time.Millisecond, BackoffBase: 10 * time.Millisecond, MaxBackoff: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if w.backoffBase != 50*time.Millisecond || w.maxBackoff != 50*time.Millisecond {
		t.Fatalf("base %v bound %v, want both raised to the 50ms interval", w.backoffBase, w.maxBackoff)
	}
	for attempts := 1; attempts <= 5; attempts++ {
		if got := w.backoffDelay(attempts, 0); got < 50*time.Millisecond {
			t.Fatalf("attempt %d waits %v, under the delivery interval", attempts, got)
		}
	}
	w = &DeliveryWorker{retry: 50 * time.Millisecond, backoffBase: 10 * time.Millisecond, maxBackoff: 20 * time.Millisecond}
	if got := w.backoffDelay(1, 0); got != 50*time.Millisecond {
		t.Fatalf("an unnormalised base still waits %v, want the 50ms interval", got)
	}
	if got := w.backoffDelay(1, time.Second); got != time.Second {
		t.Fatalf("Retry-After floor = %v", got)
	}
}

func TestUnrecognisedOutcomesBackOffExponentiallyAndBounded(t *testing.T) {
	w := &DeliveryWorker{retry: 10 * time.Millisecond, backoffBase: 10 * time.Millisecond, maxBackoff: 70 * time.Millisecond}
	want := []time.Duration{10, 20, 40, 70, 70, 70}
	for i, d := range want {
		if got := w.backoffDelay(i+1, 0); got != d*time.Millisecond {
			t.Fatalf("attempt %d: %v, want %v", i+1, got, d*time.Millisecond)
		}
	}
	if got := w.backoffDelay(1, time.Second); got != time.Second {
		t.Fatalf("Retry-After floor ignored: %v", got)
	}
	if got := w.backoffDelay(maxBackoffAttempts, 0); got != 70*time.Millisecond {
		t.Fatalf("unbounded back-off: %v", got)
	}

	// Through the worker: a 413 is attempted at growing intervals, never
	// retired, never held.
	q := openTestQueue(t, 10, 1<<20)
	if _, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("dev-a", 1)); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var at []time.Time
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		mu.Lock()
		at = append(at, time.Now())
		mu.Unlock()
		return vectorHTTPResponse(http.StatusRequestEntityTooLarge, "text", nil, "", false, false, "", "", nil, nil, nil), nil
	})}
	channel, err := NewHTTPChannel(HTTPChannelOptions{
		Endpoint: fakeAuthorityURL, ClientID: "site-a-gateway",
		Secret: "evidence-ingest-secret-with-at-least-32-bytes", HTTPClient: client,
	})
	if err != nil {
		t.Fatal(err)
	}
	worker, err := NewDeliveryWorker(q, channel, &fakeAuthoritySink{}, DeliveryWorkerOptions{
		RetryInterval: 20 * time.Millisecond, MaxBackoff: 80 * time.Millisecond, Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	startWorker(t, worker)
	waitFor(t, "five attempts", func() bool { mu.Lock(); defer mu.Unlock(); return len(at) >= 5 })
	mu.Lock()
	gaps := []time.Duration{at[1].Sub(at[0]), at[2].Sub(at[1]), at[3].Sub(at[2]), at[4].Sub(at[3])}
	mu.Unlock()
	floors := []time.Duration{20, 40, 80, 80}
	for i, gap := range gaps {
		if gap < floors[i]*time.Millisecond {
			t.Fatalf("gap %d was %v, want at least %v", i, gap, floors[i]*time.Millisecond)
		}
	}
	if st := worker.Status(); st.Blocked || q.Len() != 1 || st.Devices[0].State != DeviceBackingOff {
		t.Fatalf("status = %#v", st)
	}
}

// TestNoLaneIsReportedWithoutItsFailure polls every lane, as Status reads it,
// while many lanes fail for the first time at once: a lane reported backing
// off or waiting for a handoff always carries the failure that put it there.
// The windows it guards are narrow, so it runs several rounds of many lanes.
func TestNoLaneIsReportedWithoutItsFailure(t *testing.T) {
	cases := map[string]struct {
		refusal *fakeRefusal
		state   string
	}{
		"backing_off":     {&fakeRefusal{status: http.StatusServiceUnavailable, reason: "unavailable"}, DeviceBackingOff},
		"waiting_handoff": {&fakeRefusal{status: http.StatusUnprocessableEntity, reason: "unknown_key"}, DeviceWaitingHandoff},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			for range 4 {
				noLaneWithoutItsFailure(t, tc.refusal, tc.state)
			}
		})
	}
	// A delivered head ends its lane's wait in the step that clears its
	// failure: no lane is left listed waiting with its failure cleared.
	t.Run("delivered", func(t *testing.T) {
		for range 4 {
			noWaitOutlivesItsDelivery(t)
		}
	})
}

// laneWithoutItsFailure returns a lane listed with no failure recorded, and
// how many lanes are listed in state.
func laneWithoutItsFailure(worker *DeliveryWorker, state string) (string, int) {
	worker.mu.Lock()
	lanes := slices.Collect(maps.Values(worker.lanes))
	worker.mu.Unlock()
	reached := 0
	for _, l := range lanes {
		l.mu.Lock()
		entry, lastError := l.laneStateLocked(1), l.lastError
		l.mu.Unlock()
		if entry.State != "" && lastError == "" {
			return l.device + " is reported " + entry.State + " with no failure recorded", reached
		}
		if entry.State == state {
			reached++
		}
	}
	return "", reached
}

func noWaitOutlivesItsDelivery(t *testing.T) {
	t.Helper()
	const devices, each = 50, 3
	q := openTestQueue(t, devices*each, 1<<24)
	authority := newDeviceAuthority()
	for d := range devices {
		device := fmt.Sprintf("dev-%02d", d)
		authority.refuse(device, &fakeRefusal{status: http.StatusUnprocessableEntity, reason: "unknown_key"})
		for n := range each {
			if _, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint(device, n+1)); err != nil {
				t.Fatal(err)
			}
		}
	}
	worker := deviceWorker(t, q, authority, nil, time.Hour)
	running := startWorker(t, worker)
	defer running.stop()
	waitFor(t, "every lane waiting for a handoff", func() bool {
		_, reached := laneWithoutItsFailure(worker, DeviceWaitingHandoff)
		return reached == devices
	})
	for d := range devices {
		device := fmt.Sprintf("dev-%02d", d)
		authority.refuse(device, nil)
		handOff(worker, device)
	}
	// Several readers poll at once: the window between a delivery's outcome
	// and the end of its lane's wait, if reopened, is short.
	deadline := time.Now().Add(eventBound)
	var found atomic.Value
	var readers sync.WaitGroup
	for range 8 {
		readers.Go(func() {
			for q.Len() > 0 && found.Load() == nil && time.Now().Before(deadline) {
				if bad, _ := laneWithoutItsFailure(worker, ""); bad != "" {
					found.Store(bad)
				}
			}
		})
	}
	readers.Wait()
	if bad := found.Load(); bad != nil {
		t.Fatal(bad)
	}
	if q.Len() > 0 {
		t.Fatalf("%d artifacts still queued at the deadline", q.Len())
	}
}

func noLaneWithoutItsFailure(t *testing.T, refusal *fakeRefusal, state string) {
	t.Helper()
	const devices = 50
	q := openTestQueue(t, 100, 1<<24)
	authority := newDeviceAuthority()
	for d := range devices {
		device := fmt.Sprintf("dev-%02d", d)
		authority.refuse(device, refusal)
		if _, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint(device, 1)); err != nil {
			t.Fatal(err)
		}
	}
	worker := deviceWorker(t, q, authority, nil, time.Hour)
	running := startWorker(t, worker)
	defer running.stop()
	deadline := time.Now().Add(eventBound)
	for {
		bad, reached := laneWithoutItsFailure(worker, state)
		if bad != "" {
			t.Fatal(bad)
		}
		if reached == devices {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d lanes %s at the deadline", reached, devices, state)
		}
	}
}
