// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"context"
	"errors"
	"fmt"
	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/evidence/faults"
	"github.com/ori-platform/ori-gateway/internal/evidence/refusal"
	"github.com/ori-platform/ori-gateway/internal/viewlock"
	"log/slog"
	"net/http"
	"sort"
	"sync"
	"time"
)

const (
	defaultMaxBackoff = 5 * time.Minute
	// maxBackoffAttempts bounds the persisted attempt count; the delay stops
	// growing long before it, at the maximum back-off.
	maxBackoffAttempts = 1 << 16
)

// DeliveryWorker drains the durable queue through the independent evidence
// channel. Each device has two delivery lanes, its anchor registrations and
// every other artifact it delivers, and order, retry state, back-off and holds
// are kept per device and lane (evidence-transport/v2, refusal policy): a hold
// or back-off in one lane never delays the device's other lane or another
// device. Within a lane, failure leaves the head intact and refusal.Policy
// decides whether it is held, retried on the device's next handoff, or backed
// off. A held head is never discarded and never re-sent by this process; a
// later process re-sends it only while no durable hold exists.
type DeliveryWorker struct {
	queue       *DurableQueue
	channel     EvidenceChannel
	sink        AuthoritySink
	retry       time.Duration
	backoffBase time.Duration
	maxBackoff  time.Duration
	reminder    time.Duration
	clock       clock
	log         *slog.Logger
	faults      *faults.Recorder

	mu      sync.Mutex
	lanes   map[LaneKey]*deliveryLane
	runCtx  context.Context
	running sync.WaitGroup
}

type DeliveryWorkerOptions struct {
	// RetryInterval is the delivery interval: the idle poll, and the least
	// any back-off waits.
	RetryInterval time.Duration
	// BackoffBase is the first back-off delay; it doubles per consecutive
	// back-off, up to MaxBackoff. evidence-transport/v2 requires
	// MaxBackoff >= BackoffBase >= RetryInterval; configuration refuses
	// anything else, and the worker raises a smaller value to meet it.
	BackoffBase time.Duration
	MaxBackoff  time.Duration
	// Faults is the active courier-fault state reported with Status. It is
	// shared with the queues and the admission path.
	Faults *faults.Recorder
	// BlockedReminderInterval is how often a held or stalled lane is logged
	// again while it stays so, making the state visible in the log without
	// site health.
	BlockedReminderInterval time.Duration
	Logger                  *slog.Logger
	// clock is the system clock unless a test moves one of its readings.
	clock clock
}

// clock reads the wall clock and a monotonic clock separately. A back-off is
// persisted on the wall clock, and held on both, so a wall clock that steps
// in either direction can never shorten it.
type clock struct {
	// wall is wall-clock time without a monotonic reading.
	wall func() time.Time
	// mono is monotonic time since an arbitrary origin.
	mono func() time.Duration
}

func systemClock() clock {
	origin := time.Now()
	return clock{
		wall: func() time.Time { return time.Now().Round(0) },
		mono: func() time.Duration { return time.Since(origin) },
	}
}

type channelRefusalError struct {
	retryAfter time.Duration
	// capacity is a 503 retention_capacity_unavailable.
	capacity bool
	// unavailable is any other 503: the channel is unavailable, which is
	// not a refusal of the artifact (gateway-evidence-carriage/v1,
	// last_error).
	unavailable bool
}

func (e *channelRefusalError) Error() string { return e.Unwrap().Error() }
func (e *channelRefusalError) Unwrap() error {
	switch {
	case e.capacity:
		return errRetentionCapacityUnavailable
	case e.unavailable:
		return errChannelUnavailable
	}
	return errChannelRefused
}

// heldFailure is what a hold at status records: a 507 is the authority's
// retention capacity, every other hold a permanent refusal.
func heldFailure(status int) error {
	if status == http.StatusInsufficientStorage {
		return errChannelCapacityExhausted
	}
	return errChannelPermanentRefusal
}

func NewDeliveryWorker(queue *DurableQueue, channel EvidenceChannel, sink AuthoritySink, opts DeliveryWorkerOptions) (*DeliveryWorker, error) {
	if queue == nil {
		return nil, fmt.Errorf("evidence: delivery worker requires a durable queue")
	}
	if channel == nil {
		return nil, fmt.Errorf("evidence: delivery worker requires an independent evidence channel")
	}
	retry := opts.RetryInterval
	if retry <= 0 {
		retry = defaultDeliveryRetry
	}
	base := max(opts.BackoffBase, retry)
	maxBackoff := opts.MaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = max(defaultMaxBackoff, base)
	}
	maxBackoff = max(maxBackoff, base)
	reminder := opts.BlockedReminderInterval
	if reminder <= 0 {
		reminder = defaultBlockedReminder
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	clk := opts.clock
	if clk.wall == nil || clk.mono == nil {
		clk = systemClock()
	}
	w := &DeliveryWorker{
		queue: queue, channel: channel, sink: sink, retry: retry, backoffBase: base, maxBackoff: maxBackoff,
		reminder: reminder, log: logger, lanes: make(map[LaneKey]*deliveryLane), faults: opts.Faults, clock: clk,
	}
	// Every lane with queued artifacts exists from the start, so a restored
	// hold or back-off is reported before the first attempt.
	for _, key := range queue.Lanes() {
		w.lane(key).restore()
	}
	return w, nil
}

// lane returns a device's lane, creating it, and starting it when the worker
// is already running.
func (w *DeliveryWorker) lane(key LaneKey) *deliveryLane {
	w.mu.Lock()
	defer w.mu.Unlock()
	if l, ok := w.lanes[key]; ok {
		return l
	}
	l := &deliveryLane{w: w, device: key.Device, lane: key.Lane, wake: make(chan struct{}, 1)}
	l.mu.Init(l.viewLocked)
	w.lanes[key] = l
	if w.runCtx != nil {
		w.startLocked(l)
	}
	return l
}

func (w *DeliveryWorker) startLocked(l *deliveryLane) {
	ctx := w.runCtx
	w.running.Go(func() {
		l.run(ctx)
	})
}

// NotifyDevice signals a handoff for one device that the queue has already
// recorded: a newly admitted artifact for it, or a refusal queue_full. It
// wakes both of that device's lanes and no other device's. A lane waiting for
// a handoff retries only if the device's handoff generation has advanced past
// the one its refused attempt read with its head, so a signal for a handoff
// that attempt already answered retries nothing. It never re-sends a held head
// or brings a back-off forward. It is non-blocking.
func (w *DeliveryWorker) NotifyDevice(device string) {
	if w == nil {
		return
	}
	for _, lane := range []Lane{LaneRegistration, LaneEvidence} {
		w.lane(LaneKey{Device: device, Lane: lane}).notify()
	}
}

func (l *deliveryLane) notify() {
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// Run drives every lane until ctx ends. A process start is a handoff
// for every lane: each attempts its head unless that head is held or its
// persisted back-off has not elapsed.
func (w *DeliveryWorker) Run(ctx context.Context) error {
	if w == nil {
		return fmt.Errorf("evidence: nil delivery worker")
	}
	w.mu.Lock()
	if w.runCtx != nil {
		w.mu.Unlock()
		return fmt.Errorf("evidence: delivery worker is already running")
	}
	w.runCtx = ctx
	for _, l := range w.lanes {
		w.startLocked(l)
	}
	w.mu.Unlock()
	<-ctx.Done()
	w.running.Wait()
	return nil
}

// backoffDelay is the wait before the next attempt after the given number of
// consecutive back-offs: the base doubling to the bound, and never shorter
// than the delivery interval or a Retry-After the response carried.
func (w *DeliveryWorker) backoffDelay(attempts int, floor time.Duration) time.Duration {
	delay := w.backoffBase
	for i := 1; i < attempts && delay < w.maxBackoff; i++ {
		delay *= 2
	}
	if delay > w.maxBackoff {
		delay = w.maxBackoff
	}
	return max(delay, w.retry, floor)
}

// deliveryLane is one device's lane: one delivery order, with its own retry
// state and hold.
type deliveryLane struct {
	w      *DeliveryWorker
	device string
	lane   Lane
	wake   chan struct{}

	deliveryMu sync.Mutex
	// mu publishes, at every unlock, the view Status reads without it: a
	// section can hold mu across a queue call, and so across its write.
	mu            viewlock.Mutex[laneView]
	lastFailureAt time.Time
	lastError     string
	// notBefore is the persisted wall-clock instant a backed-off head may next
	// be sent, and monoDue the same deadline on the monotonic clock; both must
	// pass. attempts is the consecutive back-off count that sizes the next
	// delay; retryAfter is the Retry-After floor of the back-off in force, if
	// it carried one.
	notBefore  time.Time
	monoDue    time.Duration
	attempts   int
	retryAfter time.Duration
	// backoffID is the queue record whose persisted back-off is in force.
	backoffID string
	held      *heldHead
	stall     *stallState
	// attempted and attemptReason describe the head the last delivery attempt
	// named, so a failure can be logged against it. attemptGeneration is the
	// device's handoff generation read with that head: the handoffs the
	// attempt answered.
	attempted         QueuedArtifact
	attemptReason     string
	attemptGeneration uint64
}

// laneView is the lane state Status reports.
type laneView struct {
	lastFailureAt   time.Time
	lastError       string
	held            *heldHead
	waitsForHandoff bool
	attempts        int
}

// viewLocked is the lane's view; l.mu is held.
func (l *deliveryLane) viewLocked() laneView {
	v := laneView{
		lastFailureAt: l.lastFailureAt, lastError: l.lastError,
		waitsForHandoff: l.stall != nil && l.stall.waitsForHandoff, attempts: l.attempts,
	}
	if l.held != nil {
		held := *l.held
		v.held = &held
	}
	return v
}

// heldHead is a lane head the evidence authority refused terminally, and its
// durable diagnosis.
type heldHead struct {
	record    HoldRecord
	deviceID  string
	persisted bool
}

// stallState is a lane head the worker could not deliver and does not hold.
type stallState struct {
	id              string
	digest          string
	device          string
	lane            Lane
	failure         string
	reason          string
	waitsForHandoff bool
	since           time.Time
	lastLogged      time.Time
}

func (l *deliveryLane) key() LaneKey { return LaneKey{Device: l.device, Lane: l.lane} }

// queued is the number of artifacts in the lane.
func (l *deliveryLane) queued() int { return l.w.queue.LenLane(l.key()) }

// head is the only place the lane chooses what it offers next: the oldest
// active artifact in the lane. A hold at the head of either lane holds
// everything behind it: a terminal refusal leaves the lane only by an archival
// on a verified retention (evidence-transport/v2, refusal policy), so without
// one it is held. It reads the
// device's handoff generation with the head, under one queue lock.
func (l *deliveryLane) head() (QueuedArtifact, uint64, bool) { return l.w.queue.peekLaneAt(l.key()) }

// retired is the only place a retirement signals a handoff, which the queue
// recorded as it retired the record: a 200 retiring an anchor registration is
// a handoff for the same device's evidence lane, whether
// it carried an epoch confirmation or was accepted pending, since the evidence
// lane may be waiting on the epoch it confirmed. The registration lane itself
// is already draining.
func (l *deliveryLane) retired(queued QueuedArtifact) {
	if isRegistration(queued.Type) {
		l.w.lane(LaneKey{Device: l.device, Lane: LaneEvidence}).notify()
	}
}

// restore adopts a persisted hold or back-off for the lane's head, without
// sending it.
func (l *deliveryLane) restore() {
	head, ok := l.adoptedHead()
	if !ok {
		return
	}
	record, ok := l.w.queue.BackoffFor(head.ID)
	if !ok {
		return
	}
	var retryAfter time.Duration
	if record.RetryAfterMS != nil {
		retryAfter = time.Duration(*record.RetryAfterMS) * time.Millisecond
	}
	// The time that passed while no process ran is known only from the wall
	// clock. The rest of the wait it shows, bounded as any wait is, becomes
	// the monotonic deadline too, so a wall clock that steps forward from
	// here on shortens nothing.
	now := l.w.clock.wall()
	notBefore := time.UnixMilli(record.NotBeforeMS)
	clamped := false
	if latest := now.Add(l.w.waitBound(retryAfter)); notBefore.After(latest) {
		notBefore, clamped = ceilMilli(latest), true
	}
	l.mu.Lock()
	l.notBefore, l.attempts, l.retryAfter, l.backoffID = notBefore, record.Attempts, retryAfter, head.ID
	l.monoDue = l.w.clock.mono() + max(notBefore.Sub(now), 0)
	// The back-off record keeps when the head may next be sent, not why or
	// when it failed: this process observed no failure, so it names neither a
	// cause nor a time until its own attempt, and outranks no event it did
	// observe, such as a restored hold's.
	l.lastError = "delivery_pending"
	l.lastFailureAt = time.Time{}
	l.mu.Unlock()
	if clamped {
		l.persistClamp(head.ID, notBefore, record.Attempts, retryAfter)
	}
}

func (l *deliveryLane) run(ctx context.Context) {
	timer := time.NewTimer(max(l.untilDue(), 0))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-l.wake:
			if l.backingOff() {
				// A handoff never brings a back-off forward; the timer is
				// already set for the earliest permitted retry.
				continue
			}
			if l.awaitsHandoff() {
				// The signal is for a handoff the refused attempt already
				// answered: it is not the next handoff.
				continue
			}
		case <-timer.C:
			// A held head, or one waiting for a handoff, is only ever reminded
			// about when the timer fires; it is never retried on a timer.
			if l.remind() {
				resetTimer(timer, l.w.reminder)
				continue
			}
			// The timer runs on the monotonic clock and the back-off is the
			// persisted wall-clock deadline; a timer that fires before it
			// waits out the rest.
			if wait := l.untilDue(); wait > 0 {
				resetTimer(timer, wait)
				continue
			}
		}

		head, delivered, err := l.deliverHead(ctx)
		if errors.Is(err, errArchived) {
			// The head left its lane into an incident, settled there as a
			// terminal refusal, and the lane drains on at once
			// (gateway-evidence-carriage/v1, evidence_delivery).
			resetTimer(timer, 0)
			continue
		}
		if err != nil {
			if errors.Is(err, context.Canceled) && ctx.Err() != nil {
				return
			}
			if errors.Is(err, errHeadHeld) {
				// No attempt was made. The reminder timer keeps running; a stream
				// of handoffs must not postpone it.
				continue
			}
			// Every failure path writes the lane's next state and the failure
			// in one critical section of the lane lock (see laneState),
			// so no status read sees one without the other.
			if errors.Is(err, errChannelPermanentRefusal) {
				l.failWithoutBackoff(head, err, false)
				resetTimer(timer, l.w.reminder)
				continue
			}
			if errors.Is(err, errChannelReceiverState) {
				// Retried on the next handoff, never on a timer. The timer
				// now only reminds.
				l.failWithoutBackoff(head, err, true)
				resetTimer(timer, l.w.reminder)
				if !l.awaitsHandoff() {
					// A handoff came after the head was read: the attempt did
					// not answer it, so it is the next handoff, whether or
					// not its signal is still to come.
					l.notify()
				}
				continue
			}
			delay := l.scheduleBackoff(head, err)
			resetTimer(timer, delay)
			continue
		}
		if delivered {
			// The head left the lane and deliverHead settled it.
			// Drain immediately while work exists. No timer is needed to make
			// progress, and each successful removal is durably committed first.
			resetTimer(timer, 0)
			continue
		}
		// An empty lane ends any stall, but only a delivery clears the last
		// failure: a lane emptied by an archive keeps its terminal refusal.
		l.clearStall()
		resetTimer(timer, l.w.retry)
	}
}

// scheduleBackoff records err and sets and persists the lane's next permitted
// attempt: bounded exponential back-off, never shorter than a Retry-After the
// response carried. The stall, the attempt count and the failure are written
// under one lock, so no status read sees the lane backing off without it.
func (l *deliveryLane) scheduleBackoff(attempted string, err error) time.Duration {
	floor := time.Duration(0)
	if refusal, ok := errors.AsType[*channelRefusalError](err); ok {
		floor = refusal.retryAfter
	}
	// The clock is read before the lane lock, never under it.
	wall, mono := l.w.clock.wall(), l.w.clock.mono()
	l.mu.Lock()
	if l.attempted.ID != attempted {
		// The head left the lane while it was attempted: no back-off.
		l.mu.Unlock()
		return 0
	}
	logStall := l.noteStallLocked(err, time.Now())
	if l.attempts < maxBackoffAttempts {
		l.attempts++
	}
	l.recordFailureLocked(err)
	attempts := l.attempts
	head := l.attempted
	// The wall-clock deadline is the one persisted: whole milliseconds,
	// rounded up, so this process and a restart hold to the same instant. The
	// monotonic deadline is taken from the same reading.
	delay := l.w.backoffDelay(attempts, floor)
	notBefore := ceilMilli(wall.Add(delay))
	l.notBefore, l.monoDue, l.retryAfter, l.backoffID = notBefore, mono+delay, floor, head.ID
	l.mu.Unlock()
	logStall()
	var retryAfterMS *int64
	if floor > 0 {
		ms := floor.Milliseconds()
		retryAfterMS = &ms
	}
	if head.ID != "" {
		if err := l.w.queue.SetBackoff(BackoffRecord{
			QueueRecord: head.ID, NotBeforeMS: notBefore.UnixMilli(), Attempts: attempts,
			RetryAfterMS: retryAfterMS,
		}); err != nil && !errors.Is(err, ErrArtifactNotFound) && !errors.Is(err, errEntryStopped) {
			// A back-off that is not persisted is still kept by this process;
			// a restart would retry the head once, sooner than it should.
			l.w.log.Warn("evidence delivery back-off was not persisted",
				"artifact_digest", payloadDigest(head.Payload), "queue_record", head.ID, "device_id", l.device,
				"lane", string(l.lane))
		}
	}
	return l.untilDue()
}

func (l *deliveryLane) clearBackoff() {
	l.mu.Lock()
	head := l.clearBackoffLocked()
	l.mu.Unlock()
	if head.ID != "" {
		_ = l.w.queue.ClearBackoff(head.ID)
	}
}

// failWithoutBackoff records a failure that is not retried on a timer and
// clears the lane's back-off under one lock, noting the stall in the same
// section when stalls is set, so no status read sees the lane waiting without
// its failure, or the failure beside a back-off it ended.
func (l *deliveryLane) failWithoutBackoff(attempted string, err error, stalls bool) {
	logStall := func() {}
	l.mu.Lock()
	if l.attempted.ID != attempted {
		// The head left the lane while it was attempted: nothing to wait on.
		l.mu.Unlock()
		return
	}
	if stalls {
		logStall = l.noteStallLocked(err, time.Now())
	}
	l.recordFailureLocked(err)
	head := l.clearBackoffLocked()
	l.mu.Unlock()
	logStall()
	if head.ID != "" {
		_ = l.w.queue.ClearBackoff(head.ID)
	}
}

func (l *deliveryLane) clearBackoffLocked() QueuedArtifact {
	l.notBefore, l.monoDue, l.attempts, l.retryAfter, l.backoffID = time.Time{}, 0, 0, 0, ""
	return l.attempted
}

// backingOff reports whether a back-off still forbids an attempt.
func (l *deliveryLane) backingOff() bool {
	return l.untilDue() > 0
}

// untilDue is how long the lane's back-off still forbids an attempt: until
// both its wall-clock and its monotonic deadline have passed. A wall clock
// that moved backwards must not stretch the wait past its bound; one that
// moved forwards leaves the monotonic deadline in force.
func (l *deliveryLane) untilDue() time.Duration {
	l.mu.Lock()
	now := l.w.clock.wall()
	wall := l.notBefore.Sub(now)
	bound := l.w.waitBound(l.retryAfter)
	clamped := wall > bound
	if clamped {
		l.notBefore = ceilMilli(now.Add(bound))
		wall = l.notBefore.Sub(now)
	}
	wait := max(wall, l.monoDue-l.w.clock.mono())
	id, notBefore, attempts, retryAfter := l.backoffID, l.notBefore, l.attempts, l.retryAfter
	l.mu.Unlock()
	if clamped {
		l.persistClamp(id, notBefore, attempts, retryAfter)
	}
	return wait
}

// persistClamp records a back-off deadline clamped after a clock moved
// backwards, so a restart restores the clamp and not the deadline it
// replaced. The attempt count and any Retry-After floor are kept, and with
// them the record's version. A clamp that cannot be written stays in force in
// this process; the store raises store_unavailable, and another restart may
// wait the bound again.
func (l *deliveryLane) persistClamp(id string, notBefore time.Time, attempts int, retryAfter time.Duration) {
	if id == "" {
		return
	}
	record := BackoffRecord{QueueRecord: id, NotBeforeMS: notBefore.UnixMilli(), Attempts: attempts}
	if retryAfter > 0 {
		ms := retryAfter.Milliseconds()
		record.RetryAfterMS = &ms
	}
	if err := l.w.queue.SetBackoff(record); err != nil && !errors.Is(err, ErrArtifactNotFound) && !errors.Is(err, errEntryStopped) {
		l.w.log.Warn("evidence delivery back-off clamp was not persisted",
			"queue_record", id, "device_id", l.device, "lane", string(l.lane))
	}
}

// ceilMilli is t in whole milliseconds, rounded up, without a monotonic
// reading: the instant a back-off record keeps.
func ceilMilli(t time.Time) time.Time {
	ms := time.UnixMilli(t.UnixMilli())
	if ms.Before(t) {
		ms = ms.Add(time.Millisecond)
	}
	return ms
}

// waitBound is the longest any back-off with this Retry-After floor can wait
// from now: the exponential part never exceeds the bound, and the floor is the
// authority's. A deadline further away than this comes from a clock that moved
// backwards; clamping to it leaves at least the wait that was scheduled.
func (w *DeliveryWorker) waitBound(retryAfter time.Duration) time.Duration {
	return max(w.maxBackoff, w.retry, retryAfter)
}

func resetTimer(timer *time.Timer, delay time.Duration) {
	stopTimer(timer)
	timer.Reset(delay)
}

func stopTimer(timer *time.Timer) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
}

func (l *deliveryLane) deliverHead(ctx context.Context) (string, bool, error) {
	l.deliveryMu.Lock()
	defer l.deliveryMu.Unlock()
	// This attempt answers every handoff the queue recorded before it reads
	// the head, so a wake left from before it is spent here. Ordering does not
	// rest on this: a lane waiting for a handoff ignores a wake whose handoff
	// its attempt already answered (awaitsHandoff). It saves a lane that is not
	// waiting an idle second pass.
	select {
	case <-l.wake:
	default:
	}

	queued, generation, ok := l.adoptedHeadAt()
	if l.releaseHeldUnless(queued, ok) {
		return "", false, errHeadHeld
	}
	if !ok {
		return "", false, nil
	}
	l.mu.Lock()
	if l.w.queue.IsStopped(queued.ID) {
		// A stop took the head after it was read, and its release found the
		// lane before this attempt: the head leaves here, never sent.
		settled := l.settleStoppedLocked()
		l.mu.Unlock()
		settled()
		return queued.ID, true, nil
	}
	if l.attempted.ID != queued.ID && l.backoffID != queued.ID {
		// A new head starts its own back-off from the beginning; a head whose
		// back-off was restored from disk keeps its persisted attempts.
		l.attempts = 0
	}
	l.attempted, l.attemptReason, l.notBefore, l.monoDue, l.retryAfter, l.backoffID = queued, "", time.Time{}, 0, 0, ""
	l.attemptGeneration = generation
	l.mu.Unlock()
	result, err := l.w.channel.Deliver(ctx, queued)
	if err != nil {
		if local, ok := errors.AsType[*localDeliveryError](err); ok {
			// The channel was never contacted, so nothing is said of it. Only
			// the closed cause is logged: the wrapped error may carry an
			// endpoint or other detail.
			l.w.log.Warn("evidence delivery not attempted: a local failure before the channel",
				"cause", local.cause, "artifact_digest", payloadDigest(queued.Payload),
				"device_id", l.device, "lane", string(l.lane))
			return queued.ID, false, errLocalDelivery
		}
		if errors.Is(err, ErrUnrecognisedOutcome) {
			l.setAttemptReason(refusal.Unrecognised)
			return queued.ID, false, errMalformedResponse
		}
		return queued.ID, false, errChannelUnavailable
	}
	// Every returned authority artifact is durably staged before the
	// response's transition is applied, on a refusal as on an acceptance
	// (evidence-transport/v2). A response whose staging does not complete is
	// an unrecognised outcome for this attempt: the head stays and backs off,
	// what was staged stays staged, and the next attempt stages the rest.
	if err := l.stageReturned(ctx, queued, result); err != nil {
		l.setAttemptReason(refusal.Unrecognised)
		return queued.ID, false, err
	}
	// A verified stop, whose disposition is now staged, moves the custody it
	// covers into stopped custody before the response's own transition. Its
	// record not committing stops nothing, and the response is retried.
	if result.Stop != nil {
		if err := l.w.queue.ApplyStop(*result.Stop); err != nil {
			// A stop whose record landed unsynced has moved custody, so the
			// device's lanes are settled as for one that committed.
			if errors.Is(err, errRenamedUnsynced) {
				l.w.stopApplied(result.Stop.DeviceID)
			}
			l.setAttemptReason(refusal.Unrecognised)
			return queued.ID, false, errQueueRetirement
		}
		l.w.stopApplied(result.Stop.DeviceID)
	}
	// An entry in stopped custody is never retired, archived or held: the
	// response's transition is not applied to it, and the lane moves on.
	if l.w.queue.IsStopped(queued.ID) {
		l.settleStopped()
		return queued.ID, true, nil
	}
	if !result.Accepted {
		l.setAttemptReason(refusal.RecordedReason(result.RefusalStatus, result.RefusalReason))
		if result.Retained != nil {
			delivered, err := l.archive(queued, result)
			return queued.ID, delivered, err
		}
		if !result.Retriable {
			if result.ReceiverState {
				return queued.ID, false, errChannelReceiverState
			}
			if l.hold(queued, result.RefusalStatus, result.RefusalReason, true) {
				// Another lane's stop moved it into stopped custody.
				l.settleStopped()
				return queued.ID, true, nil
			}
			return queued.ID, false, heldFailure(result.RefusalStatus)
		}
		capacity := result.RefusalStatus == http.StatusServiceUnavailable &&
			result.RefusalReason == refusal.RetentionCapacityUnavailable
		return queued.ID, false, &channelRefusalError{
			retryAfter: result.RetryAfter, capacity: capacity,
			unavailable: result.RefusalStatus == http.StatusServiceUnavailable && !capacity,
		}
	}
	if err := l.w.queue.Remove(queued.ID); err != nil {
		if errors.Is(err, errEntryStopped) {
			l.settleStopped()
			return queued.ID, true, nil
		}
		return queued.ID, false, errQueueRetirement
	}
	l.settle(nil)
	l.retired(queued)
	return queued.ID, true, nil
}

// stopApplied re-evaluates both lanes of device after a stop: a lane whose
// held, stalled or backed-off head is now in stopped custody forgets that
// state and is woken to offer its next active head. A lane whose head is
// still active keeps its state.
func (w *DeliveryWorker) stopApplied(device string) {
	for _, lane := range []Lane{LaneRegistration, LaneEvidence} {
		l := w.lane(LaneKey{Device: device, Lane: lane})
		// The decision and the settle are one section, so a lane that has
		// moved on to its next head meanwhile keeps that head's state. The
		// queue lock is never held while the lane lock is taken.
		settled := func() {}
		l.mu.Lock()
		ids := []string{l.attempted.ID, l.backoffID}
		if l.held != nil {
			ids = append(ids, l.held.record.QueueRecord)
		}
		if l.stall != nil {
			ids = append(ids, l.stall.id)
		}
		stopped := false
		for _, id := range ids {
			stopped = stopped || (id != "" && w.queue.IsStopped(id))
		}
		if stopped {
			settled = l.settleStoppedLocked()
		}
		l.mu.Unlock()
		settled()
		if stopped {
			l.notify()
		}
	}
}

// archive moves a refused head the authority verifiably retained into its
// device's incident archive, and the lane advances past it as it would past a
// retirement, but signals no handoff: only a 200 retiring a registration is
// one (evidence-transport/v2, Retained refusals). If the archive cannot
// commit, the head is held in this process only, never durably, since a hold
// is not what the authority decided; the store failure is reported, and each
// restart sends it once more until an archive commits.
func (l *deliveryLane) archive(queued QueuedArtifact, result DeliveryResult) (bool, error) {
	if err := l.w.queue.Archive(queued.ID, *result.Retained); err != nil {
		if errors.Is(err, errEntryStopped) {
			l.settleStopped()
			return true, nil
		}
		l.hold(queued, result.RefusalStatus, result.RefusalReason, false)
		// The error text may carry a filesystem path; it is not logged.
		l.w.log.Error("evidence refusal archive did not commit: the refused artifact is held until a restart sends it once more",
			"artifact_digest", payloadDigest(queued.Payload), "artifact_type", string(queued.Type),
			"refusal_status", result.RefusalStatus, "reason", result.RefusalReason)
		return false, heldFailure(result.RefusalStatus)
	}
	l.settle(errChannelPermanentRefusal)
	l.w.log.Warn("evidence refusal archived: the evidence authority retained the refused artifact",
		"artifact_digest", payloadDigest(queued.Payload), "artifact_type", string(queued.Type),
		"refusal_status", result.RefusalStatus, "reason", result.RefusalReason)
	return true, errArchived
}

// stageReturned routes and durably stages, in order, every authority artifact
// result returned for queued. Every artifact is checked before any is staged,
// and an acceptance of an envelope must return a receipt covering it.
func (l *deliveryLane) stageReturned(ctx context.Context, queued QueuedArtifact, result DeliveryResult) error {
	if len(result.AuthorityArtifacts) == 0 {
		if result.Accepted && queued.Type == ArtifactDeliveryEnvelope {
			return errMalformedResponse
		}
		return nil
	}
	sink := l.w.sink
	if sink == nil {
		return errRuntimeSink
	}
	routed := make([]AuthorityArtifact, 0, len(result.AuthorityArtifacts))
	hasCoveringReceipt := false
	for _, artifact := range result.AuthorityArtifacts {
		if len(artifact.Payload) == 0 || !validAuthorityArtifactType(artifact.Type) {
			return errMalformedResponse
		}
		deviceID, coversEnvelope, err := validateAuthorityRouting(queued, artifact, l.w.queue.RoutingDeviceID)
		if err != nil {
			return errMalformedResponse
		}
		hasCoveringReceipt = hasCoveringReceipt || coversEnvelope
		routed = append(routed, AuthorityArtifact{
			Type: artifact.Type, DeviceID: deviceID, Payload: append([]byte(nil), artifact.Payload...),
		})
	}
	if result.Accepted && queued.Type == ArtifactDeliveryEnvelope && !hasCoveringReceipt {
		// An acceptance that lacks the receipt it requires is not a clean
		// acceptance: an unrecognised outcome, kept for an idempotent retry that
		// can recover the correct receipt.
		return errMalformedResponse
	}
	for _, artifact := range routed {
		if err := sink.Store(ctx, artifact); err != nil {
			if refused, ok := errors.AsType[*contracts.MemberRuleError](err); ok {
				l.w.log.Warn("evidence authority artifact refused under the payload member rule",
					"artifact_type", string(artifact.Type), "reason", refused.Reason)
			} else if errors.Is(err, errNoCanonicalForm) {
				l.w.log.Warn("evidence authority artifact has no canonical form; not staged",
					"artifact_type", string(artifact.Type))
			}
			return errRuntimeSink
		}
	}
	return nil
}

func (l *deliveryLane) setAttemptReason(reason string) {
	l.mu.Lock()
	l.attemptReason = reason
	l.mu.Unlock()
}

// hold records a terminal refusal of the lane's head, durably beside its queue
// record when persist is set, and logs the transition into blocked once. The
// artifact stays queued, in either lane: without a verified retention a
// terminal refusal is held (evidence-transport/v2, refusal policy). A head
// whose archive did not commit is held without persist, in memory only. It
// reports whether the head was found in stopped custody instead, which is
// never held.
func (l *deliveryLane) hold(queued QueuedArtifact, status int, reason string, persist bool) bool {
	record := HoldRecord{
		V: holdRecordVersion, QueueRecord: queued.ID, ArtifactDigest: payloadDigest(queued.Payload),
		ArtifactType: queued.Type, RefusalStatus: status,
		FirstHeldAtMS: time.Now().UnixMilli(),
	}
	if !heldRefusalStatus(record.RefusalStatus) {
		record.RefusalStatus = 0
	}
	record.Reason = refusal.RecordedReason(record.RefusalStatus, reason)
	// Held in memory first: a failed write must not let this process send the
	// bytes again.
	held := &heldHead{record: record, deviceID: artifactDeviceID(queued.Payload)}
	behind := l.queued() - 1
	// The hold and its failure are published together, so no status read
	// sees a held lane without its last_error.
	l.mu.Lock()
	if l.attempted.ID != queued.ID {
		// A stop took the head from the lane while it was attempted.
		l.mu.Unlock()
		return true
	}
	l.held, l.stall = held, nil
	l.lastError = safeFailureReason(heldFailure(record.RefusalStatus))
	l.lastFailureAt = time.UnixMilli(record.FirstHeldAtMS)
	l.mu.Unlock()
	var persistErr error
	if persist {
		persistErr = l.w.queue.Hold(record)
		if errors.Is(persistErr, errEntryStopped) {
			return true
		}
		l.mu.Lock()
		held.persisted = persistErr == nil
		l.mu.Unlock()
	}
	l.w.log.Error("evidence delivery blocked: the evidence authority permanently refused the queue head",
		append(held.attrs(), "queued_behind", behind)...)
	if persistErr != nil {
		// The error text may carry a filesystem path; it is not logged.
		l.w.log.Error("evidence delivery hold was not persisted: a restart will send the refused artifact once more",
			held.attrs()...)
	}
	return false
}

// adoptedHead is the lane's head after adopting any durable hold on it.
func (l *deliveryLane) adoptedHead() (QueuedArtifact, bool) {
	queued, _, ok := l.adoptedHeadAt()
	return queued, ok
}

// adoptedHeadAt is adoptedHead together with the device's handoff generation
// read under the same queue lock as the head.
func (l *deliveryLane) adoptedHeadAt() (QueuedArtifact, uint64, bool) {
	queued, generation, ok := l.head()
	if ok {
		l.adoptDurableHold(queued)
	}
	return queued, generation, ok
}

// awaitsHandoff reports whether the lane waits for a handoff that has not yet
// come: its head was refused as receiver state, and the device's handoff
// generation has not advanced past the one that attempt read with it.
func (l *deliveryLane) awaitsHandoff() bool {
	l.mu.Lock()
	waiting := l.stall != nil && l.stall.waitsForHandoff
	answered := l.attemptGeneration
	l.mu.Unlock()
	return waiting && l.w.queue.HandoffGeneration(l.device) == answered
}

// adoptDurableHold restores a hold persisted by an earlier process when its
// record reaches the lane's head, without sending the artifact.
func (l *deliveryLane) adoptDurableHold(queued QueuedArtifact) {
	l.mu.Lock()
	if l.held != nil && l.held.record.QueueRecord == queued.ID {
		l.mu.Unlock()
		return
	}
	l.mu.Unlock()
	record, ok := l.w.queue.HoldFor(queued.ID)
	if !ok {
		return
	}
	held := &heldHead{record: record, deviceID: artifactDeviceID(queued.Payload), persisted: true}
	l.mu.Lock()
	if l.w.queue.IsStopped(queued.ID) {
		// A stop took the head after it was read: it is never held.
		l.mu.Unlock()
		return
	}
	l.held, l.stall = held, nil
	l.lastError = safeFailureReason(heldFailure(record.RefusalStatus))
	l.lastFailureAt = time.UnixMilli(record.FirstHeldAtMS)
	l.mu.Unlock()
	l.w.log.Error("evidence delivery blocked: restored the hold on a permanently refused artifact without sending it",
		append(held.attrs(), "queued_behind", l.queued()-1)...)
}

// releaseHeldUnless reports whether the lane's head is the held artifact. When
// the head has changed, the hold is released and the transition logged once.
func (l *deliveryLane) releaseHeldUnless(queued QueuedArtifact, ok bool) bool {
	l.mu.Lock()
	held := l.held
	if held != nil && ok && queued.ID == held.record.QueueRecord {
		l.mu.Unlock()
		return true
	}
	l.held = nil
	l.mu.Unlock()
	if held != nil {
		l.w.log.Warn("evidence delivery unblocked: the refused artifact is no longer at the queue head",
			append(held.attrs(), "queued", l.queued())...)
	}
	return false
}

// remind logs a held head, or a head waiting for a handoff, again. It reports
// whether either exists; neither is ever retried by the timer.
func (l *deliveryLane) remind() bool {
	l.mu.Lock()
	held := l.held
	var stall stallState
	waiting := l.stall != nil && l.stall.waitsForHandoff
	if waiting {
		l.stall.lastLogged = time.Now()
		stall = *l.stall
	}
	l.mu.Unlock()
	switch {
	case held != nil:
		since := time.UnixMilli(held.record.FirstHeldAtMS)
		l.w.log.Error("evidence delivery still blocked behind a permanently refused artifact",
			append(held.attrs(), "queued_behind", l.queued()-1,
				"blocked_for", time.Since(since).Round(time.Second).String())...)
		return true
	case waiting:
		l.w.log.Warn(stallReminderMessage, append(stall.attrs(), "queued", l.queued(),
			"stalled_for", time.Since(stall.since).Round(time.Second).String())...)
		return true
	default:
		return false
	}
}

const (
	stallMessage          = "evidence delivery stalled: the queue head was not delivered"
	stallReminderMessage  = "evidence delivery still stalled at the queue head"
	resumedMessage        = "evidence delivery resumed"
	stoppedReleaseMessage = "evidence delivery moved on: its stalled head is in stopped custody"
)

// noteStallLocked logs a failed attempt once on entry into a stall — the first
// failure after a success, a new head, or a newly handoff-only wait — and
// again at most once per reminder interval while it lasts.
//
// It runs under l.mu, in the same section as the failure the stall reports,
// and returns the log line to write once the lock is released.
func (l *deliveryLane) noteStallLocked(err error, now time.Time) func() {
	head, reason := l.attempted, l.attemptReason
	waits := errors.Is(err, errChannelReceiverState)
	failure := safeFailureReason(err)
	current := l.stall
	enter := current == nil || current.id != head.ID || (waits && !current.waitsForHandoff)
	due := !enter && now.Sub(current.lastLogged) >= l.w.reminder
	if enter {
		l.stall = &stallState{
			id: head.ID, digest: payloadDigest(head.Payload), device: l.device, lane: l.lane, since: now, lastLogged: now,
		}
	}
	l.stall.failure, l.stall.reason, l.stall.waitsForHandoff = failure, reason, waits
	if due {
		l.stall.lastLogged = now
	}
	stall := *l.stall
	switch {
	case enter:
		return func() { l.w.log.Warn(stallMessage, append(stall.attrs(), "queued", l.queued())...) }
	case due:
		return func() {
			l.w.log.Warn(stallReminderMessage, append(stall.attrs(), "queued", l.queued(),
				"stalled_for", now.Sub(stall.since).Round(time.Second).String())...)
		}
	}
	return func() {}
}

func (s stallState) attrs() []any {
	retry := "backoff"
	if s.waitsForHandoff {
		retry = "next_handoff"
	}
	return []any{
		"artifact_digest", s.digest, "queue_record", s.id, "device_id", s.device, "lane", string(s.lane),
		"failure", s.failure, "reason", s.reason, "retry", retry,
	}
}

func (h *heldHead) attrs() []any {
	return []any{
		"artifact_digest", h.record.ArtifactDigest, "queue_record", h.record.QueueRecord,
		"artifact_type", string(h.record.ArtifactType), "device_id", h.deviceID,
		"lane", string(LaneOf(h.record.ArtifactType)), "refusal_status", h.record.RefusalStatus, "reason", h.record.Reason,
		"first_held_at", time.UnixMilli(h.record.FirstHeldAtMS).UTC().Format(time.RFC3339),
		"acknowledged", h.record.Acknowledged, "hold_persisted", h.persisted,
	}
}

func (l *deliveryLane) recordFailureLocked(err error) {
	l.lastFailureAt = time.Now()
	// Errors are deliberately reduced to a closed, implementation-neutral
	// vocabulary. Raw transport errors may contain hostnames or URLs.
	l.lastError = safeFailureReason(err)
}

// settle is the one way a head leaves the lane: delivered or moved into
// stopped custody (err nil), which clears the last failure, or archived,
// which records its terminal refusal. The outcome, and the lane forgetting
// the head's hold, stall, attempts and back-off, are written under one lock,
// so no status read sees the lane still waiting beside the outcome that ended
// the wait, and a failure of an attempt on that head applies no transition.
func (l *deliveryLane) settle(err error) {
	l.mu.Lock()
	settled := l.settleLocked(err)
	l.mu.Unlock()
	settled()
}

// settleLocked is settle's section, run under l.mu; it returns what settle
// does once the lock is released: clear the head's durable back-off and log
// the end of its stall.
func (l *deliveryLane) settleLocked(err error) func() {
	return l.releaseLocked(err, resumedMessage)
}

// settleStopped is settle for a head a stop took: the same release, logged as
// the stop it is rather than as delivery resuming.
func (l *deliveryLane) settleStopped() {
	l.mu.Lock()
	settled := l.settleStoppedLocked()
	l.mu.Unlock()
	settled()
}

func (l *deliveryLane) settleStoppedLocked() func() {
	return l.releaseLocked(nil, stoppedReleaseMessage)
}

func (l *deliveryLane) releaseLocked(err error, message string) func() {
	if err == nil {
		l.lastError = ""
	} else {
		l.recordFailureLocked(err)
	}
	stall := l.stall
	l.held, l.stall = nil, nil
	head := l.clearBackoffLocked()
	l.attempted = QueuedArtifact{}
	return func() {
		if head.ID != "" {
			_ = l.w.queue.ClearBackoff(head.ID)
		}
		if stall != nil {
			l.w.log.Info(message, append(stall.attrs(), "queued", l.queued())...)
		}
	}
}

// clearStall ends a stall, logging that the lane resumed.
func (l *deliveryLane) clearStall() {
	l.mu.Lock()
	stall := l.stall
	l.stall = nil
	l.mu.Unlock()
	if stall != nil {
		l.w.log.Info(resumedMessage, append(stall.attrs(), "queued", l.queued())...)
	}
}

// laneState is the lane's entry as Status reports it, from its published
// view. Every write that changes it on a delivery outcome (held, the stall's
// wait, attempts) is made in the same section as the failure it reports, so
// one view carries both.
func (l *deliveryLane) laneState(v laneView, pending int) DeviceDeliveryStatus {
	entry := DeviceDeliveryStatus{DeviceID: l.device, Lane: l.lane, Pending: pending}
	switch {
	case pending == 0:
	case v.held != nil:
		r := v.held.record
		entry.State = DeviceHeld
		entry.Held = &HeldStatus{
			QueueRecord: r.QueueRecord, ArtifactDigest: r.ArtifactDigest, ArtifactType: r.ArtifactType,
			RefusalStatus: r.RefusalStatus, Reason: r.Reason, FirstHeldAt: time.UnixMilli(r.FirstHeldAtMS),
			Acknowledged: r.Acknowledged, Persisted: v.held.persisted,
		}
	case v.waitsForHandoff:
		entry.State = DeviceWaitingHandoff
	case v.attempts > 0:
		// Backing off is the head's own state: it has backed off at least
		// once, in this process or a restored one. lastError is the lane's
		// last event, which an archive sets while the next head delivers
		// cleanly, so it never decides the state.
		entry.State = DeviceBackingOff
	}
	return entry
}

// Device delivery states, as gateway-evidence-carriage/v1 projects them.
const (
	DeviceHeld           = "held"
	DeviceWaitingHandoff = "waiting_handoff"
	DeviceBackingOff     = "backing_off"
)

// DeliveryStatus exposes queue and failure state without channel endpoint,
// credentials, implementation identity, or authority details.
type DeliveryStatus struct {
	Pending int
	// Degraded is true exactly when Faults, Devices, Incidents or
	// StoppedCustody is not empty.
	Degraded bool
	// Blocked is true exactly when Pending is positive, every pending
	// artifact is in a lane Devices lists, and every listed lane is held.
	Blocked       bool
	LastFailureAt time.Time
	LastError     string
	// Held is the first held lane's diagnosis, in device and lane order.
	Held *HeldStatus
	// Devices has one entry for each device and lane whose delivery is not
	// clean, in device and lane order, and none for a lane delivering
	// cleanly. No two entries share a device and lane.
	Devices []DeviceDeliveryStatus
	// Faults is the active courier-level fault set, sorted, empty when none.
	// A fault never makes Blocked true.
	Faults []string
	// Incidents is every incident of archived refusals, ordered by first
	// refusal. An archived refusal is never pending, in Devices, or a reason
	// Blocked is true. This revision defines no acknowledgement, so every
	// incident is listed.
	Incidents []IncidentStatus
	// StoppedCustody has one entry for each device and lane holding stopped
	// custody, in device and lane order. A stopped entry is never pending,
	// in Devices, or a reason Blocked is true.
	StoppedCustody []StoppedCustodyStatus
}

// IncidentStatus is one incident as gateway-evidence-carriage/v1 projects it:
// its coalescing key, its number of distinct member digests, and its first
// and latest members with the times they were archived.
type IncidentStatus struct {
	DeviceID         string
	AnchorEpochID    string
	ArtifactType     ArtifactType
	RefusalStatus    int
	Reason           string
	Count            int
	FirstRefusedAtMS int64
	LastRefusedAtMS  int64
	FirstDigest      string
	LatestDigest     string
}

// DeviceDeliveryStatus is one device's lane whose delivery is not clean.
type DeviceDeliveryStatus struct {
	DeviceID string
	Lane     Lane
	// Pending is that lane's queued artifacts.
	Pending int
	State   string
	// Held is set exactly when State is DeviceHeld.
	Held *HeldStatus
}

// HeldStatus identifies a held head. Every field is an identifier or a closed
// vocabulary value; none names an endpoint, path or credential.
type HeldStatus struct {
	QueueRecord    string
	ArtifactDigest string
	ArtifactType   ArtifactType
	RefusalStatus  int
	Reason         string
	FirstHeldAt    time.Time
	Acknowledged   bool
	Persisted      bool
}

func (w *DeliveryWorker) Status() DeliveryStatus {
	if w == nil {
		return DeliveryStatus{}
	}
	// One snapshot of the counts, so the listed lanes never sum to more than
	// the total.
	snapshot := w.queue.statusSnapshot()
	total, counts := snapshot.pending, snapshot.lanes
	status := DeliveryStatus{Pending: total}
	w.mu.Lock()
	lanes := make([]*deliveryLane, 0, len(w.lanes))
	for _, l := range w.lanes {
		lanes = append(lanes, l)
	}
	w.mu.Unlock()
	sort.Slice(lanes, func(i, j int) bool {
		if lanes[i].device != lanes[j].device {
			return lanes[i].device < lanes[j].device
		}
		return lanes[i].lane < lanes[j].lane
	})
	listed := 0
	heldAll := true
	for _, l := range lanes {
		pending := counts[l.key()]
		v := l.mu.View()
		entry := l.laneState(v, pending)
		if v.lastError != "" && v.lastFailureAt.After(status.LastFailureAt) {
			status.LastFailureAt, status.LastError = v.lastFailureAt, v.lastError
		}
		if entry.State != "" {
			status.Devices = append(status.Devices, entry)
			listed += entry.Pending
			heldAll = heldAll && entry.State == DeviceHeld
			if entry.Held != nil && status.Held == nil {
				status.Held = entry.Held
			}
		}
	}
	// A lane with queued artifacts but no entry, including one with no lane
	// object yet, is delivering cleanly, so its artifacts are unrepresented
	// and the gateway is not blocked.
	status.Blocked = total > 0 && listed == total && heldAll
	status.Faults = w.faults.Active()
	// reprovisioning_required and stopped_custody_full are read from the
	// queue's durable state: raised exactly while stopped custody is held,
	// and while it is at or beyond a bound (gateway-evidence-carriage/v1).
	if len(snapshot.stopped) > 0 {
		status.Faults = append(status.Faults, faults.ReprovisioningRequired)
	}
	if snapshot.stoppedFull {
		status.Faults = append(status.Faults, faults.StoppedCustodyFull)
	}
	// return_path_incompatible is read from the return store's durable
	// state: raised exactly while it keeps an artifact outside every lane.
	if sink, ok := w.sink.(*DurableAuthoritySink); ok && sink.KeepsIncompatible() {
		status.Faults = append(status.Faults, faults.ReturnPathIncompatible)
	}
	sort.Strings(status.Faults)
	status.Incidents = snapshot.incidents
	status.StoppedCustody = snapshot.stopped
	status.Degraded = len(status.Faults) > 0 || len(status.Devices) > 0 || len(status.Incidents) > 0 ||
		len(status.StoppedCustody) > 0
	return status
}
