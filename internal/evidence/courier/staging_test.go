// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/evidence/faults"
)

// stagingSink is an authority sink whose durable write can be made to fail
// and then recover while the worker runs.
type stagingSink struct {
	mu   sync.Mutex
	fail bool
	// failAt fails the failAt'th write once, counting from 1.
	failAt int
	calls  int
	stored []AuthorityArtifact
}

func (s *stagingSink) Store(_ context.Context, artifact AuthorityArtifact) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.fail || s.calls == s.failAt {
		return errors.New("the staging store refused the write")
	}
	s.stored = append(s.stored, artifact)
	return nil
}

func (s *stagingSink) setFail(fail bool) {
	s.mu.Lock()
	s.fail = fail
	s.mu.Unlock()
}

func (s *stagingSink) types() []AuthorityArtifactType {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]AuthorityArtifactType, 0, len(s.stored))
	for _, artifact := range s.stored {
		out = append(out, artifact.Type)
	}
	return out
}

func (s *stagingSink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.stored)
}

// TestAnAcceptanceIsNotRetiredUntilItsReturnedArtifactsAreStaged drives the
// courier's delivery path: a 200 whose returned receipt cannot be durably
// staged keeps the envelope queued, backs off with the outcome recorded
// unrecognised, and reports the device as not clean; nothing about it reads as
// success. Once staging recovers, the retry stages the receipt and only then
// retires the envelope.
func TestAnAcceptanceIsNotRetiredUntilItsReturnedArtifactsAreStaged(t *testing.T) {
	const device = "site-a-edge-01"
	payload := deviceEnvelope(device, 1)
	digest := payloadDigest(payload)
	receipt := validReceiptBytes(device, 1, 1)
	accepted := "accepted"
	channel, err := NewHTTPChannel(HTTPChannelOptions{
		Endpoint: fakeAuthorityURL, ClientID: "site-a-gateway",
		Secret: "evidence-ingest-secret-with-at-least-32-bytes",
		HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return vectorHTTPResponse(http.StatusOK, "json", &accepted, "", true, false, "", digest, receipt, nil, nil), nil
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	q := openTestQueue(t, 10, 1<<24)
	if _, err := q.Enqueue(ArtifactDeliveryEnvelope, payload); err != nil {
		t.Fatal(err)
	}
	sink := &stagingSink{fail: true}
	worker, err := NewDeliveryWorker(q, channel, sink, DeliveryWorkerOptions{
		RetryInterval: 200 * time.Millisecond, BlockedReminderInterval: time.Hour,
		Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	running := startWorker(t, worker)
	waitFor(t, "the staging failure", func() bool { return worker.Status().LastError != "" })

	if q.Len() != 1 {
		t.Fatal("an acceptance whose receipt was not staged retired the envelope")
	}
	status := worker.Status()
	if !status.Degraded || status.Pending != 1 {
		t.Fatalf("status reads as clean after a staging failure: %+v", status)
	}
	entry, ok := laneState(worker, device)
	if !ok || entry.State != DeviceBackingOff {
		t.Fatalf("device state %+v, want backing off", entry)
	}
	if sink.count() != 0 {
		t.Fatal("a failed staging write recorded the artifact")
	}

	sink.setFail(false)
	waitFor(t, "retirement after staging recovers", func() bool { return q.Len() == 0 })
	running.stop()
	if sink.count() != 1 {
		t.Fatalf("%d artifacts staged, want the one receipt", sink.count())
	}
	if status := worker.Status(); status.Degraded || status.Pending != 0 || len(status.Devices) != 0 {
		t.Fatalf("status after the staged retry: %+v", status)
	}
}

// refusalWithReturnSet is an authenticated refusal of digest carrying the
// given authority artifacts in order.
func refusalWithReturnSet(status int, reason, digest string, artifacts ...AuthorityArtifact) *http.Response {
	return responseWithReturnSet(status, "refused", reason, digest, artifacts...)
}

// responseWithReturnSet is a response of the given outcome to digest carrying
// the given authority artifacts in order.
func responseWithReturnSet(status int, outcome, reason, digest string, artifacts ...AuthorityArtifact) *http.Response {
	entries := make([]string, 0, len(artifacts))
	for _, artifact := range artifacts {
		entries = append(entries, fmt.Sprintf(`{"artifact_type":%q,"artifact_b64":%q}`, artifact.Type, base64Std(artifact.Payload)))
	}
	body := fmt.Sprintf(`{"v":1,"outcome":%q,"reason":%q,"retriable":false,"artifact_digest":%q,"authority_artifacts":[%s]}`,
		outcome, reason, digest, strings.Join(entries, ","))
	header := http.Header{"Content-Type": []string{"application/json"}}
	if status == http.StatusTooManyRequests {
		header.Set("Retry-After", "5")
	}
	return &http.Response{StatusCode: status, Header: header,
		Body: io.NopCloser(strings.NewReader(body))}
}

// returnSetRig runs a worker over one queued envelope whose every attempt is
// answered by respond.
func returnSetRig(t *testing.T, sink AuthoritySink, retry time.Duration, respond func(digest string) *http.Response) (*DeliveryWorker, *DurableQueue, *runningWorker) {
	t.Helper()
	payload := deviceEnvelope("site-a-edge-01", 1)
	digest := payloadDigest(payload)
	channel, err := NewHTTPChannel(HTTPChannelOptions{
		Endpoint: fakeAuthorityURL, ClientID: "site-a-gateway",
		Secret: "evidence-ingest-secret-with-at-least-32-bytes",
		HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return respond(digest), nil
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	q := openTestQueue(t, 10, 1<<24)
	if _, err := q.Enqueue(ArtifactDeliveryEnvelope, payload); err != nil {
		t.Fatal(err)
	}
	worker, err := NewDeliveryWorker(q, channel, sink, DeliveryWorkerOptions{
		RetryInterval: retry, BlockedReminderInterval: time.Hour, Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	return worker, q, startWorker(t, worker)
}

// TestARefusalStagesItsReturnSetBeforeItsPolicyApplies: evidence-transport/v2
// carries the device's return set on an authenticated refusal that passed
// device authorisation, and requires every artifact to be durably staged
// before the response is acted on. A 422 unknown_key carrying a receipt
// stages it, then keeps the envelope for the next handoff.
func TestARefusalStagesItsReturnSetBeforeItsPolicyApplies(t *testing.T) {
	const device = "site-a-edge-01"
	receipt := AuthorityArtifact{Type: AuthorityDeliveryReceipt, Payload: validReceiptBytes(device, 1, 1)}
	sink := &stagingSink{}
	worker, q, running := returnSetRig(t, sink, time.Hour, func(digest string) *http.Response {
		return refusalWithReturnSet(http.StatusUnprocessableEntity, "unknown_key", digest, receipt)
	})
	waitFor(t, "the refusal", func() bool { return worker.Status().LastError != "" })
	running.stop()
	entry, _ := laneState(worker, device)
	if entry.State != DeviceWaitingHandoff || sink.count() != 1 || q.Len() != 1 {
		t.Fatalf("state %s, %d staged, %d queued; want waiting_handoff, 1 staged, 1 queued", entry.State, sink.count(), q.Len())
	}
	if got := worker.Status().LastError; got != "channel_receiver_state_refusal" {
		t.Fatalf("last_error = %s, want channel_receiver_state_refusal", got)
	}
}

// TestARefusedEnvelopesReturnSetNeedsNoReceiptCoveringIt: unlike an
// acceptance, a refusal of an envelope returns the device's return set, which
// need not hold a receipt for the refused envelope. A set of one epoch
// confirmation is staged, and the refusal then applies.
func TestARefusedEnvelopesReturnSetNeedsNoReceiptCoveringIt(t *testing.T) {
	const device = "site-a-edge-01"
	confirmation := AuthorityArtifact{Type: AuthorityEpochConfirmation, Payload: validEpochConfirmationBytes(device)}
	sink := &stagingSink{}
	worker, q, running := returnSetRig(t, sink, time.Hour, func(digest string) *http.Response {
		return refusalWithReturnSet(http.StatusUnprocessableEntity, "unknown_key", digest, confirmation)
	})
	waitFor(t, "the refusal", func() bool { return worker.Status().LastError != "" })
	running.stop()
	entry, _ := laneState(worker, device)
	if entry.State != DeviceWaitingHandoff || sink.count() != 1 || q.Len() != 1 {
		t.Fatalf("state %s, %d staged, %d queued; want waiting_handoff, 1 staged, 1 queued", entry.State, sink.count(), q.Len())
	}
}

// TestAReturnSetStagedInPartIsCompletedByTheNextAttempt: when artifact N of a
// refusal's return set cannot be staged, the artifacts before it stay staged,
// the envelope stays queued and backs off as an unrecognised outcome, and no
// refusal transition follows. The next attempt stages what remains, and only
// then is the refusal applied.
func TestAReturnSetStagedInPartIsCompletedByTheNextAttempt(t *testing.T) {
	const device = "site-a-edge-01"
	receipt := AuthorityArtifact{Type: AuthorityDeliveryReceipt, Payload: validReceiptBytes(device, 1, 1)}
	confirmation := AuthorityArtifact{Type: AuthorityEpochConfirmation, Payload: validEpochConfirmationBytes(device)}
	sink := &stagingSink{failAt: 2}
	worker, q, running := returnSetRig(t, sink, 200*time.Millisecond, func(digest string) *http.Response {
		return refusalWithReturnSet(http.StatusUnprocessableEntity, "unknown_key", digest, receipt, confirmation)
	})
	waitFor(t, "the staging failure", func() bool { return worker.Status().LastError != "" })
	entry, _ := laneState(worker, device)
	if entry.State != DeviceBackingOff || q.Len() != 1 || worker.Status().LastError != "runtime_sink_unavailable" {
		t.Fatalf("after artifact 2 failed: state %s, %d queued, last_error %s; want backing_off, 1 queued, runtime_sink_unavailable",
			entry.State, q.Len(), worker.Status().LastError)
	}
	if staged := sink.types(); len(staged) != 1 || staged[0] != AuthorityDeliveryReceipt {
		t.Fatalf("staged %v, want the receipt before the failure kept", staged)
	}
	waitFor(t, "the refusal applied after staging completes", func() bool {
		entry, _ := laneState(worker, device)
		return entry.State == DeviceWaitingHandoff
	})
	running.stop()
	if staged := sink.types(); len(staged) < 2 || staged[len(staged)-1] != AuthorityEpochConfirmation {
		t.Fatalf("staged %v, want the confirmation staged by the next attempt", staged)
	}
	if q.Len() != 1 {
		t.Fatal("a refusal retired the envelope")
	}
}

// TestAHoldFollowsOnlyAStagedReturnSet: a 507 retention_capacity_exhausted
// carrying a return set that cannot be staged is not held; it backs off as an
// unrecognised outcome, writes no hold, and is held once the retry stages it.
func TestAHoldFollowsOnlyAStagedReturnSet(t *testing.T) {
	const device = "site-a-edge-01"
	receipt := AuthorityArtifact{Type: AuthorityDeliveryReceipt, Payload: validReceiptBytes(device, 1, 1)}
	sink := &stagingSink{fail: true}
	worker, q, running := returnSetRig(t, sink, 200*time.Millisecond, func(digest string) *http.Response {
		return refusalWithReturnSet(http.StatusInsufficientStorage, "retention_capacity_exhausted", digest, receipt)
	})
	waitFor(t, "the staging failure", func() bool { return worker.Status().LastError != "" })
	entry, _ := laneState(worker, device)
	head, _ := q.Peek()
	if _, held := q.HoldFor(head.ID); entry.State != DeviceBackingOff || entry.Held != nil || held {
		t.Fatalf("state %s, held %+v, hold record %v; want backing off and no hold", entry.State, entry.Held, held)
	}
	sink.setFail(false)
	waitFor(t, "the hold after staging", func() bool {
		entry, _ := laneState(worker, device)
		return entry.State == DeviceHeld
	})
	running.stop()
	if sink.count() != 1 || q.Len() != 1 || worker.Status().LastError != "channel_capacity_exhausted" {
		t.Fatalf("%d staged, %d queued, last_error %s; want 1, 1, channel_capacity_exhausted",
			sink.count(), q.Len(), worker.Status().LastError)
	}
}

// TestAReturnSetRidesOnlyOnAnAuthorisedRefusal decodes the return set on every
// authenticated refusal that passed device authorisation, and refuses one on
// an unauthenticated 400, which carries no digest, and on a 403, which failed
// device authorisation, as a malformed response; so is one on a pending 429 or
// 503, which carries no return set.
func TestAReturnSetRidesOnlyOnAnAuthorisedRefusal(t *testing.T) {
	const device = "site-a-edge-01"
	payload := deviceEnvelope(device, 1)
	digest := payloadDigest(payload)
	receipt := AuthorityArtifact{Type: AuthorityDeliveryReceipt, Payload: validReceiptBytes(device, 1, 1)}
	for _, tc := range []struct {
		status                 int
		outcome, reason, bound string
		carried                bool
	}{
		{http.StatusBadRequest, "refused", "malformed", digest, true},
		{http.StatusConflict, "refused", "conflict", digest, true},
		{http.StatusUnprocessableEntity, "refused", "unknown_key", digest, true},
		{http.StatusInsufficientStorage, "refused", "retention_capacity_exhausted", digest, true},
		{http.StatusBadRequest, "refused", "malformed", "", false},
		{http.StatusForbidden, "refused", "forbidden", digest, false},
		{http.StatusTooManyRequests, "pending", "rate_limited", digest, false},
		{http.StatusServiceUnavailable, "pending", "unavailable", digest, false},
	} {
		t.Run(fmt.Sprintf("%d %q", tc.status, tc.bound), func(t *testing.T) {
			channel, err := NewHTTPChannel(HTTPChannelOptions{
				Endpoint: fakeAuthorityURL, ClientID: "site-a-gateway",
				Secret: "evidence-ingest-secret-with-at-least-32-bytes",
				HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					return responseWithReturnSet(tc.status, tc.outcome, tc.reason, tc.bound, receipt), nil
				})},
			})
			if err != nil {
				t.Fatal(err)
			}
			result, err := channel.Deliver(context.Background(), QueuedArtifact{Type: ArtifactDeliveryEnvelope, Payload: payload})
			if !tc.carried {
				if !errors.Is(err, ErrUnrecognisedOutcome) {
					t.Fatalf("Deliver = %+v, %v; want an unrecognised outcome", result, err)
				}
				return
			}
			if err != nil || result.Accepted || result.RefusalStatus != tc.status || len(result.AuthorityArtifacts) != 1 ||
				string(result.AuthorityArtifacts[0].Payload) != string(receipt.Payload) {
				t.Fatalf("Deliver = %+v, %v; want the refusal with its return set", result, err)
			}
		})
	}
}

// TestADispositionForALegacyDeviceIsKeptOutsideItsLane holds the boundary for
// a device that does not declare gateway-evidence-carriage/v1: an evidence
// disposition a response returns, whether it accepts or refuses, is staged
// outside every return lane, kept and never forwarded, and raises
// return_path_incompatible. The response's own outcome applies: an acceptance
// retires the envelope and its receipt enters the lane, and a receiver-state
// refusal waits for a handoff.
func TestADispositionForALegacyDeviceIsKeptOutsideItsLane(t *testing.T) {
	const device = "site-a-edge-01"
	disposition := fmt.Appendf(nil, `{"v":1,"device_id":%q,"scope":"epoch","stop":true,"signature":"ed25519:opaque"}`, device)
	for _, outcome := range []string{"accepted", "refused"} {
		t.Run(outcome, func(t *testing.T) {
			payload := deviceEnvelope(device, 1)
			digest := payloadDigest(payload)
			status := http.StatusOK
			if outcome == "refused" {
				status = http.StatusUnprocessableEntity
			}
			channel, err := NewHTTPChannel(HTTPChannelOptions{
				Endpoint: fakeAuthorityURL, ClientID: "site-a-gateway",
				Secret: "evidence-ingest-secret-with-at-least-32-bytes",
				HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					body := fmt.Sprintf(`{"v":1,"outcome":%q,"reason":"unknown_key","retriable":false,"artifact_digest":%q,"authority_artifacts":[{"artifact_type":"evidence_disposition","artifact_b64":%q}]}`,
						outcome, digest, base64Std(disposition))
					if outcome == "accepted" {
						body = fmt.Sprintf(`{"v":1,"outcome":"accepted","reason":"","retriable":false,"artifact_digest":%q,"authority_artifacts":[{"artifact_type":"evidence_disposition","artifact_b64":%q},{"artifact_type":"delivery_receipt","artifact_b64":%q}]}`,
							digest, base64Std(disposition), base64Std(validReceiptBytes(device, 1, 1)))
					}
					return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}},
						Body: io.NopCloser(strings.NewReader(body))}, nil
				})},
			})
			if err != nil {
				t.Fatal(err)
			}
			q := openTestQueue(t, 10, 1<<24)
			if _, err := q.Enqueue(ArtifactDeliveryEnvelope, payload); err != nil {
				t.Fatal(err)
			}
			// The real sink, with no device declaring
			// gateway-evidence-carriage/v1.
			sink, err := OpenDurableAuthoritySink(QueueOptions{Directory: t.TempDir() + "/return", MaxItems: 10, MaxBytes: 1 << 24})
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
			waitFor(t, "the response answered", func() bool { return q.Len() == 0 || worker.Status().LastError != "" })
			running.stop()
			head, inLane := sink.queue.PeekDevice(device)
			if outcome == "accepted" {
				if q.Len() != 0 || sink.Len() != 2 || !inLane || head.Type != artifactDeliveryReceipt {
					t.Fatalf("queued %d, staged %d, lane head %+v; want the envelope retired, both staged, the receipt at the head",
						q.Len(), sink.Len(), head)
				}
			} else {
				entry, ok := laneState(worker, device)
				if q.Len() != 1 || sink.Len() != 1 || inLane || !ok || entry.State != DeviceWaitingHandoff {
					t.Fatalf("queued %d, staged %d, lane head %v, state %+v; want the envelope waiting, the disposition kept",
						q.Len(), sink.Len(), inLane, entry)
				}
			}
			if !slices.Contains(worker.Status().Faults, faults.ReturnPathIncompatible) {
				t.Fatalf("faults %v, want return_path_incompatible", worker.Status().Faults)
			}
		})
	}
}
