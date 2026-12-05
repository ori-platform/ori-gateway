// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// rawLocalDetail stands for whatever detail a local failure's own error
// carries, a path among it; it must never reach a log line or the status.
const rawLocalDetail = "/var/lib/ori/entropy: device not ready"

// localFailureChannel is a real HTTP channel whose transport counts the
// requests that reach it.
func localFailureChannel(t *testing.T, opts HTTPChannelOptions) (*HTTPChannel, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	opts.Endpoint, opts.ClientID = fakeAuthorityURL, "site-a-gateway"
	opts.Secret = "evidence-ingest-secret-with-at-least-32-bytes"
	opts.HTTPClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return nil, errors.New("the channel must not be contacted")
	})}
	channel, err := NewHTTPChannel(opts)
	if err != nil {
		t.Fatal(err)
	}
	return channel, &calls
}

// Every failure that ends an attempt before the channel is contacted is a
// local failure with its closed cause, recorded delivery_pending, never a
// channel condition (gateway-evidence-carriage/v1, last_error). A preimage
// failure takes the same path, but no input the channel builds a preimage from
// makes canonicalisation fail, so no case here reaches it.
func TestLocalDeliveryFailuresAreNeverAChannelCondition(t *testing.T) {
	failingNonce := func([]byte) error { return errors.New(rawLocalDetail) }
	zeroClock := func() time.Time { return time.UnixMilli(0) }
	for _, tc := range []struct {
		cause    string
		opts     HTTPChannelOptions
		ctx      context.Context
		artifact QueuedArtifact
	}{
		{localCauseNonce, HTTPChannelOptions{Nonce: failingNonce}, context.Background(), QueuedArtifact{Type: ArtifactCheckpoint, Payload: checkpointBytes(1)}},
		{localCauseClockOutOfRange, HTTPChannelOptions{Now: zeroClock}, context.Background(), QueuedArtifact{Type: ArtifactCheckpoint, Payload: checkpointBytes(1)}},
		{localCauseClockOutOfRange, HTTPChannelOptions{Now: func() time.Time { return time.UnixMilli(1 << 53) }}, context.Background(), QueuedArtifact{Type: ArtifactCheckpoint, Payload: checkpointBytes(1)}},
		// A request cannot be built without a context.
		{localCauseRequest, HTTPChannelOptions{}, nil, QueuedArtifact{Type: ArtifactCheckpoint, Payload: checkpointBytes(1)}},
	} {
		t.Run(tc.cause, func(t *testing.T) {
			channel, calls := localFailureChannel(t, tc.opts)
			_, err := channel.Deliver(tc.ctx, tc.artifact) //nolint:staticcheck // a nil context is the request-construction failure under test
			local, ok := errors.AsType[*localDeliveryError](err)
			if !ok || local.cause != tc.cause {
				t.Fatalf("Deliver = %v, want a local failure with cause %s", err, tc.cause)
			}
			if !errors.Is(err, errLocalDelivery) || errors.Is(err, ErrUnrecognisedOutcome) {
				t.Fatalf("Deliver = %v, want only a local failure", err)
			}
			if got := safeFailureReason(err); got != "delivery_pending" {
				t.Fatalf("recorded %s, want delivery_pending", got)
			}
			if calls.Load() != 0 {
				t.Fatalf("the channel was contacted %d times", calls.Load())
			}
		})
	}
}

// Through the worker, a local failure leaves the head queued and backing off,
// records delivery_pending, and logs its closed cause without the error's own
// text, a path or the endpoint.
func TestALocalDeliveryFailureBacksOffAndLogsOnlyItsCause(t *testing.T) {
	for _, tc := range []struct {
		cause string
		opts  HTTPChannelOptions
	}{
		{localCauseNonce, HTTPChannelOptions{Nonce: func([]byte) error { return errors.New(rawLocalDetail) }}},
		{localCauseClockOutOfRange, HTTPChannelOptions{Now: func() time.Time { return time.UnixMilli(-1) }}},
	} {
		t.Run(tc.cause, func(t *testing.T) {
			channel, calls := localFailureChannel(t, tc.opts)
			q := openTestQueue(t, 10, 1<<20)
			if _, err := q.Enqueue(ArtifactCheckpoint, checkpointBytes(1)); err != nil {
				t.Fatal(err)
			}
			logs := &syncBuffer{}
			worker, err := NewDeliveryWorker(q, channel, &fakeAuthoritySink{}, DeliveryWorkerOptions{
				RetryInterval: time.Hour, BlockedReminderInterval: time.Hour, Logger: slog.New(slog.NewJSONHandler(logs, nil)),
			})
			if err != nil {
				t.Fatal(err)
			}
			running := startWorker(t, worker)
			waitFor(t, "the local failure recorded", func() bool { return worker.Status().LastError != "" })
			running.stop()
			status := worker.Status()
			entry, ok := laneEntry(worker, LaneKey{Device: "site-a-edge-01", Lane: LaneEvidence})
			if status.LastError != "delivery_pending" || !ok || entry.State != DeviceBackingOff || q.Len() != 1 || calls.Load() != 0 {
				t.Fatalf("status = %+v, lane = %+v, queued %d, channel contacted %d times", status, entry, q.Len(), calls.Load())
			}
			found := false
			for line := range strings.SplitSeq(strings.TrimSpace(logs.String()), "\n") {
				var record map[string]any
				if err := json.Unmarshal([]byte(line), &record); err != nil {
					t.Fatalf("log line %q: %v", line, err)
				}
				if record["msg"] == "evidence delivery not attempted: a local failure before the channel" {
					found = found || record["cause"] == tc.cause
				}
			}
			if !found {
				t.Fatalf("no log line names the cause %s:\n%s", tc.cause, logs.String())
			}
			for _, forbidden := range []string{rawLocalDetail, "/var/lib", "authority.invalid", "https://", "integer zone", "evidence-ingest-secret"} {
				if strings.Contains(logs.String(), forbidden) {
					t.Fatalf("the log carries %q:\n%s", forbidden, logs.String())
				}
			}
		})
	}
}
