// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// siteHealthVectors is the gateway-evidence-carriage/v1 site-health corpus,
// decoded strictly: a section or field the corpus gains that this harness does
// not model fails the test. The projection cases are the oracle's, in the
// command package, which reads them from the same file.
type siteHealthVectors struct {
	Contract       string            `json:"contract"`
	Note           string            `json:"note"`
	Cases          []json.RawMessage `json:"cases"`
	LastErrorCases []struct {
		Name      string `json:"name"`
		Status    int    `json:"status"`
		Reason    string `json:"reason"`
		LastError string `json:"last_error"`
		Valid     bool   `json:"valid"`
	} `json:"last_error_cases"`
	IncidentSequences []struct {
		Name  string `json:"name"`
		Steps []struct {
			Event         string `json:"event"`
			DeviceID      string `json:"device_id"`
			AnchorEpochID string `json:"anchor_epoch_id"`
			ArtifactType  string `json:"artifact_type"`
			RefusalStatus int    `json:"refusal_status"`
			Reason        string `json:"reason"`
			Digest        string `json:"digest"`
			AtMS          int64  `json:"at_ms"`
			// Key is an acknowledge step's incident coalescing key.
			Key    []json.RawMessage `json:"key"`
			Expect json.RawMessage   `json:"expect"`
		} `json:"steps"`
	} `json:"incident_sequences"`
}

func loadSiteHealthVectors(t *testing.T) siteHealthVectors {
	t.Helper()
	raw, err := specvectors.Read("gateway-evidence-carriage/vectors/site-health-evidence-delivery.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc siteHealthVectors
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&doc); err != nil {
		t.Fatalf("decode the site-health corpus: %v", err)
	}
	return doc
}

// lastErrorPins are the last_error cases this courier does not yet satisfy.
var lastErrorPins = map[string]vectorPin{}

// TestLastErrorVectors drives each refusal through the courier and reads the
// last_error it records: a conforming case must record exactly its value, and
// a non-conforming case's value must never be recorded for that refusal.
func TestLastErrorVectors(t *testing.T) {
	doc := loadSiteHealthVectors(t)
	names := make([]string, 0, len(doc.LastErrorCases))
	for _, tc := range doc.LastErrorCases {
		names = append(names, tc.Name)
	}
	checkPinsExist(t, lastErrorPins, names)
	const device = "site-a-edge-01"
	for _, tc := range doc.LastErrorCases {
		t.Run(tc.Name, func(t *testing.T) {
			outcome := "refused"
			if tc.Status == http.StatusServiceUnavailable {
				outcome = "pending"
			}
			payload := deviceCheckpoint(device, 1)
			digest := payloadDigest(payload)
			channel, err := NewHTTPChannel(HTTPChannelOptions{
				Endpoint: fakeAuthorityURL, ClientID: "site-a-gateway",
				Secret: "evidence-ingest-secret-with-at-least-32-bytes",
				HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					return vectorHTTPResponse(tc.Status, "json", &outcome, tc.Reason, true, false, "", digest, nil, nil, nil), nil
				})},
			})
			if err != nil {
				t.Fatal(err)
			}
			q := openTestQueue(t, 10, 1<<24)
			if _, err := q.Enqueue(ArtifactCheckpoint, payload); err != nil {
				t.Fatal(err)
			}
			worker, err := NewDeliveryWorker(q, channel, &stagingSink{}, DeliveryWorkerOptions{
				RetryInterval: time.Hour, BlockedReminderInterval: time.Hour, Logger: slog.New(slog.DiscardHandler),
			})
			if err != nil {
				t.Fatal(err)
			}
			running := startWorker(t, worker)
			waitFor(t, "the refusal recorded", func() bool { return worker.Status().LastError != "" })
			running.stop()
			recorded := worker.Status().LastError
			observed := ""
			switch {
			case tc.Valid && recorded != tc.LastError:
				observed = fmt.Sprintf("recorded %s, want %s", recorded, tc.LastError)
			case !tc.Valid && recorded == tc.LastError:
				observed = fmt.Sprintf("recorded the non-conforming %s", recorded)
			}
			checkPin(t, lastErrorPins, tc.Name, observed)
		})
	}
}

// incidentSequencePins are the incident sequences this courier does not yet
// satisfy. gateway-evidence-carriage/v1 defines no operator acknowledgement
// surface, so a sequence that acknowledges an incident cannot run here.
var incidentSequencePins = map[string]vectorPin{
	"a new refusal after acknowledgement reopens the incident with its first fields unchanged": {
		Requirement: "missing_requirement:incident-acknowledgement",
		Issue:       "https://github.com/ori-platform/ori-gateway/issues/101",
		Observed:    "step 1 acknowledge: no acknowledgement surface; 1 incidents projected, want 0",
	},
	"acknowledgement changes alert visibility only": {
		Requirement: "missing_requirement:incident-acknowledgement",
		Issue:       "https://github.com/ori-platform/ori-gateway/issues/101",
		Observed:    "step 2 acknowledge: no acknowledgement surface; 1 incidents projected, want 0",
	},
}

// vectorIncident is an incident as the corpus states it.
type vectorIncident struct {
	DeviceID         string `json:"device_id"`
	AnchorEpochID    string `json:"anchor_epoch_id"`
	ArtifactType     string `json:"artifact_type"`
	RefusalStatus    int    `json:"refusal_status"`
	Reason           string `json:"reason"`
	Count            int    `json:"count"`
	FirstRefusedAtMS int64  `json:"first_refused_at_ms"`
	LastRefusedAtMS  int64  `json:"last_refused_at_ms"`
	FirstDigest      string `json:"first_digest"`
	LatestDigest     string `json:"latest_digest"`
}

// TestIncidentSequences drives each sequence through the courier: every
// archive is a distinct artifact for each distinct corpus digest, refused by
// the authority with a verified retention at the step's time, delivered by
// the worker and archived; a restart reopens the queue under a new worker.
// After each step with an expectation it compares the worker's status, the
// source of the site-health projection, with the step's incidents, and the
// queue's kept member digests with its members.
func TestIncidentSequences(t *testing.T) {
	doc := loadSiteHealthVectors(t)
	names := make([]string, 0, len(doc.IncidentSequences))
	for _, seq := range doc.IncidentSequences {
		names = append(names, seq.Name)
	}
	checkPinsExist(t, incidentSequencePins, names)
	const secret = "evidence-ingest-secret-with-at-least-32-bytes"
	type answer struct {
		status    int
		reason    string
		retention json.RawMessage
	}
	for _, seq := range doc.IncidentSequences {
		t.Run(seq.Name, func(t *testing.T) {
			var nowMS atomic.Int64
			dir := filepath.Join(t.TempDir(), "queue")
			open := func() *DurableQueue {
				q, err := OpenDurableQueue(QueueOptions{
					Directory: dir, MaxItems: 10, MaxBytes: 1 << 24,
					Now: func() time.Time { return time.UnixMilli(nowMS.Load()) },
				})
				if err != nil {
					t.Fatal(err)
				}
				return q
			}
			var mu sync.Mutex
			answers := map[string]answer{}
			channel, err := NewHTTPChannel(HTTPChannelOptions{
				Endpoint: fakeAuthorityURL, ClientID: "site-a-gateway", Secret: secret,
				HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					body, err := io.ReadAll(req.Body)
					if err != nil {
						return nil, err
					}
					digest := payloadDigest(body)
					mu.Lock()
					a, ok := answers[digest]
					mu.Unlock()
					if !ok {
						return nil, errors.New("no answer for this artifact")
					}
					retained := "refused_retained"
					return vectorHTTPResponse(a.status, "json", &retained, a.reason, true, false, "", digest, nil, nil, a.retention), nil
				})},
			})
			if err != nil {
				t.Fatal(err)
			}
			var q *DurableQueue
			var running *runningWorker
			var worker *DeliveryWorker
			start := func() {
				q = open()
				worker, err = NewDeliveryWorker(q, channel, &stagingSink{}, DeliveryWorkerOptions{
					RetryInterval: time.Hour, BlockedReminderInterval: time.Hour, Logger: slog.New(slog.DiscardHandler),
				})
				if err != nil {
					t.Fatal(err)
				}
				running = startWorker(t, worker)
			}
			start()

			// Each distinct corpus digest stands for one distinct artifact;
			// toVector maps an artifact's real digest back to it.
			payloads := map[string][]byte{}
			toVector := map[string]string{}
			// members is, per coalescing key, the distinct corpus digests
			// archived under it, in archive order.
			members := map[string][]string{}
			observed := ""
			for i, step := range seq.Steps {
				switch step.Event {
				case "acknowledge":
					var expect struct {
						Incidents []json.RawMessage `json:"incidents"`
					}
					if err := json.Unmarshal(step.Expect, &expect); err != nil {
						t.Fatal(err)
					}
					observed = fmt.Sprintf("step %d acknowledge: no acknowledgement surface; %d incidents projected, want %d",
						i, len(worker.Status().Incidents), len(expect.Incidents))
				case "restart":
					running.stop()
					start()
				case "archive":
					kind := ArtifactType(step.ArtifactType)
					payload, ok := payloads[step.Digest]
					if !ok {
						n := len(payloads) + 1
						switch kind {
						case ArtifactCheckpoint:
							payload = fmt.Appendf(nil, `{"v":1,"anchor_epoch_id":%q,"device_id":%q,"high_water_seq":%d,"signature":"ed25519:opaque"}`, step.AnchorEpochID, step.DeviceID, n)
						case ArtifactDeliveryEnvelope:
							payload = fmt.Appendf(nil, `{"v":1,"anchor_epoch_id":%q,"device_id":%q,"local_seq":%d,"signature":"ed25519:opaque"}`, step.AnchorEpochID, step.DeviceID, n)
						default:
							t.Fatalf("artifact type %q the harness cannot express", step.ArtifactType)
						}
						payloads[step.Digest] = payload
						toVector[payloadDigest(payload)] = step.Digest
					}
					key := incidentKey(step.DeviceID, step.AnchorEpochID, step.ArtifactType, step.RefusalStatus, step.Reason)
					if !slices.Contains(members[key], step.Digest) {
						members[key] = append(members[key], step.Digest)
					}
					// The authority retained the refusal: its retention verifies.
					retention := signedRetention(t, "verified", step.RefusalStatus, step.Reason, kind, payload, secret)
					mu.Lock()
					answers[payloadDigest(payload)] = answer{status: step.RefusalStatus, reason: step.Reason, retention: retention}
					mu.Unlock()
					nowMS.Store(step.AtMS)
					if _, err := q.Enqueue(kind, payload); err != nil {
						t.Fatal(err)
					}
					handOff(worker, step.DeviceID)
					waitFor(t, "the retained refusal archived", func() bool { return q.Len() == 0 })
				default:
					t.Fatalf("event %q the harness cannot express", step.Event)
				}
				if observed != "" {
					break
				}
				if len(step.Expect) == 0 {
					continue
				}
				if observed = incidentDeviation(t, i, step.Expect, worker.Status(), q.Incidents(), toVector, members); observed != "" {
					break
				}
			}
			running.stop()
			checkPin(t, incidentSequencePins, seq.Name, observed)
		})
	}
}

func incidentKey(device, epoch, kind string, status int, reason string) string {
	raw, _ := json.Marshal([]any{device, epoch, kind, status, reason})
	return string(raw)
}

// incidentDeviation compares one step's expectation with the courier: the
// status's incidents, translated to the corpus's digests, and the kept
// members per key. An archived refusal is never pending, held or blocking,
// and an incident degrades the courier. It returns "" when they agree.
func incidentDeviation(t *testing.T, step int, rawExpect json.RawMessage, status DeliveryStatus, kept []IncidentRecord, toVector map[string]string, members map[string][]string) string {
	t.Helper()
	var expect struct {
		Incidents  []vectorIncident     `json:"incidents"`
		RawMembers [][2]json.RawMessage `json:"members"`
	}
	decoder := json.NewDecoder(bytes.NewReader(rawExpect))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&expect); err != nil {
		t.Fatalf("step %d: decode the expectation: %v", step, err)
	}
	vector := func(digest string) string {
		if mapped, ok := toVector[digest]; ok {
			return mapped
		}
		return digest
	}
	got := make([]vectorIncident, 0, len(status.Incidents))
	for _, incident := range status.Incidents {
		got = append(got, vectorIncident{
			DeviceID: incident.DeviceID, AnchorEpochID: incident.AnchorEpochID, ArtifactType: string(incident.ArtifactType),
			RefusalStatus: incident.RefusalStatus, Reason: incident.Reason, Count: incident.Count,
			FirstRefusedAtMS: incident.FirstRefusedAtMS, LastRefusedAtMS: incident.LastRefusedAtMS,
			FirstDigest: vector(incident.FirstDigest), LatestDigest: vector(incident.LatestDigest),
		})
	}
	if expect.Incidents == nil {
		expect.Incidents = []vectorIncident{}
	}
	if !reflect.DeepEqual(got, expect.Incidents) {
		return fmt.Sprintf("step %d: incidents %+v, want %+v", step, got, expect.Incidents)
	}
	if status.Pending != 0 || status.Blocked || len(status.Devices) != 0 || status.Degraded != (len(got) > 0) {
		return fmt.Sprintf("step %d: pending %d, blocked %v, %d device entries, degraded %v beside %d incidents",
			step, status.Pending, status.Blocked, len(status.Devices), status.Degraded, len(got))
	}
	want := map[string]int{}
	for _, entry := range expect.RawMembers {
		var key []any
		var count int
		if err := json.Unmarshal(entry[0], &key); err != nil || len(key) != 5 {
			t.Fatalf("step %d: member key %s", step, entry[0])
		}
		if err := json.Unmarshal(entry[1], &count); err != nil {
			t.Fatalf("step %d: member count %s", step, entry[1])
		}
		canonical, _ := json.Marshal(key)
		want[string(canonical)] = count
	}
	have := map[string]int{}
	for _, incident := range kept {
		key := incidentKey(incident.DeviceID, incident.AnchorEpochID, string(incident.ArtifactType), incident.RefusalStatus, incident.Reason)
		have[key] = len(incident.Members)
		// Every member stays enumerable: the kept digests are exactly the
		// distinct artifacts archived under the key, in archive order.
		mapped := make([]string, 0, len(incident.Members))
		for _, digest := range incident.Members {
			mapped = append(mapped, vector(digest))
		}
		if !slices.Equal(mapped, members[key]) {
			return fmt.Sprintf("step %d: members of %s are %v, want %v", step, key, mapped, members[key])
		}
	}
	if !maps.Equal(have, want) {
		return fmt.Sprintf("step %d: member counts %v, want %v", step, have, want)
	}
	return ""
}
