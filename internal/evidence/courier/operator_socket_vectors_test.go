// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/evidence/faults"
	"github.com/ori-platform/ori-gateway/internal/operatorsocket"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// socketIncident is an incident as the operator-socket corpus states the
// store's content.
type socketIncident struct {
	operatorsocket.Key
	Members          []string                        `json:"members"`
	FirstRefusedAtMS int64                           `json:"first_refused_at_ms"`
	LastRefusedAtMS  int64                           `json:"last_refused_at_ms"`
	Acknowledgement  *operatorsocket.Acknowledgement `json:"acknowledgement"`
}

type socketCorpus struct {
	Contract    string         `json:"contract"`
	Description string         `json:"description"`
	Bound       int            `json:"bound"`
	PageSizes   map[string]int `json:"page_sizes"`
	Codes       []string       `json:"codes"`
	Cases       []struct {
		ID          string           `json:"id"`
		Description string           `json:"description"`
		Incidents   []socketIncident `json:"incidents"`
		Steps       []struct {
			Archive *struct {
				Incident operatorsocket.Key `json:"incident"`
				Member   string             `json:"member"`
				AtMS     int64              `json:"at_ms"`
			} `json:"archive"`
			RequestB64 []byte          `json:"request_b64"`
			CallerUID  *uint32         `json:"caller_uid"`
			Stopping   bool            `json:"stopping"`
			Store      string          `json:"store"`
			AtMS       int64           `json:"at_ms"`
			Answer     json.RawMessage `json:"answer"`
		} `json:"steps"`
		FinalIncidents []socketIncident `json:"final_incidents"`
	} `json:"cases"`
}

// TestTheOperatorSocketCorpus replays gateway-operator-socket/v1's corpus:
// each step's request bytes, as one connection's, are answered by the
// socket's server over the real outbound queue, with the step's caller, stop,
// store condition and clock, and archives between steps are committed by the
// queue's own archive path. Each answer, and the store's incidents at the
// end, must be the corpus's; error.detail is diagnostic text and is not
// compared.
func TestTheOperatorSocketCorpus(t *testing.T) {
	raw, err := specvectors.Read("gateway-operator-socket/vectors/incidents-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus socketCorpus
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&corpus); err != nil {
		t.Fatalf("decode the corpus: %v", err)
	}
	if corpus.Contract != "gateway-operator-socket/v1" || corpus.Bound != operatorsocket.MaxRequestBytes ||
		corpus.PageSizes["incidents"] != operatorsocket.IncidentsPageSize || corpus.PageSizes["incident_members"] != operatorsocket.MembersPageSize {
		t.Fatalf("the corpus's parameters are not this server's: %s %d %v", corpus.Contract, corpus.Bound, corpus.PageSizes)
	}
	if want := []string{operatorsocket.CodePayloadTooLarge, operatorsocket.CodeInvalidArguments, operatorsocket.CodeUnauthenticated,
		operatorsocket.CodeStopping, operatorsocket.CodeStoreUnavailable, operatorsocket.CodeUnknownIncident, operatorsocket.CodeInternalError}; !slices.Equal(corpus.Codes, want) {
		t.Fatalf("codes %v, want %v", corpus.Codes, want)
	}
	if len(corpus.Cases) == 0 {
		t.Fatal("no cases")
	}
	checked := 0
	defer func() {
		if checked < 80 {
			t.Errorf("the client's reading checked only %d of the corpus's answers", checked)
		}
	}()
	for _, tc := range corpus.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			var nowMS int64
			recorder := faults.NewRecorder()
			q, err := OpenDurableQueue(QueueOptions{
				Directory: filepath.Join(t.TempDir(), "outbound"), MaxItems: 10, MaxBytes: 1 << 20,
				Faults: recorder, FaultSource: "outbound",
				Now: func() time.Time { return time.UnixMilli(nowMS) },
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, incident := range tc.Incidents {
				seedSocketIncident(t, q, incident, &nowMS)
			}
			var stopping bool
			var atMS int64
			server := &operatorsocket.Server{
				Store: q.OperatorStore(),
				Now:   func() time.Time { return time.UnixMilli(atMS) },
				Admit: func() (func(), bool) { return func() {}, !stopping },
			}
			for i, step := range tc.Steps {
				if step.Archive != nil {
					nowMS = step.Archive.AtMS
					q.mu.Lock()
					err := q.archiveMemberLocked(socketKeyRecord(step.Archive.Incident), step.Archive.Member)
					q.mu.Unlock()
					if err != nil {
						t.Fatalf("step %d archive: %v", i, err)
					}
					continue
				}
				stopping, atMS = step.Stopping, step.AtMS
				q.renameFile, q.syncDirectory = nil, nil
				switch step.Store {
				case "readable":
					recorder.Note(faults.StoreUnavailable, "outbound", nil)
				case "unreadable":
					recorder.Note(faults.StoreUnavailable, "outbound", errors.New("the corpus's store cannot be read"))
				case "write_fails_unrecorded":
					recorder.Note(faults.StoreUnavailable, "outbound", nil)
					q.renameFile = func(string, string) error { return errors.New("the corpus's write fails before it lands") }
				case "write_fails_recorded":
					recorder.Note(faults.StoreUnavailable, "outbound", nil)
					q.syncDirectory = func(string) error { return errors.New("the corpus's write fails after it lands") }
				default:
					t.Fatalf("step %d: store %q the harness cannot express", i, step.Store)
				}
				peer := operatorsocket.Peer{}
				if step.CallerUID != nil {
					peer = operatorsocket.Peer{Known: true, UID: *step.CallerUID}
				}
				request, terminated := operatorsocket.ReadRequest(bytes.NewReader(step.RequestB64))
				answer := server.Answer(request, terminated, peer)
				if len(answer) > operatorsocket.MaxRequestBytes {
					t.Errorf("step %d: the answer is %d bytes, over the bound", i, len(answer))
				}
				if diff := compareSocketAnswer(answer, step.Answer); diff != "" {
					t.Fatalf("step %d: %s", i, diff)
				}
				// Every answer the gateway gives a well-formed request is one
				// the client's strict reading accepts, as what it is.
				if terminated && operatorsocket.CheckRequest(request) == nil {
					checked++
					ok, code, err := operatorsocket.CheckAnswer(request, answer)
					var want struct {
						OK    bool `json:"ok"`
						Error struct {
							Code string `json:"code"`
						} `json:"error"`
					}
					_ = json.Unmarshal(step.Answer, &want)
					if err != nil || ok != want.OK || code != want.Error.Code {
						t.Fatalf("step %d: the client reads the gateway's answer as ok=%v code=%q err=%v\n %s", i, ok, code, err, answer)
					}
				}
			}
			q.renameFile, q.syncDirectory = nil, nil
			got := q.Incidents()
			slices.SortFunc(got, func(a, b IncidentRecord) int {
				return operatorsocket.Compare(operatorEntry(a).Key, operatorEntry(b).Key)
			})
			want := slices.Clone(tc.FinalIncidents)
			slices.SortFunc(want, func(a, b socketIncident) int { return operatorsocket.Compare(a.Key, b.Key) })
			if len(got) != len(want) {
				t.Fatalf("final: %d incidents, want %d", len(got), len(want))
			}
			for i := range want {
				g := socketIncident{
					Key: operatorEntry(got[i]).Key, Members: got[i].Members,
					FirstRefusedAtMS: got[i].FirstRefusedAtMS, LastRefusedAtMS: got[i].LastRefusedAtMS,
					Acknowledgement: got[i].Acknowledgement,
				}
				if !reflect.DeepEqual(g, want[i]) {
					t.Fatalf("final incident %d:\n got %+v\nwant %+v", i, g, want[i])
				}
			}
		})
	}
}

func socketKeyRecord(key operatorsocket.Key) IncidentRecord {
	return IncidentRecord{
		V: incidentRecordVersion, DeviceID: key.DeviceID, AnchorEpochID: key.AnchorEpochID,
		ArtifactType: ArtifactType(key.ArtifactType), RefusalStatus: key.RefusalStatus, Reason: key.Reason,
	}
}

// seedSocketIncident commits an incident as the corpus states it, through the
// queue's own archive path: the first member at its first refusal, the rest
// at its last, then any acknowledgement it holds, as written.
func seedSocketIncident(t *testing.T, q *DurableQueue, incident socketIncident, nowMS *int64) {
	t.Helper()
	q.mu.Lock()
	defer q.mu.Unlock()
	for i, member := range incident.Members {
		*nowMS = incident.LastRefusedAtMS
		if i == 0 {
			*nowMS = incident.FirstRefusedAtMS
		}
		if err := q.archiveMemberLocked(socketKeyRecord(incident.Key), member); err != nil {
			t.Fatalf("seed %v: %v", incident.Key, err)
		}
	}
	if incident.Acknowledgement == nil {
		return
	}
	name := socketKeyRecord(incident.Key).name()
	record := q.incidents[name]
	ack := *incident.Acknowledgement
	record.Acknowledgement = &ack
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.writeFileAtomic(name, encoded); err != nil {
		t.Fatal(err)
	}
	q.incidents[name] = record
}

// compareSocketAnswer compares an answer with the corpus's, as JSON values,
// with any error.detail removed; it returns "" when they agree.
func compareSocketAnswer(got []byte, want json.RawMessage) string {
	var g, w map[string]any
	if err := json.Unmarshal(got, &g); err != nil {
		return "the answer is not JSON: " + string(got)
	}
	if err := json.Unmarshal(want, &w); err != nil {
		return "the corpus's answer is not JSON"
	}
	if e, ok := g["error"].(map[string]any); ok {
		if _, ok := e["detail"].(string); !ok {
			return "a refusal without a detail string"
		}
		delete(e, "detail")
	}
	if !reflect.DeepEqual(g, w) {
		return "answer\n " + string(got) + "\nwant\n " + string(want)
	}
	return ""
}
