// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package appnotice

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/appnotice/appnoticetest"
	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

const corpusDevice = "site-a-edge-01"

// pageBound is lan-app-api/v2's page bound, which the LAN read applies; the
// corpus's reads are replayed under it here.
const pageBound = 50

type run struct {
	FirstSeq int64   `json:"first_seq"`
	LastSeq  int64   `json:"last_seq"`
	Notice   string  `json:"notice"`
	Served   bool    `json:"served"`
	AlertID  *string `json:"alert_id"`
}

type corpus struct {
	Bounds struct {
		Store     int `json:"store"`
		Page      int `json:"page"`
		TextBytes int `json:"text_bytes"`
	} `json:"bounds"`
	LargestBytes struct {
		Notice          int `json:"notice"`
		Acknowledgement int `json:"acknowledgement"`
	} `json:"largest_bytes"`
	DefinedMembers map[string][]string `json:"defined_members"`
	NoticeCases    []struct {
		Name   string          `json:"name"`
		Notice json.RawMessage `json:"notice"`
		Record *string         `json:"record"`
		Answer string          `json:"answer"`
	} `json:"notice_cases"`
	StoreSequences []struct {
		Name        string `json:"name"`
		StoreBefore []run  `json:"store_before"`
		Events      []struct {
			Arrive         json.RawMessage `json:"arrive"`
			StoreAvailable *bool           `json:"store_available"`
			Read           *struct {
				After int64 `json:"after"`
			} `json:"read"`
		} `json:"events"`
		Answers []struct {
			Outcome    string  `json:"outcome"`
			Reason     string  `json:"reason"`
			Seq        *int64  `json:"seq"`
			Seqs       []int64 `json:"seqs"`
			HighestSeq *int64  `json:"highest_seq"`
		} `json:"answers"`
		StoreAfter []run `json:"store_after"`
	} `json:"store_sequences"`
	CursorCases []struct {
		Name          string `json:"name"`
		After         int64  `json:"after"`
		StoreReplaced bool   `json:"store_replaced"`
		HighestSeq    int64  `json:"highest_seq"`
		Detected      bool   `json:"detected"`
		Missed        bool   `json:"new_notices_missed"`
	} `json:"cursor_cases"`
}

func loadCorpus(t *testing.T) corpus {
	t.Helper()
	raw, err := specvectors.Read("app-notice/vectors/app-notice-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var c corpus
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.NoticeCases) == 0 || len(c.StoreSequences) == 0 || len(c.CursorCases) == 0 {
		t.Fatal("the app-notice corpus is empty")
	}
	return c
}

// decodeNumbers decodes a notice as the verifier hands it to check 5: every
// number a json.Number, written as it was.
func decodeNumbers(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

// TestTheStoreBoundsAreTheContracts holds the release constants to the
// corpus's.
func TestTheStoreBoundsAreTheContracts(t *testing.T) {
	c := loadCorpus(t)
	if c.Bounds.Store != MaxPerDevice || c.Bounds.TextBytes != MaxTextBytes || c.Bounds.Page != pageBound {
		t.Fatalf("bounds %+v, want store %d, text %d, page %d", c.Bounds, MaxPerDevice, MaxTextBytes, pageBound)
	}
	for family, size := range map[string]int{
		contracts.FamilyRuntimeAppNotice:    c.LargestBytes.Notice,
		contracts.FamilyRuntimeAppNoticeAck: c.LargestBytes.Acknowledgement,
	} {
		if size > contracts.PayloadMaxima[family] {
			t.Fatalf("%s: the largest payload, %d bytes, is over the maximum", family, size)
		}
	}
}

// TestNoticeCases replays every notice case through check 5, and an
// admitted one through the store.
func TestNoticeCases(t *testing.T) {
	for _, c := range loadCorpus(t).NoticeCases {
		t.Run(c.Name, func(t *testing.T) {
			judged := Judge(decodeNumbers(t, c.Notice), corpusDevice)
			got := "passes"
			switch {
			case !judged.Answered:
				got = "unanswered"
			case judged.Reason != "":
				got = judged.Reason
			}
			if got != c.Answer {
				t.Fatalf("answered %q, want %q", got, c.Answer)
			}
			if got != "passes" {
				return
			}
			// The store holds the record as record_b64 carried it.
			if c.Record == nil || !bytes.Equal(judged.Notice.Record, []byte(*c.Record)) {
				t.Fatalf("held record %q, want the case's record", judged.Notice.Record)
			}
			dir := t.TempDir()
			s := openTestStore(t, dir)
			if outcome, reason, seq := s.Commit(corpusDevice, judged.Notice); outcome != OutcomeAccepted || reason != "" || seq != 1 {
				t.Fatalf("commit %s %q seq %d", outcome, reason, seq)
			}
			page, ok := openTestStore(t, dir).Page(corpusDevice, 0, pageBound)
			if !ok || len(page.Notices) != 1 || !bytes.Equal(page.Notices[0].Record, judged.Notice.Record) {
				t.Fatalf("the record read again from disk: %+v", page)
			}
		})
	}
}

// TestNoticeCasesAreJudgedOnTheTopicsDevice: check 5 reads the device_id
// against the topic's device.
func TestNoticeCasesAreJudgedOnTheTopicsDevice(t *testing.T) {
	c := loadCorpus(t).NoticeCases[0]
	if judged := Judge(decodeNumbers(t, c.Notice), "site-b-edge-09"); judged.Reason != ReasonMalformed {
		t.Fatalf("a notice naming another device: %+v", judged)
	}
}

// sealTestRecord is a notice's record of body for the corpus device, with
// record_id id, as its canonical bytes.
func sealTestRecord(t *testing.T, id int64, body map[string]any) []byte {
	t.Helper()
	return appnoticetest.Record(corpusDevice, id, body)
}

// arrival is a store sequence's arriving notice, which the corpus shows by
// its record's body members, as a notice carrying that record.
func arrival(t *testing.T, i int, raw json.RawMessage) map[string]any {
	t.Helper()
	body := decodeNumbers(t, raw)
	// The corpus shows an arrival's body without its creation time, which
	// no store rule reads.
	if _, ok := body["created_at_ms"]; !ok {
		body["created_at_ms"] = json.Number("1787000000000")
	}
	record := sealTestRecord(t, int64(i)+1, body)
	return map[string]any{
		"v": json.Number("1"), "message_type": "app_notice", "device_id": corpusDevice,
		"alert_id": body["alert_id"], "record_b64": base64.StdEncoding.EncodeToString(record),
	}
}

func openTestStore(t *testing.T, dir string) *Store {
	t.Helper()
	s := Open(dir, time.Now)
	if !s.Available() {
		t.Fatal("the store opened unavailable")
	}
	return s
}

// seedAlertID is the alert_id the corpus gives a run's notice that names
// none.
func seedAlertID(seq int64) string { return fmt.Sprintf("notice-%016d", seq) }

// seed writes runs into dir as held notices, opens the store, and marks
// served the runs that are.
func seed(t *testing.T, dir string, runs []run) *Store {
	t.Helper()
	slot := 0
	var served []Held
	for _, r := range runs {
		for seq := r.FirstSeq; seq <= r.LastSeq; seq++ {
			alertID := seedAlertID(seq)
			if r.AlertID != nil {
				alertID = *r.AlertID
			}
			var class any
			if r.Notice == KindOptional {
				class = "grid_power_restored"
			}
			record := sealTestRecord(t, seq, map[string]any{
				"alert_id": alertID, "notice": r.Notice, "class": class, "text": "A notice.", "created_at_ms": 1787000000000,
			})
			body, err := json.Marshal(heldFile{
				V: heldFileVersion, DeviceID: corpusDevice, Seq: seq,
				RecordB64: base64.StdEncoding.EncodeToString(record), ReceivedAtMS: 1787000000100,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, slotName(slot)), body, 0o600); err != nil {
				t.Fatal(err)
			}
			slot++
			if r.Served {
				served = append(served, Held{Seq: seq, AlertID: alertID})
			}
		}
	}
	s := openTestStore(t, dir)
	s.Serve(corpusDevice, served)
	return s
}

// heldState is one held notice as a run states it.
type heldState struct {
	seq     int64
	kind    string
	served  bool
	alertID string
}

func expand(runs []run) []heldState {
	var out []heldState
	for _, r := range runs {
		for seq := r.FirstSeq; seq <= r.LastSeq; seq++ {
			alertID := seedAlertID(seq)
			if r.AlertID != nil {
				alertID = *r.AlertID
			}
			out = append(out, heldState{seq: seq, kind: r.Notice, served: r.Served, alertID: alertID})
		}
	}
	return out
}

// holding is what the store holds of the corpus device, in ascending seq.
func holding(s *Store) []heldState {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []heldState
	if d := s.devices[corpusDevice]; d != nil {
		for _, e := range d.entries {
			out = append(out, heldState{seq: e.Seq, kind: e.Kind, served: e.served, alertID: e.AlertID})
		}
	}
	return out
}

func withoutServed(states []heldState) []heldState {
	out := slices.Clone(states)
	for i := range out {
		out[i].served = false
	}
	return out
}

// TestStoreSequences replays every store sequence through the real store:
// each arrival through check 5 and the commit, each read through Page and
// Serve, then compares the store after, and the store read again from disk,
// served marks aside, which a restart loses.
func TestStoreSequences(t *testing.T) {
	for _, sq := range loadCorpus(t).StoreSequences {
		t.Run(sq.Name, func(t *testing.T) {
			dir := t.TempDir()
			s := seed(t, dir, sq.StoreBefore)
			if len(sq.Answers) != len(sq.Events) {
				t.Fatalf("%d answers for %d events", len(sq.Answers), len(sq.Events))
			}
			for i, ev := range sq.Events {
				want := sq.Answers[i]
				if ev.StoreAvailable != nil && !*ev.StoreAvailable {
					s.syncDir = func(string) error { return errStore }
					s.available.Store(false)
				}
				switch {
				case ev.Read != nil:
					page, ok := s.Page(corpusDevice, ev.Read.After, pageBound)
					if !ok {
						t.Fatalf("event %d: the read was refused", i)
					}
					var seqs []int64
					for _, n := range page.Notices {
						seqs = append(seqs, n.Seq)
					}
					if !slices.Equal(seqs, want.Seqs) || want.HighestSeq == nil || page.HighestSeq != *want.HighestSeq {
						t.Fatalf("event %d: read seqs %v highest %d, want %v %v", i, seqs, page.HighestSeq, want.Seqs, want.HighestSeq)
					}
					s.Serve(corpusDevice, page.Notices)
				default:
					judged := Judge(arrival(t, i, ev.Arrive), corpusDevice)
					if !judged.Answered || judged.Reason != "" {
						t.Fatalf("event %d: check 5 %+v", i, judged)
					}
					outcome, reason, seq := s.Commit(corpusDevice, judged.Notice)
					wantSeq := int64(0)
					if want.Seq != nil {
						wantSeq = *want.Seq
					}
					if outcome != want.Outcome || reason != want.Reason || seq != wantSeq {
						t.Fatalf("event %d: %s %q seq %d, want %s %q seq %d", i, outcome, reason, seq, want.Outcome, want.Reason, wantSeq)
					}
				}
			}
			wantAfter := expand(sq.StoreAfter)
			if got := holding(s); !slices.Equal(got, wantAfter) {
				t.Fatalf("store after\n got %v\nwant %v", got, wantAfter)
			}
			s.syncDir = func(string) error { return nil }
			reopened := openTestStore(t, dir)
			if got := holding(reopened); !slices.Equal(got, withoutServed(wantAfter)) {
				t.Fatalf("store read again\n got %v\nwant %v", got, withoutServed(wantAfter))
			}
		})
	}
}

// TestCursorCases replays every cursor case through Page: the store, the
// same one or a replaced one, holds seqs 1 to highest_seq, and the
// application reads after its cursor. It detects a replaced store only when
// highest_seq is below its after, and misses the replaced store's notices at
// or below its after when it does not.
func TestCursorCases(t *testing.T) {
	for _, c := range loadCorpus(t).CursorCases {
		t.Run(c.Name, func(t *testing.T) {
			s := seed(t, t.TempDir(), []run{{FirstSeq: 1, LastSeq: c.HighestSeq, Notice: KindOptional}})
			page, ok := s.Page(corpusDevice, c.After, MaxPerDevice)
			if !ok || page.HighestSeq != c.HighestSeq {
				t.Fatalf("highest %d (%v), want %d", page.HighestSeq, ok, c.HighestSeq)
			}
			detected := page.HighestSeq < c.After
			read := map[int64]bool{}
			for _, n := range page.Notices {
				read[n.Seq] = true
			}
			missed := false
			if c.StoreReplaced && !detected {
				for seq := int64(1); seq <= c.HighestSeq; seq++ {
					missed = missed || !read[seq]
				}
			}
			if detected != c.Detected || missed != c.Missed {
				t.Fatalf("detected %v missed %v, want %v %v", detected, missed, c.Detected, c.Missed)
			}
		})
	}
}

// The record's own forms the corpus leaves out: a record_id at 2^53 - 1 and
// above it, and a device_id outside node-state/v1's pattern on a topic
// device configuration admits, which the topic match alone would pass.
func TestTheRecordsBoundsBeyondTheCorpus(t *testing.T) {
	judge := func(device string, id int64, rawID string) Judgement {
		record := appnoticetest.Record(device, id, appnoticetest.OptionalBody("first-notice-0000001"))
		if rawID != "" {
			record = bytes.Replace(record, []byte(`"record_id":1,`), []byte(`"record_id":`+rawID+`,`), 1)
		}
		m := appnoticetest.Notice(device, record, "first-notice-0000001")
		m["v"] = json.Number("1")
		return Judge(m, device)
	}
	if j := judge(corpusDevice, 1, "9007199254740991"); !j.Answered || j.Reason != "" {
		t.Fatalf("record_id at 2^53 - 1: %+v", j)
	}
	if j := judge(corpusDevice, 1, "9007199254740992"); j.Reason != ReasonMalformed {
		t.Fatalf("record_id above 2^53 - 1: %+v", j)
	}
	for _, device := range []string{"site:a", "edge 01", strings.Repeat("d", 129)} {
		if j := judge(device, 1, ""); j.Reason != ReasonMalformed {
			t.Fatalf("record device_id %q outside its pattern: %+v", device, j)
		}
	}
}
