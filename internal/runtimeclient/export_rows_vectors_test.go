// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package runtimeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// exportRowsCorpus is the readings, action_log, buckets and resolution
// sections of gateway-api/v2's export-rows-v2 vectors. Rows stay raw JSON, so
// a number written with a fraction or an exponent reaches the decoder as
// written.
type exportRowsCorpus struct {
	Readings []struct {
		Name     string          `json:"name"`
		Where    string          `json:"where"`
		Row      json.RawMessage `json:"row"`
		Expected struct {
			Verdict   *string                `json:"verdict"`
			TimeBasis contracts.ProducerTime `json:"time_basis"`
		} `json:"expected"`
	} `json:"readings"`
	ActionLog []struct {
		Name     string          `json:"name"`
		Row      json.RawMessage `json:"row"`
		Expected struct {
			Verdict    *string `json:"verdict"`
			ReadAs     *string `json:"read_as"`
			IsAct      bool    `json:"is_act"`
			TierReadAs *string `json:"tier_read_as"`
			Disregards bool    `json:"disregarded"`
		} `json:"expected"`
	} `json:"action_log"`
	Buckets []struct {
		Name     string            `json:"name"`
		Expected []json.RawMessage `json:"expected"`
	} `json:"buckets"`
	Resolution []struct {
		Name     string              `json:"name"`
		Pages    [][]json.RawMessage `json:"pages"`
		Expected []struct {
			RecordKey string  `json:"record_key"`
			Holder    *string `json:"holder"`
		} `json:"expected"`
	} `json:"resolution"`
}

func loadExportRowsCorpus(t *testing.T) exportRowsCorpus {
	t.Helper()
	raw, err := specvectors.Read("gateway-api/vectors/export-rows-v2.json")
	if err != nil {
		t.Fatalf("the export-rows vectors are required: %v", err)
	}
	var corpus exportRowsCorpus
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	if len(corpus.Readings) == 0 || len(corpus.ActionLog) == 0 || len(corpus.Buckets) == 0 || len(corpus.Resolution) == 0 {
		t.Fatal("the corpus lacks a readings, action_log, buckets or resolution section")
	}
	return corpus
}

// decodeRow reads a row the way the client reads an export page: numbers kept
// as the text they were written in.
func decodeRow(t *testing.T, raw json.RawMessage) map[string]any {
	t.Helper()
	var row map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&row); err != nil {
		t.Fatal(err)
	}
	return row
}

// exportPages answers an export with the given pages of items, in order, over
// the client's real decode path, and returns the client.
func exportPages(t *testing.T, exportType string, pages [][]json.RawMessage) *MQTTClient {
	t.Helper()
	b := newFakeBroker()
	client := newTestMQTTClient(t, b)
	b.publishHook = func(_ string, payload []byte) {
		var req exportRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			t.Error(err)
			return
		}
		index := 0
		if req.PageToken != "" {
			var err error
			if index, err = strconv.Atoi(req.PageToken); err != nil {
				t.Error(err)
				return
			}
		}
		items := make([]any, 0, len(pages[index]))
		for _, row := range pages[index] {
			items = append(items, row)
		}
		page := map[string]any{"export_type": exportType, "items": items, "complete": index == len(pages)-1}
		if index < len(pages)-1 {
			page["next_page_token"] = strconv.Itoa(index + 1)
		}
		b.respond(req.DeviceID, req.RequestID, page)
	}
	return client
}

func sensorRows(t *testing.T, rows ...json.RawMessage) []SensorAggregate {
	t.Helper()
	client := exportPages(t, exportTypeSensorHistory, [][]json.RawMessage{rows})
	got, err := client.SensorHistory(context.Background(), SensorHistoryRequest{
		BoundedWindow: BoundedWindow{DeviceID: "edge-1", SinceMS: 1, Limit: 100}, SensorID: "panel-feed-ch0",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(rows) {
		t.Fatalf("%d rows came back for %d sent", len(got), len(rows))
	}
	return got
}

func actionRows(t *testing.T, pages ...[]json.RawMessage) []ActionLogEntry {
	t.Helper()
	client := exportPages(t, exportTypeActionLog, pages)
	got, err := client.ActionLog(context.Background(), ActionLogRequest{BoundedWindow: BoundedWindow{DeviceID: "edge-1", SinceMS: 1, Limit: 100}})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func verdictOf(v *string) string {
	if v == nil {
		return ""
	}
	return *v
}

// TestSensorHistoryReadingsFollowTheExportRowsVectors holds every sensor_history
// reading case to its verdict and the time basis a consumer reads, through the
// client's decode path. A failing reading reads unknown, and the gateway never
// reads an absent or invalid producer_time as reported.
func TestSensorHistoryReadingsFollowTheExportRowsVectors(t *testing.T) {
	ran := 0
	for _, tc := range loadExportRowsCorpus(t).Readings {
		if tc.Where != "sensor_history" {
			continue
		}
		ran++
		t.Run(tc.Name, func(t *testing.T) {
			if _, verdict := readSensorTime(decodeRow(t, tc.Row)); verdict != verdictOf(tc.Expected.Verdict) {
				t.Fatalf("verdict %q, the corpus has %q", verdict, verdictOf(tc.Expected.Verdict))
			}
			got := sensorRows(t, tc.Row)[0]
			if got.ProducerTime != tc.Expected.TimeBasis {
				t.Fatalf("timestamp read as %q, the corpus reads it as %q", got.ProducerTime, tc.Expected.TimeBasis)
			}
		})
	}
	if ran == 0 {
		t.Fatal("the corpus has no sensor_history reading cases")
	}
}

// TestActionLogRowsFollowTheExportRowsVectors holds every action_log case to
// its verdict, what the row is read as, whether it is an act, its tier and
// whether it is disregarded, through the client's decode path.
func TestActionLogRowsFollowTheExportRowsVectors(t *testing.T) {
	for _, tc := range loadExportRowsCorpus(t).ActionLog {
		t.Run(tc.Name, func(t *testing.T) {
			got := actionRows(t, []json.RawMessage{tc.Row})
			if len(got) != 1 {
				t.Fatalf("%d rows came back for one sent", len(got))
			}
			row, want := got[0], tc.Expected
			wantKind := ""
			if want.ReadAs != nil {
				wantKind = *want.ReadAs
			}
			if row.Verdict != verdictOf(want.Verdict) || row.RecordKind != wantKind || row.IsAct() != want.IsAct || row.Disregarded != want.Disregards {
				t.Fatalf("read as verdict %q kind %q act %v disregarded %v; the corpus has %q %q %v %v",
					row.Verdict, row.RecordKind, row.IsAct(), row.Disregarded, verdictOf(want.Verdict), wantKind, want.IsAct, want.Disregards)
			}
			if want.TierReadAs != nil && row.Tier != *want.TierReadAs {
				t.Fatalf("tier read as %q, the corpus reads it as %q", row.Tier, *want.TierReadAs)
			}
		})
	}
}

// TestBucketedRowsKeepOneRowPerBasis feeds the corpus's expected bucketed rows
// through the client: the gateway does not aggregate, so it must pass each row
// on with its own producer_time, in the order given, and never merge the rows
// of one bucket that differ in basis.
func TestBucketedRowsKeepOneRowPerBasis(t *testing.T) {
	for _, tc := range loadExportRowsCorpus(t).Buckets {
		t.Run(tc.Name, func(t *testing.T) {
			got := sensorRows(t, tc.Expected...)
			for i, raw := range tc.Expected {
				var want struct {
					StartMS      int64                  `json:"start_ms"`
					ProducerTime contracts.ProducerTime `json:"producer_time"`
					Samples      int                    `json:"sample_count"`
					Avg          float64                `json:"avg_value"`
					Received     int64                  `json:"received_at_ms"`
				}
				if err := json.Unmarshal(raw, &want); err != nil {
					t.Fatal(err)
				}
				row := got[i]
				if row.StartMS != want.StartMS || row.ProducerTime != want.ProducerTime || row.Samples != want.Samples ||
					row.AvgValue != want.Avg || row.ReceivedAtMS != want.Received {
					t.Fatalf("row %d = %#v, the corpus has %+v", i, row, want)
				}
			}
		})
	}
}

// TestContributorsResolveAcrossATraversalFollowingTheVectors resolves each
// contributor of the corpus's complete traversals, which the client assembles
// from their pages, to its holder.
func TestContributorsResolveAcrossATraversalFollowingTheVectors(t *testing.T) {
	for _, tc := range loadExportRowsCorpus(t).Resolution {
		t.Run(tc.Name, func(t *testing.T) {
			rows := actionRows(t, tc.Pages...)
			resolved := ResolveContributors(rows)
			byKey := map[string]int{}
			for i, row := range rows {
				if row.RecordKind == RecordKindContributor {
					byKey[row.RecordKey] = i
				}
			}
			if len(byKey) != len(tc.Expected) {
				t.Fatalf("%d contributors read, the corpus resolves %d", len(byKey), len(tc.Expected))
			}
			for _, want := range tc.Expected {
				i, ok := byKey[want.RecordKey]
				if !ok {
					t.Fatalf("contributor %s was not read as one", want.RecordKey)
				}
				holder, resolvedOK := resolved[i]
				switch {
				case want.Holder == nil && resolvedOK:
					t.Fatalf("%s resolved to %s, the corpus leaves it unresolved", want.RecordKey, rows[holder].RecordKey)
				case want.Holder != nil && !resolvedOK:
					t.Fatalf("%s is unresolved, the corpus resolves it to %s", want.RecordKey, *want.Holder)
				case want.Holder != nil && rows[holder].RecordKey != *want.Holder:
					t.Fatalf("%s resolved to %s, the corpus has %s", want.RecordKey, rows[holder].RecordKey, *want.Holder)
				}
			}
		})
	}
}

// TestAnAbsentProducerTimeNeverReadsAsReported is the migration rule for
// readings: a runtime that sends no producer_time is read as unknown.
func TestAnAbsentProducerTimeNeverReadsAsReported(t *testing.T) {
	got := sensorRows(t, json.RawMessage(`{"sensor_id":"s","timestamp":5,"value":1,"tier":"raw","received_at_ms":6}`))[0]
	if got.ProducerTime != contracts.ProducerTimeUnknown {
		t.Fatalf("an absent producer_time read as %q", got.ProducerTime)
	}
}

// TestARowThatFailsACheckStillCarriesItsRecordKey: a key more than one row of
// the traversal carries is unresolved, and a row carries its record_key
// whatever check it fails, an invalid record_kind included, and also when it
// sends no record_kind at all. No corpus case covers it.
func TestARowThatFailsACheckStillCarriesItsRecordKey(t *testing.T) {
	const key = "00000000000000000000000000000001"
	row := func(fields string) json.RawMessage {
		return json.RawMessage(`{"action_name":"trip_relay","tier":"D","timestamp":1717000000950,` + fields + `}`)
	}
	dispatch := row(`"executed":true,"action_taken":"trip_relay","record_kind":"dispatch","record_key":"` + key + `","contributed_to":null`)
	contributor := row(`"executed":false,"action_taken":"coalesced","record_kind":"contributor","record_key":"00000000000000000000000000000002","contributed_to":"` + key + `"`)
	for name, second := range map[string]json.RawMessage{
		"an invalid record_kind": row(`"executed":true,"action_taken":"trip_relay","record_kind":"bogus","record_key":"` + key + `","contributed_to":null`),
		"no record_kind":         row(`"executed":true,"action_taken":"trip_relay","record_key":"` + key + `"`),
	} {
		t.Run(name, func(t *testing.T) {
			rows := actionRows(t, []json.RawMessage{dispatch, contributor, second})
			if resolved := ResolveContributors(rows); len(resolved) != 0 {
				t.Fatalf("resolved %v; a key two rows carry must stay unresolved", resolved)
			}
		})
	}
	// Without the second carrier the contributor resolves to its holder.
	if resolved := ResolveContributors(actionRows(t, []json.RawMessage{dispatch, contributor})); resolved[1] != 0 || len(resolved) != 1 {
		t.Fatalf("resolved %v, want the contributor's holder", resolved)
	}
}
