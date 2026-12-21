// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package runtimeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// exportRowsCorpus is the buckets section of gateway-api/v2's export-rows-v2
// vectors: the rows a bucketed sensor_history export carries. Rows stay raw
// JSON, so a number written with a fraction or an exponent reaches the decoder
// as written. The corpus's action_log and resolution sections bind a reader
// of action_log rows, which the gateway does not request, so no gateway test
// reads them; its readings cases are read in internal/dispatcher.
type exportRowsCorpus struct {
	Buckets []struct {
		Name     string            `json:"name"`
		Expected []json.RawMessage `json:"expected"`
	} `json:"buckets"`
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
	if len(corpus.Buckets) == 0 {
		t.Fatal("the corpus lacks a buckets section")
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

// TestBucketedRowsKeepOneRowPerBasis feeds the corpus's expected bucketed rows
// through the client: the gateway does not aggregate or read a row's time, so
// it must pass each row on exactly as admitted, producer_time included, in the
// order given, and never merge the rows of one bucket that differ in basis.
func TestBucketedRowsKeepOneRowPerBasis(t *testing.T) {
	for _, tc := range loadExportRowsCorpus(t).Buckets {
		t.Run(tc.Name, func(t *testing.T) {
			b := newFakeBroker()
			client := newTestMQTTClient(t, b)
			b.publishHook = func(_ string, payload []byte) {
				var req exportRequest
				if err := json.Unmarshal(payload, &req); err != nil {
					t.Error(err)
					return
				}
				b.respond(req.DeviceID, req.RequestID, map[string]any{"export_type": exportTypeSensorHistory, "complete": true, "items": rawItems(tc.Expected)})
			}
			got, err := readSensorHistory(context.Background(), client, SensorHistoryWindow{DeviceID: "edge-1", SensorID: "panel-feed-ch0", SinceMS: 1, UntilMS: 2})
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(tc.Expected) {
				t.Fatalf("%d rows came back for %d sent", len(got), len(tc.Expected))
			}
			for i, raw := range tc.Expected {
				if !reflect.DeepEqual(got[i], decodeRow(t, raw)) {
					t.Fatalf("row %d = %#v, the corpus has %s", i, got[i], raw)
				}
			}
		})
	}
}

func rawItems(rows []json.RawMessage) []any {
	items := make([]any, 0, len(rows))
	for _, row := range rows {
		items = append(items, row)
	}
	return items
}
