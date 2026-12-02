// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package dispatcher

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// requestWithContext is a reasoning request payload whose context members are
// the raw JSON given, so a vector's number text reaches the decoder as written.
func requestWithContext(t *testing.T, contextJSON json.RawMessage) []byte {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"request_id":       "req-1",
		"device_id":        "site-a",
		"sensor_type":      "current_clamp",
		"trigger_name":     "overcurrent",
		"prompt":           "Explain the current anomaly.",
		"action_tier_hint": "C",
		"timeout_ms":       1000,
		"context":          contextJSON,
	})
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

// TestReasoningRequestReadingsFollowTheExportRowsVectors runs every readings
// case of gateway-api/v2's export-rows-v2 corpus whose reading belongs to a
// Tier 3 request, a history point or the request's own reading, through
// HandleRequest, which decodes the request the provider is then handed. The
// time a consumer reads must be the case's time_basis; no case is skipped.
func TestReasoningRequestReadingsFollowTheExportRowsVectors(t *testing.T) {
	raw, err := specvectors.Read("gateway-api/vectors/export-rows-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Readings []struct {
			Name     string          `json:"name"`
			Where    string          `json:"where"`
			Row      json.RawMessage `json:"row"`
			Expected struct {
				TimeBasis contracts.ProducerTime `json:"time_basis"`
			} `json:"expected"`
		} `json:"readings"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, tc := range corpus.Readings {
		var contextJSON json.RawMessage
		switch tc.Where {
		case "history_point":
			contextJSON = json.RawMessage(`{"value":1,"unit":"A","timestamp":1,"history":[` + string(tc.Row) + `]}`)
		case "reasoning_reading":
			var members map[string]json.RawMessage
			if err := json.Unmarshal(tc.Row, &members); err != nil {
				t.Fatal(err)
			}
			members["history"] = json.RawMessage(`[]`)
			if contextJSON, err = json.Marshal(members); err != nil {
				t.Fatal(err)
			}
		default:
			continue
		}
		ran++
		t.Run(tc.Name, func(t *testing.T) {
			prov := &fakeProvider{}
			d := newTestDispatcher(t, &fakePublisher{}, prov, Options{ProviderTimeoutMS: 1000})
			if err := d.HandleRequest(context.Background(), "ori/site-a/reasoning/request", requestWithContext(t, contextJSON)); err != nil {
				t.Fatalf("a request holding this reading was refused: %v", err)
			}
			seen := prov.seenRequest.Context
			var got contracts.ProducerTime
			if tc.Where == "history_point" {
				if len(seen.History) != 1 {
					t.Fatalf("history = %#v", seen.History)
				}
				got = seen.History[0].TimeBasis()
			} else {
				got = seen.ProducerTime.Basis()
			}
			if got != tc.Expected.TimeBasis {
				t.Fatalf("timestamp read as %q, the corpus reads it as %q", got, tc.Expected.TimeBasis)
			}
		})
	}
	if ran == 0 {
		t.Fatal("the corpus has no Tier 3 reading cases")
	}
}

// TestReasoningRequestWithNoProducerTimeReadsUnknown: a request from a runtime
// that predates the member is never read as measured.
func TestReasoningRequestWithNoProducerTimeReadsUnknown(t *testing.T) {
	prov := &fakeProvider{}
	d := newTestDispatcher(t, &fakePublisher{}, prov, Options{ProviderTimeoutMS: 1000})
	body := requestWithContext(t, json.RawMessage(`{"value":1,"unit":"A","timestamp":5,"history":[{"value":2,"timestamp":4,"received_at_ms":9}]}`))
	if err := d.HandleRequest(context.Background(), "ori/site-a/reasoning/request", body); err != nil {
		t.Fatal(err)
	}
	seen := prov.seenRequest.Context
	if seen.ProducerTime.Basis() != contracts.ProducerTimeUnknown || seen.History[0].TimeBasis() != contracts.ProducerTimeUnknown {
		t.Fatalf("a reading with no producer_time read as %q and %q, want unknown", seen.ProducerTime.Basis(), seen.History[0].TimeBasis())
	}
}

// TestReasoningRequestWithAMistypedProducerTimeIsNotRefused: a producer_time
// of another JSON type reads unknown and does not fail the request.
func TestReasoningRequestWithAMistypedProducerTimeIsNotRefused(t *testing.T) {
	for _, member := range []string{`7`, `null`, `true`, `{}`, `[]`, `"Reported"`} {
		prov := &fakeProvider{}
		d := newTestDispatcher(t, &fakePublisher{}, prov, Options{ProviderTimeoutMS: 1000})
		body := requestWithContext(t, json.RawMessage(`{"value":1,"timestamp":5,"producer_time":`+member+`,"history":[{"value":2,"timestamp":4,"received_at_ms":9,"producer_time":`+member+`}]}`))
		if err := d.HandleRequest(context.Background(), "ori/site-a/reasoning/request", body); err != nil {
			t.Fatalf("producer_time %s refused the request: %v", member, err)
		}
		seen := prov.seenRequest.Context
		if seen.ProducerTime.Basis() != contracts.ProducerTimeUnknown || seen.History[0].TimeBasis() != contracts.ProducerTimeUnknown {
			t.Fatalf("producer_time %s read as %q and %q, want unknown", member, seen.ProducerTime.Basis(), seen.History[0].TimeBasis())
		}
	}
}
