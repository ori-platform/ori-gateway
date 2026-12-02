// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package reporting

import (
	"strings"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/runtimeclient"
)

func keyedRow(name string, executed bool, actionTaken, kind string, key any, holder any) map[string]any {
	row := actionRow(name, executed, actionTaken)
	row["record_kind"] = kind
	row["record_key"] = key
	row["contributed_to"] = holder
	return row
}

// TestWeeklyReportCountsByExplicitRecordKind: with record_kind sent, only a
// dispatch is an act, whether or not it executed, and a contributor or legacy
// contributor never is.
func TestWeeklyReportCountsByExplicitRecordKind(t *testing.T) {
	artifact, provider := generateFromActionLogExport(t, []any{
		keyedRow("trip_relay", false, "trip_relay", "dispatch", "k1", nil),
		keyedRow("trip_relay", false, "coalesced", "contributor", "k2", "k1"),
		keyedRow("trip_relay", true, "coalesced", "contributor_legacy", nil, nil),
	})
	if artifact.ActionCount != 1 || len(provider.input.Actions) != 1 || provider.input.Actions[0].RecordKey != "k1" {
		t.Fatalf("ActionCount = %d, actions = %#v, want the dispatch only", artifact.ActionCount, provider.input.Actions)
	}
}

// TestWeeklyReportNeverCountsARowThatFailsAnExportRowCheck: a row with an
// explicit record_kind that is malformed, or that fails a later check, is no
// act, whatever its action_taken says. It is not counted on a guess.
func TestWeeklyReportNeverCountsARowThatFailsAnExportRowCheck(t *testing.T) {
	cases := map[string]map[string]any{
		"kind outside the closed set": keyedRow("trip_relay", true, "trip_relay", "act", "k1", nil),
		"kind of another JSON type":   keyedRow("trip_relay", true, "trip_relay", "x", "k1", nil),
		"empty key":                   keyedRow("trip_relay", true, "trip_relay", "dispatch", "", nil),
		"dispatch naming a holder":    keyedRow("trip_relay", true, "trip_relay", "dispatch", "k1", "k0"),
		"dispatch recorded coalesced": keyedRow("trip_relay", true, "coalesced", "dispatch", "k1", nil),
		"contributor that executed":   keyedRow("trip_relay", true, "coalesced", "contributor", "k1", "k0"),
	}
	cases["kind of another JSON type"]["record_kind"] = float64(7)
	for name, row := range cases {
		t.Run(name, func(t *testing.T) {
			artifact, provider := generateFromActionLogExport(t, []any{row})
			if artifact.ActionCount != 0 || len(provider.input.Actions) != 0 {
				t.Fatalf("ActionCount = %d, actions = %#v, want none", artifact.ActionCount, provider.input.Actions)
			}
		})
	}
}

// TestWeeklyReportDisregardsARefusalOfAnUnknownTier: a runtime from before the
// tier domain exports a refusal of an unknown tier, which a consumer
// disregards, and any other row of another tier as Tier A.
func TestWeeklyReportDisregardsARefusalOfAnUnknownTier(t *testing.T) {
	refusal := actionRow("trip_relay", false, "refused_unknown_tier")
	refusal["tier"] = "Z"
	odd := actionRow("trip_relay", true, "trip_relay")
	odd["tier"] = "z"
	artifact, provider := generateFromActionLogExport(t, []any{refusal, odd})
	if artifact.ActionCount != 1 || provider.input.Actions[0].Tier != "A" {
		t.Fatalf("ActionCount = %d, actions = %#v, want one act read as Tier A", artifact.ActionCount, provider.input.Actions)
	}
}

// TestWeeklyReportPromptNamesWhatASensorTimeIs: the sensor rows the provider
// is given carry their producer_time, and the Gemini prompt says that a
// not_reported time is when the value reached the runtime, never when it was
// measured.
func TestWeeklyReportPromptNamesWhatASensorTimeIs(t *testing.T) {
	prompt, err := buildGeminiWeeklyPrompt(WeeklyReportInput{SensorSeries: []SensorSeries{{
		SensorID: "panel-feed-ch0",
		Rows:     []runtimeclient.SensorAggregate{{StartMS: 1717000000000, ProducerTime: contracts.ProducerTimeNotReported}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"ProducerTime":"not_reported"`,
		"not_reported means when the value reached the runtime, never when it was measured",
		"unknown means a time of unstated basis",
	} {
		if !strings.Contains(prompt, want) {
			t.Errorf("prompt lacks %q", want)
		}
	}
}
