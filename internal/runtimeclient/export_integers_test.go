// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package runtimeclient

import (
	"bytes"
	"encoding/json"
	"testing"
)

// decodeExport decodes an export item as the client does: numbers kept as
// json.Number.
func decodeExport(t *testing.T, raw string) map[string]any {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader([]byte(raw)))
	decoder.UseNumber()
	var out map[string]any
	if err := decoder.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestExportCountsAreReadOnlyAsExactBoundedIntegers: every integer member of
// a verified export reads as written only when it is an exact integer whose
// magnitude is below 2^53; an exponent, a fraction or a larger value reads as
// the member's default, never truncated or wrapped (a negative backlog would
// hide the weekly report's backlog warning).
func TestExportCountsAreReadOnlyAsExactBoundedIntegers(t *testing.T) {
	members := []struct {
		name string
		read func(t *testing.T, value string) int64
	}{
		{"backlog_count", func(t *testing.T, v string) int64 {
			return int64(mapAlertOutboxPosture(decodeExport(t, `{"alert_outbox":{"backlog_count":`+v+`}}`)).BacklogCount)
		}},
		{"max_non_tier_d_attempts", func(t *testing.T, v string) int64 {
			return int64(mapAlertOutboxPosture(decodeExport(t, `{"alert_outbox":{"max_non_tier_d_attempts":`+v+`}}`)).MaxNonTierDAttempts)
		}},
		{"tier_d_critical_warning_threshold", func(t *testing.T, v string) int64 {
			return int64(mapAlertOutboxPosture(decodeExport(t, `{"alert_outbox":{"tier_d_critical_warning_threshold":`+v+`}}`)).TierDCriticalWarningThreshold)
		}},
		{"batch_size", func(t *testing.T, v string) int64 {
			return int64(mapAlertOutboxPosture(decodeExport(t, `{"alert_outbox":{"batch_size":`+v+`}}`)).BatchSize)
		}},
		{"oldest_queued_age_ms", func(t *testing.T, v string) int64 {
			return mapAlertOutboxPosture(decodeExport(t, `{"alert_outbox":{"oldest_queued_age_ms":`+v+`}}`)).OldestQueuedAgeMS
		}},
		{"sample_count", func(t *testing.T, v string) int64 {
			row, err := mapSensorAggregate(decodeExport(t, `{"sample_count":`+v+`}`), "d", "s")
			if err != nil {
				t.Fatal(err)
			}
			return int64(row.Samples)
		}},
		{"token_count", func(t *testing.T, v string) int64 {
			return int64(mapReasoningLogEntry(decodeExport(t, `{"token_count":`+v+`}`), "d").TokenCount)
		}},
		{"latency_ms", func(t *testing.T, v string) int64 {
			return mapReasoningLogEntry(decodeExport(t, `{"latency_ms":`+v+`}`), "d").LatencyMS
		}},
	}
	cases := []struct {
		value string
		want  int64
	}{
		{"7", 7},
		{"0", 0},
		{"-3", -3},
		{"9007199254740991", 9007199254740991},
		{"-9007199254740991", -9007199254740991},
		{"9007199254740992", 0},
		{"-9007199254740992", 0},
		{"1e30", 0},
		{"-1e30", 0},
		{"1e3", 0},
		{"2.9", 0},
		{"7.0", 0},
		{"18446744073709551616", 0},
		{`"7"`, 0},
	}
	for _, member := range members {
		for _, tc := range cases {
			if got := member.read(t, tc.value); got != tc.want {
				t.Errorf("%s %s read as %d, want %d", member.name, tc.value, got, tc.want)
			}
		}
	}
}

// TestAFloatExportIntegerIsReadOnlyWhenExact: a member a caller decoded
// without json.Number is read under the same rule.
func TestAFloatExportIntegerIsReadOnlyWhenExact(t *testing.T) {
	for value, want := range map[float64]int64{
		42:      42,
		2.9:     0,
		1e30:    0,
		-1e30:   0,
		1 << 53: 0,
	} {
		if got := int64Value(map[string]any{"n": value}, "n"); got != want {
			t.Errorf("%v read as %d, want %d", value, got, want)
		}
	}
}

// TestAnInvalidOptionalIntegerReadsAsAbsent: an optional member that is not an
// exact integer below 2^53 reads as absent, never as a sequence of 0.
func TestAnInvalidOptionalIntegerReadsAsAbsent(t *testing.T) {
	for raw, want := range map[string]*int64{
		`{}`:                      nil,
		`{"n":null}`:              nil,
		`{"n":2.9}`:               nil,
		`{"n":1e30}`:              nil,
		`{"n":9007199254740992}`:  nil,
		`{"n":"4"}`:               nil,
		`{"n":4}`:                 ptr(int64(4)),
		`{"n":0}`:                 ptr(int64(0)),
		`{"n":-9007199254740991}`: ptr(int64(-9007199254740991)),
	} {
		got := optionalInt64Value(decodeExport(t, raw), "n")
		if (got == nil) != (want == nil) || (got != nil && *got != *want) {
			t.Errorf("%s read as %v, want %v", raw, got, want)
		}
	}
}

func ptr[T any](v T) *T { return &v }
