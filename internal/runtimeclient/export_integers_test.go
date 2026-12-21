// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package runtimeclient

import (
	"bytes"
	"context"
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
// hide the backlog warning).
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

// readTierC reads a tier_c_decision_log window through the paged read and
// returns every item as visited, the way a reader that takes the whole
// window would.
func readTierC(ctx context.Context, c *MQTTClient, req TierCDecisionLogRequest) ([]map[string]any, error) {
	var items []map[string]any
	err := c.TierCDecisionPages(ctx, req, func(page []map[string]any, restarted bool) bool {
		if restarted {
			items = nil
		}
		items = append(items, page...)
		return true
	})
	return items, err
}

// readSensorHistory reads one sensor's window through the paged read and
// returns every item as visited.
func readSensorHistory(ctx context.Context, c *MQTTClient, req SensorHistoryWindow) ([]map[string]any, error) {
	var items []map[string]any
	err := c.SensorHistoryPages(ctx, req, func(page []map[string]any, restarted bool) bool {
		if restarted {
			items = nil
		}
		items = append(items, page...)
		return true
	})
	return items, err
}
