// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package site

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// handleEvidence sends an otherwise admissible healthy heartbeat carrying
// evidence through the real handler.
func handleEvidence(t *testing.T, evidence json.RawMessage) error {
	t.Helper()
	now := time.UnixMilli(1234567890000)
	h, _ := newHandler(t, now)
	payload := heartbeatMap(NodeStatusHealthy, now.UnixMilli())
	payload["evidence"] = evidence
	return h.Handle(testTopic, mustJSON(t, payload))
}

// TestHeartbeatEvidenceVectorCases drives every vendored evidence-block case
// through the real heartbeat handler: admitted, or refused.
func TestHeartbeatEvidenceVectorCases(t *testing.T) {
	raw, err := specvectors.Read("gateway-api/vectors/heartbeat-evidence-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Cases []struct {
			Name     string          `json:"name"`
			Evidence json.RawMessage `json:"evidence"`
			Admitted bool            `json:"admitted"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	if len(corpus.Cases) == 0 {
		t.Fatal("the corpus has no cases")
	}
	for _, c := range corpus.Cases {
		t.Run(c.Name, func(t *testing.T) {
			err := handleEvidence(t, c.Evidence)
			if c.Admitted && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if !c.Admitted && err == nil {
				t.Fatal("admitted")
			}
		})
	}
}

// TestHeartbeatEvidenceNullMemberRefused refuses a null in each evidence
// member, as a wrong type is refused, with every other member valid.
func TestHeartbeatEvidenceNullMemberRefused(t *testing.T) {
	for _, member := range runtimeHeartbeatEvidenceMembers {
		t.Run(member, func(t *testing.T) {
			evidence := map[string]any{
				"chain_head_hash":       "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				"attestation_gap_count": 0,
				"available":             true,
				"action_event_type":     "SAFETY_ACTION_EXECUTED",
			}
			if err := handleEvidence(t, mustJSON(t, evidence)); err != nil {
				t.Fatalf("the base block was refused: %v", err)
			}
			evidence[member] = nil
			if err := handleEvidence(t, mustJSON(t, evidence)); err == nil {
				t.Fatalf("%s: null admitted", member)
			}
		})
	}
}

// TestHeartbeatNullMemberRefused refuses a null in each top-level member the
// handler decodes, as a wrong type is refused. An evidence block that is null
// as a whole stays accepted as absent.
func TestHeartbeatNullMemberRefused(t *testing.T) {
	now := time.UnixMilli(1234567890000)
	for _, member := range []string{"device_id", "last_seen_ms", "gateway_seen_ms", "active_triggers"} {
		t.Run(member, func(t *testing.T) {
			h, _ := newHandler(t, now)
			payload := heartbeatMap(NodeStatusHealthy, now.UnixMilli())
			payload[member] = nil
			if err := h.Handle(testTopic, mustJSON(t, payload)); err == nil {
				t.Fatalf("%s: null admitted", member)
			}
		})
	}
	h, _ := newHandler(t, now)
	payload := heartbeatMap(NodeStatusHealthy, now.UnixMilli())
	payload["evidence"] = nil
	if err := h.Handle(testTopic, mustJSON(t, payload)); err != nil {
		t.Fatalf("a null evidence block was refused: %v", err)
	}
}

// TestHeartbeatTimestampBounds holds last_seen_ms to 1..2^53-1 and
// gateway_seen_ms to 0..2^53-1, each bound inclusive.
func TestHeartbeatTimestampBounds(t *testing.T) {
	const ceiling = int64(1<<53 - 1)
	// A handler whose clock is past the ceiling, so the future-skew check
	// never decides a case here.
	now := time.UnixMilli(ceiling + 1)
	for _, tc := range []struct {
		member string
		value  int64
		admit  bool
	}{
		{"last_seen_ms", 0, false},
		{"last_seen_ms", 1, true},
		{"last_seen_ms", ceiling, true},
		{"last_seen_ms", ceiling + 1, false},
		{"gateway_seen_ms", -1, false},
		{"gateway_seen_ms", 0, true},
		{"gateway_seen_ms", ceiling, true},
		{"gateway_seen_ms", ceiling + 1, false},
	} {
		h, _ := newHandler(t, now)
		payload := heartbeatMap(NodeStatusHealthy, 1)
		payload[tc.member] = tc.value
		err := h.Handle(testTopic, mustJSON(t, payload))
		if (err == nil) != tc.admit {
			t.Errorf("%s %d: err=%v, want admitted=%v", tc.member, tc.value, err, tc.admit)
		}
	}
}
