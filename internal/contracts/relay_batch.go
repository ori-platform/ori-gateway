// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package contracts

import (
	"bytes"
	"encoding/json"
	"strings"
)

// The names gateway-cloud-hop/v2 defines for each object of a relay batch:
// the batch's (The batch), each record's (The record) and each kind's body
// (Record kinds). gateway-api/v3 Record Relay admits the decoded batch
// under the Payload Member Rule against these, each object against its own.
var (
	relayBatchMembers  = []string{"device_id", "records", "v"}
	relayRecordMembers = []string{"body", "device_id", "key_identity", "kind", "record_id", "signatures", "store_epoch", "v"}
	relayBodyMembers   = map[string][]string{
		"reading": {"observed_at_ms", "producer_time", "quality", "sensor_id", "unit", "value"},
		"install_status": {
			"current_version", "observed_at_ms", "previous_version", "transition",
		},
		"action_log": {
			"action_taken", "approved", "executed", "outcome", "safe_default_used", "sensor_id", "tier",
			"timestamp", "trigger_name", "zone_id",
		},
		"tier_c_decision": {
			"action_executed", "action_taken", "approval_timeout_seconds", "created_at", "operator_decision",
			"operator_response_channel", "operator_response_received_at_ms", "proposal_id", "proposed_action",
			"safe_default_action", "safe_default_used",
		},
		"app_notice": {"alert_id", "class", "created_at_ms", "notice", "text"},
	}
)

// RelayBodyMembers returns a copy of the names a record kind's body defines,
// or nil for a kind outside the closed set.
func RelayBodyMembers(kind string) []string {
	return append([]string(nil), relayBodyMembers[kind]...)
}

// AdmitRelayBatch applies the Payload Member Rule to a decoded relay batch,
// before any member of it is read, and returns a *MemberRuleError naming the
// reason it is refused. Every object at every depth is held to the rule's
// structural, duplicate and same-object case-variant rows. A name is also
// refused as a case variant of a name the contract defines for that object:
// the batch's names for the batch, a record's for each object element of
// records, and a kind's body names for the body of a record whose kind is a
// string of the closed set. A name no section defines for its object is
// tolerated: the cloud service judges each record's exact members.
func AdmitRelayBatch(batch []byte) error {
	if err := admit(nil, batch); err != nil {
		return err
	}
	// The rule has admitted the bytes, so they have one reading.
	var top map[string]json.RawMessage
	if json.Unmarshal(batch, &top) != nil {
		return &MemberRuleError{Reason: ReasonMalformedJSON}
	}
	if variesFrom(top, relayBatchMembers) {
		return &MemberRuleError{Reason: ReasonCaseVariantMember}
	}
	records := bytes.TrimLeft(top["records"], " \t\r\n")
	if len(records) == 0 || records[0] != '[' {
		return nil
	}
	var elements []json.RawMessage
	if json.Unmarshal(records, &elements) != nil {
		return &MemberRuleError{Reason: ReasonMalformedJSON}
	}
	for _, element := range elements {
		var record map[string]json.RawMessage
		if json.Unmarshal(element, &record) != nil {
			// Not an object: no record names hold for it.
			continue
		}
		if variesFrom(record, relayRecordMembers) {
			return &MemberRuleError{Reason: ReasonCaseVariantMember}
		}
		var kind string
		if raw, ok := record["kind"]; !ok || json.Unmarshal(raw, &kind) != nil {
			continue
		}
		names, ok := relayBodyMembers[kind]
		if !ok {
			continue
		}
		var body map[string]json.RawMessage
		if json.Unmarshal(record["body"], &body) != nil {
			continue
		}
		if variesFrom(body, names) {
			return &MemberRuleError{Reason: ReasonCaseVariantMember}
		}
	}
	return nil
}

// RelayBatchDevice reads an admitted batch's device_id, the routing member
// gateway-api/v3 Record Relay step 4 compares with the topic's device.
func RelayBatchDevice(batch []byte) (string, bool) {
	var top map[string]json.RawMessage
	if json.Unmarshal(batch, &top) != nil {
		return "", false
	}
	raw := bytes.TrimLeft(top["device_id"], " \t\r\n")
	var device string
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &device) != nil {
		return "", false
	}
	return device, true
}

// variesFrom reports whether a name of object differs from one of defined
// but is equal to it under the closed fold. strings.EqualFold picks out the
// candidates, as admitItems does, and each is confirmed under the rule's own
// fold as the sole member of an object.
func variesFrom(object map[string]json.RawMessage, defined []string) bool {
	for name := range object {
		for _, d := range defined {
			if name == d || !strings.EqualFold(name, d) {
				continue
			}
			sole, err := json.Marshal(map[string]any{name: nil})
			if err != nil || admit(defined, sole) != nil {
				return true
			}
		}
	}
	return false
}
