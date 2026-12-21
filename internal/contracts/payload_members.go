// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package contracts

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"
)

// definedMembers are each family's defined members under gateway-api/v2's
// Payload Member Rule: the JSON example keys and Field table names of the
// sections that give the family's members, with the Envelope Members keys.
// They hold for every object of a payload, at any depth. The vendored
// payload-members-v3 corpus lists the same sets.
var definedMembers = map[string][]string{
	FamilyGatewayHealth: {
		"auth", "body_limit_bytes", "ciphertext", "enabled", "encrypted",
		"encryption", "format", "key_id", "loopback_only", "nonce", "provider",
		"provider_cidr_count", "ready", "request_timeout_ms",
		"runtime_target_configured", "scheme", "signature", "signed_at_ms",
		"sim_available", "source_cidrs_configured", "status", "timestamp_ms",
		"uptime_s", "webhook_bridge",
	},
	FamilyRuntimeHeartbeat: {
		"action_event_type", "active_triggers", "attestation_gap_count", "auth",
		"available", "chain_head_hash", "ciphertext", "degradation_reasons",
		"device_id", "encrypted", "encryption", "evidence", "format",
		"gateway_seen_ms", "key_id", "last_seen_ms", "nonce", "scheme", "signature",
		"signed_at_ms", "status",
	},
	FamilyReasoningRequest: {
		"action_tier_hint", "auth", "ciphertext", "context", "device_id",
		"encrypted", "encryption", "format", "history", "key_id", "nonce",
		"producer_time", "prompt", "received_at_ms", "request_id", "scheme",
		"sensor_type", "signature", "signed_at_ms", "timeout_ms", "timestamp",
		"trigger_name", "unit", "value",
	},
	FamilyReasoningResponse: {
		"action_tier", "auth", "ciphertext", "confidence", "device_id", "encrypted",
		"encryption", "error", "format", "key_id", "latency_ms", "model", "nonce",
		"proposed_action", "request_id", "scheme", "signature", "signed_at_ms",
		"text", "tokens_used",
	},
	FamilyEnrichmentRequest: {
		"auth", "ciphertext", "device_id", "encrypted", "encryption", "format",
		"history_window", "key_id", "nonce", "operator_message", "proposal_id",
		"proposed_action", "quality", "reading_value", "request_id",
		"safe_default_action", "scheme", "sensor_id", "sensor_type", "signature",
		"signed_at_ms", "skill_name", "timeout_ms", "timestamp_ms", "trigger_name",
		"unit", "value",
	},
	FamilyEnrichmentResponse: {
		"auth", "ciphertext", "device_id", "encrypted", "encryption", "error",
		"estimated_impact", "explanation", "format", "key_id", "latency_ms", "model",
		"nonce", "proposal_id", "provider", "recommended_operator_context",
		"request_id", "scheme", "signature", "signed_at_ms", "tokens_used",
	},
	FamilyExportRequest: {
		"action_executed", "action_name", "action_taken",
		"approval_timeout_seconds", "approved", "attestation_seq",
		"attestation_status", "auth", "avg_value", "bucket_ms", "ciphertext",
		"contributed_to", "correlation_id", "created_at",
		"decision_latency_ms", "device_id", "encrypted", "encryption", "end_ms",
		"executed", "export_type", "final_action_result", "format", "history_window",
		"input_attestation_grade", "input_firmware_boot_id",
		"input_firmware_device_id", "input_firmware_seq", "input_posture", "key_id",
		"latency_ms", "later_outcome", "limit", "location", "max_value", "min_value",
		"model", "nonce", "operator_decision", "operator_response",
		"operator_response_channel", "operator_response_received_at_ms",
		"page_token", "params", "producer_time", "prompt", "prompt_context_summary",
		"proposal_id", "proposed_action", "quality", "reading_timestamp",
		"reading_unit", "reading_value", "reasoning_model", "reasoning_source",
		"reasoning_status",
		"reasoning_tier", "received_at_ms", "record_key", "record_kind",
		"request_id", "response", "safe_default_action", "safe_default_used",
		"sample_count", "scheme", "sensor_id", "sensor_type", "signature",
		"signed_at_ms", "since_ms", "site_type", "skill_name", "start_ms", "tier",
		"tier_used", "timestamp", "timezone", "tokens_used", "trigger_name", "unit",
		"until_ms", "value",
	},
	FamilyExportResponse: {
		"action_executed", "action_name", "action_taken",
		"approval_timeout_seconds", "approved", "attestation_seq",
		"attestation_status", "auth", "avg_value", "bucket_ms", "ciphertext",
		"complete", "contributed_to", "correlation_id", "created_at",
		"decision_latency_ms", "device_id", "encrypted", "encryption", "end_ms",
		"error", "executed", "export_type", "final_action_result", "format",
		"history_window", "input_attestation_grade", "input_firmware_boot_id",
		"input_firmware_device_id", "input_firmware_seq", "input_posture", "items",
		"key_id", "latency_ms", "later_outcome", "location", "max_value",
		"min_value", "model", "next_page_token", "nonce", "operator_decision",
		"operator_response", "operator_response_channel",
		"operator_response_received_at_ms", "producer_time", "prompt",
		"prompt_context_summary", "proposal_id", "proposed_action", "quality",
		"reading_timestamp", "reading_unit", "reading_value", "reasoning_model",
		"reasoning_source", "reasoning_status", "reasoning_tier", "received_at_ms", "record_key",
		"record_kind", "request_id", "response", "safe_default_action",
		"safe_default_used", "sample_count", "scheme", "sensor_id", "sensor_type",
		"signature", "signed_at_ms", "site_type", "skill_name", "start_ms", "tier",
		"tier_used", "timestamp", "timezone", "tokens_used", "trigger_name", "unit",
		"value",
	},
	FamilyEvidenceOutbound: {
		"artifact_b64", "artifact_type", "auth", "ciphertext", "device_id",
		"encrypted", "encryption", "format", "key_id", "nonce", "scheme",
		"signature", "signed_at_ms",
	},
	FamilyEvidenceOutboundAck: {
		"acknowledged_at_ms", "artifact_digest", "artifact_type", "auth",
		"ciphertext", "device_id", "encrypted", "encryption", "format", "key_id",
		"nonce", "outcome", "reason", "scheme", "signature", "signed_at_ms",
	},
	FamilyEvidenceInbound: {
		"artifact", "artifact_type", "auth", "ciphertext", "custody_at_ms",
		"device_id", "encrypted", "encryption", "envelope_digest", "format",
		"key_id", "local_seq", "mac", "nonce", "scheme", "signature", "signed_at_ms",
		"v",
	},
	FamilyRuntimePosture: {
		"alert_classes", "auth", "boot_generation", "ciphertext",
		"commissioned_binding", "deployment_profile", "device_id", "encrypted",
		"encryption", "format", "issued_at_ms", "key_id", "key_identity", "nonce",
		"posture_seq", "release", "scheme", "signature", "signed_at_ms", "v",
	},
	FamilyRuntimeNodeState: {
		"active", "anchor_epoch_id", "auth", "boot_generation", "ciphertext",
		"device_id", "encrypted", "encryption", "format", "issued_at_ms",
		"key_epoch_id", "key_id", "key_identity", "last_transition",
		"node_state_seq", "nodes", "nonce", "pending", "revoked", "scheme",
		"signature", "signed_at_ms", "v",
	},
	FamilyRuntimeAlertDelivery: {
		"alert_id", "attempt_seq", "attempted_at_ms", "auth", "channel",
		"ciphertext", "class", "count", "delivery_attempt_id", "detail",
		"device_id", "encrypted", "encryption", "format", "issued_at_ms",
		"key_id", "key_identity", "kind", "month", "nonce", "notice",
		"observation_seq", "outcome", "prior_outcome", "reason", "scheme",
		"signature", "signed_at_ms", "v",
	},
	FamilyRuntimeAlertDeliveryAck: {
		"acknowledged_at_ms", "auth", "ciphertext", "device_id", "encrypted",
		"encryption", "format", "key_id", "nonce", "outcome", "reason",
		"record_digest", "scheme", "signature", "signed_at_ms",
	},
	// app-notice/v1 The notice and The acknowledgement, with the Envelope
	// Members keys; the app-notice corpus lists the same sets.
	FamilyRuntimeAppNotice: {
		"alert_id", "auth", "ciphertext", "class", "created_at_ms", "device_id",
		"encrypted", "encryption", "format", "key_id", "message_type", "nonce",
		"notice", "scheme", "signature", "signed_at_ms", "text", "v",
	},
	FamilyRuntimeAppNoticeAck: {
		"acknowledged_at_ms", "alert_id", "auth", "ciphertext", "device_id",
		"encrypted", "encryption", "format", "key_id", "message_type", "nonce",
		"outcome", "reason", "scheme", "signature", "signed_at_ms", "v",
	},
	// The four LAN families share one section, so one set.
	FamilyLanProposal:           lanRelayMembers,
	FamilyLanReply:              lanRelayMembers,
	FamilyLanDisclosureRequest:  lanRelayMembers,
	FamilyLanDisclosureResponse: lanRelayMembers,
	FamilyEvidenceInboundAck: {
		"acknowledged_at_ms", "artifact_digest", "artifact_type", "auth",
		"ciphertext", "device_id", "encrypted", "encryption", "format", "key_id",
		"nonce", "outcome", "reason", "scheme", "signature", "signed_at_ms",
	},
}

// lanRelayMembers are the defined members of gateway-api/v2 LAN Tier C Reply
// Relay, which gives every LAN family's members, with the Envelope Members
// keys.
var lanRelayMembers = []string{
	"allowed_proposal_ids", "app_signatures", "app_spki_b64",
	"app_spki_sha256", "auth", "authority_snapshot_digest", "ciphertext",
	"client_nonce", "created_at_ms", "device_id", "encrypted", "encryption",
	"expires_at_ms", "format", "identity_epoch", "key_id", "message_type",
	"nonce", "operation", "proposal_id", "proposal_ids", "reply",
	"request_id", "scheme", "signature", "signed_at_ms", "site_id",
	"summary", "v",
}

// itemMembers are the further defined members that hold only for the objects
// that are elements of a payload's top-level `items` array, never for the
// objects nested inside them: for an export response, the member table of
// gateway-api/v2's health-status reading and the names it reads a health
// item's shape by. The vendored corpus lists the same sets as item_members.
var itemMembers = map[string][]string{
	FamilyExportResponse: {
		"action_log_records", "alert_outbox", "capability_posture", "commissioning",
		"community_skills", "config_authority", "critical", "degradation_reasons",
		"device_id", "device_policy", "evidence", "firmware_controller_profiles",
		"firmware_liveness", "firmware_mqtt_operator", "firmware_reading_age",
		"gateway_broker_posture", "health_socket_path", "last_alert_timestamps",
		"projection", "remote_command_lockout", "safety", "safety_registry",
		"safety_zones", "sensors", "skill_hooks", "state_store_encryption", "status",
		"telemetry_export", "unknown_critical_blocks", "uptime_s",
	},
}

// ItemMembers returns a copy of family's item members, or nil when it has
// none.
func ItemMembers(family string) []string {
	return slices.Clone(itemMembers[family])
}

// DefinedMembers returns a copy of family's defined members, or nil for a
// topic outside the table.
func DefinedMembers(family string) []string {
	return slices.Clone(definedMembers[family])
}

// Member rule refusal reasons, in the contract's order of precedence.
const (
	ReasonInvalidUnicode    = "invalid_unicode"
	ReasonMalformedJSON     = "malformed_json"
	ReasonNestingTooDeep    = "nesting_too_deep"
	ReasonTrailingData      = "trailing_data"
	ReasonDuplicateMember   = "duplicate_member"
	ReasonCaseVariantMember = "case_variant_member"
	ReasonNotAnObject       = "not_an_object"
)

var memberRuleReasons = []struct {
	err    error
	reason string
}{
	{canonicaljson.ErrInvalidUnicode, ReasonInvalidUnicode},
	{canonicaljson.ErrMalformedJSON, ReasonMalformedJSON},
	{canonicaljson.ErrNestingTooDeep, ReasonNestingTooDeep},
	{canonicaljson.ErrTrailingData, ReasonTrailingData},
	{canonicaljson.ErrDuplicateMember, ReasonDuplicateMember},
	{canonicaljson.ErrCaseVariantMember, ReasonCaseVariantMember},
	{canonicaljson.ErrNotAnObject, ReasonNotAnObject},
}

// MemberRuleError is a payload the Payload Member Rule refuses. Its message is
// the reason alone: nothing of the payload, which no reader may rely on.
type MemberRuleError struct {
	Reason string
}

func (e *MemberRuleError) Error() string { return "payload refused: " + e.Reason }

// AdmitPayload applies gateway-api/v2's Payload Member Rule to a payload of
// family, before any member of it is read, and returns a *MemberRuleError
// naming the reason it is refused. An admitted payload has one reading: a
// struct decode of it matches only members spelled exactly, as long as the
// struct names only defined members.
func AdmitPayload(family string, payload []byte) error {
	members, ok := definedMembers[family]
	if !ok {
		return fmt.Errorf("contracts: %q is not a payload family", family)
	}
	if err := admit(members, payload); err != nil {
		return err
	}
	return admitItems(itemMembers[family], payload)
}

// AdmitPayloadWithMembers applies the rule with an explicit member set; nil
// defines none.
func AdmitPayloadWithMembers(members []string, payload []byte) error {
	return admit(members, payload)
}

// admitItems applies the item members to the direct members of each object
// element of an admitted payload's top-level items array. The payload has
// passed the rule, so it is one well-formed object with no duplicate member.
// One streaming pass collects each element's own names, copying no value.
// strings.EqualFold, which for an ASCII name matches exactly the names the
// closed fold makes equal to it, picks out the candidates, and each is
// confirmed under the rule's own fold as the sole member of an object, so
// nothing nested inside an element is held to the item members.
func admitItems(items []string, payload []byte) error {
	if len(items) == 0 {
		return nil
	}
	names, err := itemElementNames(payload)
	if err != nil {
		return &MemberRuleError{Reason: ReasonMalformedJSON}
	}
	for name := range names {
		for _, member := range items {
			if name == member || !strings.EqualFold(name, member) {
				continue
			}
			sole, err := json.Marshal(map[string]any{name: nil})
			if err != nil {
				return &MemberRuleError{Reason: ReasonMalformedJSON}
			}
			if err := admit(items, sole); err != nil {
				return err
			}
		}
	}
	return nil
}

// itemElementNames returns the distinct names of the direct members of every
// object in the payload's top-level items array.
func itemElementNames(payload []byte) (map[string]struct{}, error) {
	names := map[string]struct{}{}
	dec := json.NewDecoder(bytes.NewReader(payload))
	if _, err := dec.Token(); err != nil { // the payload's '{'
		return nil, err
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if key != "items" {
			if err := skipValue(dec); err != nil {
				return nil, err
			}
			continue
		}
		open, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if open != json.Delim('[') {
			if err := skipOpened(dec, open); err != nil {
				return nil, err
			}
			continue
		}
		for dec.More() {
			element, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if element != json.Delim('{') {
				if err := skipOpened(dec, element); err != nil {
					return nil, err
				}
				continue
			}
			for dec.More() {
				name, err := dec.Token()
				if err != nil {
					return nil, err
				}
				names[name.(string)] = struct{}{}
				if err := skipValue(dec); err != nil {
					return nil, err
				}
			}
			if _, err := dec.Token(); err != nil { // the element's '}'
				return nil, err
			}
		}
		if _, err := dec.Token(); err != nil { // the array's ']'
			return nil, err
		}
	}
	return names, nil
}

// skipValue reads past the next value.
func skipValue(dec *json.Decoder) error {
	token, err := dec.Token()
	if err != nil {
		return err
	}
	return skipOpened(dec, token)
}

// skipOpened reads past the rest of a value whose first token was token.
func skipOpened(dec *json.Decoder, token json.Token) error {
	if token != json.Delim('{') && token != json.Delim('[') {
		return nil
	}
	for depth := 1; depth > 0; {
		token, err := dec.Token()
		if err != nil {
			return err
		}
		switch token {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
	}
	return nil
}

func admit(members []string, payload []byte) error {
	_, err := canonicaljson.DecodeStrict(payload, &canonicaljson.Shape{Members: members})
	if err == nil {
		return nil
	}
	for _, r := range memberRuleReasons {
		if errors.Is(err, r.err) {
			return &MemberRuleError{Reason: r.reason}
		}
	}
	return &MemberRuleError{Reason: ReasonMalformedJSON}
}
