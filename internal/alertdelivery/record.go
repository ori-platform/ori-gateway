// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package alertdelivery is the gateway's custody of runtime alert-delivery
// records, at v 1 and v 3 (alert-delivery/v1 Carriage and custody, as
// alert-delivery/v3 Versions amends check 4). The gateway holds no
// device or authority signing key and reads every member: it judges a record's form (a signature
// only for its length and encoding), never the signature itself, its outcome
// or its order;
// it holds each record's exact bytes durably, keyed by their digest; and its
// acknowledgement says only that it holds them. Nothing here grants,
// withholds or changes any authority.
package alertdelivery

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"regexp"
	"slices"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"

	"github.com/ori-platform/ori-gateway/internal/canonb64"
)

// Reasons of Carriage and custody checks 3 to 7, in their order.
const (
	ReasonNotCanonical       = "not_canonical"
	ReasonUnsupportedVersion = "unsupported_version"
	ReasonMalformed          = "malformed"
	ReasonUnknownDevice      = "unknown_device"
	ReasonDeviceMismatch     = "device_mismatch"
	ReasonQueueFull          = "queue_full"
	ReasonStoreUnavailable   = "store_unavailable"
	// VerdictReplayed is a digest already held: acknowledged queued, and no
	// refusal.
	VerdictReplayed = "replayed"
	// VerdictQueued is a record committed to custody.
	VerdictQueued = "queued"
)

const maxInteger = 1<<53 - 1

var (
	integerToken  = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
	devicePattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	opaquePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)
	classPattern  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	monthPattern  = regexp.MustCompile(`^[0-9]{4}-(0[1-9]|1[0-2])$`)
	notices       = []string{"optional", "tier_d", "protection_degraded"}
	// recordChannels gives each record version the gateway takes its channel
	// vocabulary (alert-delivery/v3 Versions and Records). No other v names a
	// record form.
	recordChannels = map[uint64][]string{
		1: {"sms", "whatsapp"},
		3: {"sms", "whatsapp", "app"},
	}
	outcomes        = []string{"accepted", "failed", "unconfirmed"}
	tallyReasons    = []string{"disabled", "capped"}
	detailCodes     = []string{"provider_refused", "provider_reported_failure", "not_submitted", "timeout_after_submit", "response_unreadable"}
	submissionNames = []string{
		"alert_id", "attempt_seq", "attempted_at_ms", "channel", "class", "delivery_attempt_id", "detail",
		"device_id", "issued_at_ms", "key_identity", "kind", "notice", "observation_seq", "outcome",
		"prior_outcome", "signature", "v",
	}
	tallyNames = []string{
		"channel", "class", "count", "device_id", "issued_at_ms", "key_identity", "kind", "month",
		"reason", "signature", "v",
	}
)

// Judge applies checks 3 to 6 of Carriage and custody to a message on
// topicDevice's alert-delivery topic, in order, and returns the first reason
// that fails, or "" for a record custody may take. Checks 1 and 2, Payload
// Size, Payload Volume and the Payload Member Rule, ran before. configured
// reports whether a device is in gateway.device_ids.
func Judge(configured func(string) bool, topicDevice string, payload []byte) string {
	canonical, err := canonicaljson.MarshalWire(payload)
	if err != nil || !bytes.Equal(canonical, payload) {
		return ReasonNotCanonical
	}
	deviceID, reason := form(payload)
	if reason != "" {
		return reason
	}
	if !configured(topicDevice) {
		return ReasonUnknownDevice
	}
	if deviceID != topicDevice {
		return ReasonDeviceMismatch
	}
	return ""
}

// form applies check 4: v first, then the record's members, each in its form.
// It returns the record's device_id.
func form(payload []byte) (string, string) {
	if len(payload) == 0 || payload[0] != '{' {
		return "", ReasonMalformed
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(payload, &members); err != nil {
		return "", ReasonMalformed
	}
	v, ok := integer(members["v"])
	if !ok {
		return "", ReasonMalformed
	}
	channels, ok := recordChannels[v]
	if !ok {
		return "", ReasonUnsupportedVersion
	}
	var names []string
	switch kind, _ := str(members["kind"]); kind {
	case "submission":
		names = submissionNames
	case "withheld_tally":
		names = tallyNames
	default:
		return "", ReasonMalformed
	}
	if len(members) != len(names) {
		return "", ReasonMalformed
	}
	for _, name := range names {
		if _, ok := members[name]; !ok {
			return "", ReasonMalformed
		}
	}
	deviceID, ok := matching(members["device_id"], devicePattern)
	if !ok || !matches(members["key_identity"], digestPattern) || !positive(members["issued_at_ms"]) ||
		!signature(members["signature"]) || !oneOf(members["channel"], channels) ||
		!(isNull(members["class"]) || matches(members["class"], classPattern)) {
		return "", ReasonMalformed
	}
	if len(names) == len(tallyNames) {
		if !oneOf(members["reason"], tallyReasons) || !matches(members["month"], monthPattern) || !positive(members["count"]) {
			return "", ReasonMalformed
		}
		// No cap names app, so a capped tally on it is outside the form.
		if oneOf(members["reason"], []string{"capped"}) && oneOf(members["channel"], []string{"app"}) {
			return "", ReasonMalformed
		}
		return deviceID, ""
	}
	seq, ok := integer(members["observation_seq"])
	if !ok || seq > 3 ||
		!matches(members["alert_id"], opaquePattern) || !matches(members["delivery_attempt_id"], opaquePattern) ||
		!oneOf(members["notice"], notices) || !oneOf(members["outcome"], outcomes) ||
		!(isNull(members["prior_outcome"]) || oneOf(members["prior_outcome"], outcomes)) ||
		!(isNull(members["detail"]) || oneOf(members["detail"], detailCodes)) ||
		!positive(members["attempt_seq"]) || !positive(members["attempted_at_ms"]) {
		return "", ReasonMalformed
	}
	return deviceID, ""
}

// integer reads a JSON integer token from 1 to 2^53 - 1, as written: no sign,
// fraction, exponent or leading zero.
func integer(raw json.RawMessage) (uint64, bool) {
	if !integerToken.Match(raw) || len(raw) > 16 {
		return 0, false
	}
	var v uint64
	for _, c := range raw {
		v = v*10 + uint64(c-'0')
	}
	return v, v >= 1 && v <= maxInteger
}

func positive(raw json.RawMessage) bool {
	_, ok := integer(raw)
	return ok
}

func isNull(raw json.RawMessage) bool { return string(raw) == "null" }

// str reads a JSON string. The bytes are canonical, so a string a pattern or
// vocabulary admits needs no escape.
func str(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

func matching(raw json.RawMessage, pattern *regexp.Regexp) (string, bool) {
	s, ok := str(raw)
	if !ok || !pattern.MatchString(s) {
		return "", false
	}
	return s, true
}

func matches(raw json.RawMessage, pattern *regexp.Regexp) bool {
	_, ok := matching(raw, pattern)
	return ok
}

func oneOf(raw json.RawMessage, values []string) bool {
	s, ok := str(raw)
	return ok && slices.Contains(values, s)
}

// signature holds a signature to its form: canonical padded RFC 4648 Base64
// of 64 bytes. It is never verified here.
func signature(raw json.RawMessage) bool {
	encoded, ok := str(raw)
	if !ok {
		return false
	}
	decoded, ok := canonb64.Std(encoded)
	return ok && len(decoded) == ed25519.SignatureSize
}
