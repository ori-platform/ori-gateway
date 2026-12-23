// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package appnotice carries app-notice/v1 for the gateway: it judges each
// notice a runtime publishes, holds the accepted ones in a bounded durable
// store in the state directory, answers each with a signed acknowledgement,
// and serves the store to the LAN read of lan-app-api/v2 *App notices*. A
// notice is display text the runtime vouches for; the gateway holds it and
// changes no authority. An accepted notice never counts as the alert
// delivered.
package appnotice

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strconv"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"

	"github.com/ori-platform/ori-gateway/internal/canonb64"
	"github.com/ori-platform/ori-gateway/internal/contracts"
)

// The contract's own numbers (app-notice/v1), fixed in the release: no
// setting, payload or peer changes one.
const (
	// MaxPerDevice is the most notices the store holds for one device.
	MaxPerDevice = 500
	// MaxTextBytes bounds a notice's text in UTF-8 bytes.
	MaxTextBytes = 512
	// MaxSeq is the highest integer a notice's members may carry, 2^53 - 1.
	MaxSeq = 9007199254740991
)

// The acknowledgement's outcomes and reasons (app-notice/v1 The
// acknowledgement).
const (
	OutcomeAccepted = "accepted"
	OutcomeRefused  = "refused"
	// OutcomeWithheld is never published: a refused commit whose undo is not
	// yet known durable is not answered, since the refusal may yet prove
	// false. A receiver never reads silence as refused or accepted.
	OutcomeWithheld          = "withheld"
	ReasonUnsupportedVersion = "unsupported_version"
	ReasonMalformed          = "malformed"
	ReasonStoreFull          = "store_full"
	ReasonStoreUnavailable   = "store_unavailable"
)

// The notice kinds (alert-delivery/v1 Notices). A mandatory kind carries no
// class.
const (
	KindOptional           = "optional"
	KindTierD              = "tier_d"
	KindProtectionDegraded = "protection_degraded"
)

// recordKind is the kind of a notice's record under gateway-cloud-hop/v2
// Record kinds.
const recordKind = "app_notice"

var (
	alertIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)
	classPattern   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	// integerToken is a JSON number written as an integer: no fraction and
	// no exponent.
	integerToken = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)
	// positiveToken is an integer token of a record: from 1, unsigned.
	positiveToken = regexp.MustCompile(`^[1-9][0-9]*$`)
	// The record's patterns (gateway-cloud-hop/v2 The record): the
	// device_id of node-state/v1, a store epoch, and a runtime-posture/v1
	// key_identity.
	recordDevicePattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	storeEpochPattern   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	keyIdentityPattern  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// The members of a notice's record and of its body, exactly
// (gateway-cloud-hop/v2 The record; app-notice/v1 The notice's record).
var (
	noticeRecordMembers = []string{"body", "device_id", "key_identity", "kind", "record_id", "signatures", "store_epoch", "v"}
	noticeBodyMembers   = []string{"alert_id", "class", "created_at_ms", "notice", "text"}
)

// Notice is a notice as check 5 admitted it, and as the store holds it: its
// record's exact bytes, and the body members the LAN read serves, read from
// them.
type Notice struct {
	// Record is the notice's record as record_b64 carried it: the runtime
	// signed it, and the gateway never changes or verifies it.
	Record  []byte
	AlertID string
	// Kind is the notice member: optional, tier_d or protection_degraded.
	Kind string
	// Class is nil for a null class, always nil for a mandatory kind.
	Class       *string
	Text        string
	CreatedAtMS int64
}

// Judgement is check 5's answer for a notice whose envelope verified.
type Judgement struct {
	// Answered is false for a notice whose alert_id is missing or out of
	// its form: no member of it is echoed, so it is not answered.
	Answered bool
	// Reason is unsupported_version or malformed, or empty for a notice
	// that goes on to the store.
	Reason string
	// Notice is the admitted notice when Answered and Reason is empty.
	Notice Notice
}

// Judge applies check 5 of app-notice/v1 *Judging a notice* to a verified
// notice's members (decoded with json.Number), on device's topic: the
// alert_id first, unanswered when it is missing or out of its form; then a v
// that is an integer other than 1, unsupported_version; then every other
// member and the record record_b64 carries, malformed.
func Judge(m map[string]any, device string) Judgement {
	alertID, ok := m["alert_id"].(string)
	if !ok || !alertIDPattern.MatchString(alertID) {
		return Judgement{}
	}
	v, isInteger := integer(m["v"])
	if isInteger && v != "1" {
		return Judgement{Answered: true, Reason: ReasonUnsupportedVersion}
	}
	malformed := Judgement{Answered: true, Reason: ReasonMalformed}
	if !isInteger || m["message_type"] != contracts.AppNoticeMessageType {
		return malformed
	}
	if d, ok := m["device_id"].(string); !ok || d != device {
		return malformed
	}
	encoded, ok := m["record_b64"].(string)
	if !ok {
		return malformed
	}
	record, ok := canonb64.Std(encoded)
	if !ok {
		return malformed
	}
	n, ok := parseNoticeRecord(record, device)
	if !ok || n.AlertID != alertID {
		return malformed
	}
	return Judgement{Answered: true, Notice: n}
}

// parseNoticeRecord reads a notice's record: bytes that are one JSON object
// written as its own canonical bytes, holding gateway-cloud-hop/v2 *Verifying*
// checks 1 and 3 for the kind app_notice, of device. Its key and signature
// are not judged. The store reads every record it holds back through it.
func parseNoticeRecord(record []byte, device string) (Notice, bool) {
	canonical, err := canonicaljson.MarshalWire(record)
	if err != nil || !bytes.Equal(canonical, record) {
		return Notice{}, false
	}
	members, ok := exactObject(record, noticeRecordMembers)
	if !ok || string(members["v"]) != "1" {
		return Notice{}, false
	}
	if kind, ok := jsonString(members["kind"]); !ok || kind != recordKind {
		return Notice{}, false
	}
	if d, ok := jsonString(members["device_id"]); !ok || !recordDevicePattern.MatchString(d) || d != device {
		return Notice{}, false
	}
	if epoch, ok := jsonString(members["store_epoch"]); !ok || !storeEpochPattern.MatchString(epoch) {
		return Notice{}, false
	}
	if _, ok := recordInteger(members["record_id"]); !ok {
		return Notice{}, false
	}
	if key, ok := jsonString(members["key_identity"]); !ok || !keyIdentityPattern.MatchString(key) {
		return Notice{}, false
	}
	// Check 1 asks of signatures only that it is an array.
	if signatures := members["signatures"]; len(signatures) == 0 || signatures[0] != '[' {
		return Notice{}, false
	}
	body, ok := exactObject(members["body"], noticeBodyMembers)
	if !ok {
		return Notice{}, false
	}
	n := Notice{Record: record}
	if n.AlertID, ok = jsonString(body["alert_id"]); !ok {
		return Notice{}, false
	}
	if n.Kind, ok = jsonString(body["notice"]); !ok {
		return Notice{}, false
	}
	if string(body["class"]) != "null" {
		class, ok := jsonString(body["class"])
		if !ok {
			return Notice{}, false
		}
		n.Class = &class
	}
	if n.Text, ok = jsonString(body["text"]); !ok {
		return Notice{}, false
	}
	if n.CreatedAtMS, ok = recordInteger(body["created_at_ms"]); !ok || !validNotice(n) {
		return Notice{}, false
	}
	return n, true
}

// exactObject reads raw as a JSON object with exactly the named members.
func exactObject(raw json.RawMessage, names []string) (map[string]json.RawMessage, bool) {
	if len(raw) == 0 || raw[0] != '{' {
		return nil, false
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(raw, &members) != nil || len(members) != len(names) {
		return nil, false
	}
	for _, name := range names {
		if _, ok := members[name]; !ok {
			return nil, false
		}
	}
	return members, true
}

// jsonString reads a JSON string.
func jsonString(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

// validNotice holds every body member of n to its form: the alert_id's
// pattern, a known kind, a class of its pattern or null (null for a
// mandatory kind), a text of 1 to MaxTextBytes bytes, and a creation time
// from 1 to MaxSeq.
func validNotice(n Notice) bool {
	if !alertIDPattern.MatchString(n.AlertID) {
		return false
	}
	switch n.Kind {
	case KindOptional:
		if n.Class != nil && !classPattern.MatchString(*n.Class) {
			return false
		}
	case KindTierD, KindProtectionDegraded:
		if n.Class != nil {
			return false
		}
	default:
		return false
	}
	return len(n.Text) >= 1 && len(n.Text) <= MaxTextBytes && n.CreatedAtMS >= 1 && n.CreatedAtMS <= MaxSeq
}

// integer returns the text of a JSON number written as an integer.
func integer(v any) (string, bool) {
	n, ok := v.(json.Number)
	if !ok || !integerToken.MatchString(n.String()) {
		return "", false
	}
	return n.String(), true
}

// recordInteger reads a record's integer token, from 1 to MaxSeq, as
// written: no sign, fraction, exponent or leading zero.
func recordInteger(raw json.RawMessage) (int64, bool) {
	if !positiveToken.Match(raw) {
		return 0, false
	}
	return boundedInteger(string(raw))
}

// boundedInteger reads an integer token from 1 to MaxSeq.
func boundedInteger(token string) (int64, bool) {
	n, err := strconv.ParseInt(token, 10, 64)
	if err != nil || n < 1 || n > MaxSeq {
		return 0, false
	}
	return n, true
}
