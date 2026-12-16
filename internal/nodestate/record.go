// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package nodestate receives node-state/v1 records: it judges each one under
// that contract's Receiving checks 3 to 10, holds the accepted record per
// device and recognised key in memory only, and hands each accepted record's
// exact bytes on to be sent. It never re-serialises, re-signs, merges or
// edits a record. A record is a report: nothing here grants, withholds or
// changes any authority, and no verdict is ever answered or sent to a device.
package nodestate

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"regexp"
	"slices"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"

	"github.com/ori-platform/ori-gateway/internal/canonb64"
	"github.com/ori-platform/ori-gateway/internal/posture"
)

// Refusal reasons of Receiving checks 3 to 9, and the verdicts of check 10.
const (
	ReasonNotCanonical     = "not_canonical"
	ReasonMalformed        = "malformed"
	ReasonUnknownDevice    = "unknown_device"
	ReasonDeviceMismatch   = "device_mismatch"
	ReasonNoPinnedKey      = "no_pinned_key"
	ReasonKeyMismatch      = "key_mismatch"
	ReasonSignatureInvalid = "signature_invalid"

	VerdictAccepted   = "accepted"
	VerdictReplayed   = "replayed"
	VerdictConflict   = "conflict"
	VerdictLowerTuple = "lower_tuple"
)

// MaxNodes bounds a record's nodes.
const MaxNodes = 64

// signingDomain prefixes the signing input, followed by one NUL byte.
const signingDomain = "ori.node_state.v1"

const maxInteger = 1<<53 - 1

var (
	integerToken      = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
	devicePattern     = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	nodeDevicePattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,48}$`)
	digestPattern     = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	transitions       = []string{"registered", "promoted", "superseded", "discarded", "revoked", "reinstated", "reprovisioned"}
)

// The members of a record, a node object and an anchor object, in name
// order, which is their canonical order.
var (
	recordMembers = []string{"boot_generation", "device_id", "issued_at_ms", "key_identity", "node_state_seq", "nodes", "signature", "v"}
	nodeMembers   = []string{"active", "device_id", "last_transition", "pending", "revoked"}
	anchorMembers = []string{"anchor_epoch_id", "key_epoch_id"}
)

// Record is a record that passed checks 3 and 4: its exact bytes and the
// members ordering and judgement read.
type Record struct {
	Bytes          []byte
	DeviceID       string
	KeyIdentity    string
	BootGeneration uint64
	NodeStateSeq   uint64
	signature      []byte
	members        map[string]json.RawMessage
}

// Parse applies checks 3 and 4: the bytes must be exactly the canonical bytes
// of the object they parse to, and that object must be a record. Checks 1 and
// 2, Payload Size, Payload Volume and the Payload Member Rule, ran before.
func Parse(payload []byte) (*Record, string) {
	canonical, err := canonicaljson.MarshalWire(payload)
	if err != nil || !bytes.Equal(canonical, payload) {
		return nil, ReasonNotCanonical
	}
	members, ok := object(payload, recordMembers)
	if !ok {
		return nil, ReasonMalformed
	}
	rec := &Record{Bytes: payload, members: members}
	if v, ok := integer(members["v"]); !ok || v != 1 {
		return nil, ReasonMalformed
	}
	if rec.BootGeneration, ok = integer(members["boot_generation"]); !ok {
		return nil, ReasonMalformed
	}
	if rec.NodeStateSeq, ok = integer(members["node_state_seq"]); !ok {
		return nil, ReasonMalformed
	}
	if _, ok = integer(members["issued_at_ms"]); !ok {
		return nil, ReasonMalformed
	}
	if rec.DeviceID, ok = matching(members["device_id"], devicePattern); !ok {
		return nil, ReasonMalformed
	}
	if rec.KeyIdentity, ok = matching(members["key_identity"], digestPattern); !ok {
		return nil, ReasonMalformed
	}
	if !nodes(members["nodes"]) {
		return nil, ReasonMalformed
	}
	encoded, ok := str(members["signature"])
	if !ok {
		return nil, ReasonMalformed
	}
	signature, ok := canonb64.Std(encoded)
	if !ok || len(signature) != ed25519.SignatureSize {
		return nil, ReasonMalformed
	}
	rec.signature = signature
	return rec, ""
}

// object reads raw as a JSON object with exactly the named members.
func object(raw json.RawMessage, names []string) (map[string]json.RawMessage, bool) {
	if len(raw) == 0 || raw[0] != '{' {
		return nil, false
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil || len(members) != len(names) {
		return nil, false
	}
	for _, name := range names {
		if _, ok := members[name]; !ok {
			return nil, false
		}
	}
	return members, true
}

// nodes holds the nodes member to its form: an array of at most MaxNodes
// node objects in strictly ascending byte order of device_id, none revoked
// with a pending anchor.
func nodes(raw json.RawMessage) bool {
	if len(raw) == 0 || raw[0] != '[' {
		return false
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil || len(entries) > MaxNodes {
		return false
	}
	previous := ""
	for i, entry := range entries {
		node, ok := object(entry, nodeMembers)
		if !ok {
			return false
		}
		id, ok := matching(node["device_id"], nodeDevicePattern)
		if !ok || (i > 0 && id <= previous) {
			return false
		}
		previous = id
		var revoked bool
		switch string(node["revoked"]) {
		case "true":
			revoked = true
		case "false":
		default:
			return false
		}
		if !anchorOrNull(node["active"]) || !anchorOrNull(node["pending"]) {
			return false
		}
		if revoked && !isNull(node["pending"]) {
			return false
		}
		if !isNull(node["last_transition"]) {
			name, ok := str(node["last_transition"])
			if !ok || !slices.Contains(transitions, name) {
				return false
			}
		}
	}
	return true
}

func anchorOrNull(raw json.RawMessage) bool {
	if isNull(raw) {
		return true
	}
	anchor, ok := object(raw, anchorMembers)
	if !ok {
		return false
	}
	for _, name := range anchorMembers {
		if _, ok := matching(anchor[name], digestPattern); !ok {
			return false
		}
	}
	return true
}

// integer reads a JSON integer token from 1 to 2^53 - 1, as written: no sign,
// fraction, exponent or leading zero.
func integer(raw json.RawMessage) (uint64, bool) {
	if len(raw) > 16 || !integerToken.Match(raw) {
		return 0, false
	}
	var v uint64
	for _, c := range raw {
		v = v*10 + uint64(c-'0')
	}
	return v, v >= 1 && v <= maxInteger
}

func isNull(raw json.RawMessage) bool { return string(raw) == "null" }

// str reads a JSON string. Every string a pattern admits is ASCII and needs
// no escape.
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

// signingInput is the domain, one NUL byte, and the canonical bytes of the
// record without its signature member. The record's bytes are canonical, so
// each member's value is already in canonical form: the unsigned canonical
// bytes are the remaining members in name order, written as they arrived.
func (r *Record) signingInput() []byte {
	var b bytes.Buffer
	b.WriteString(signingDomain)
	b.WriteByte(0)
	b.WriteByte('{')
	first := true
	for _, name := range recordMembers {
		if name == "signature" {
			continue
		}
		if !first {
			b.WriteByte(',')
		}
		first = false
		b.WriteByte('"')
		b.WriteString(name)
		b.WriteString(`":`)
		b.Write(r.members[name])
	}
	b.WriteByte('}')
	return b.Bytes()
}

// Judge applies checks 3 to 9 to a message on topicDevice's node-state
// topic, against the configured devices and the keys posture.runtime_keys
// pins. It returns the record and its pinned key, or the reason of the first
// check that fails. It changes nothing.
func Judge(pins posture.Pins, topicDevice string, payload []byte) (*Record, posture.Key, string) {
	rec, reason := Parse(payload)
	if reason != "" {
		return nil, posture.Key{}, reason
	}
	if !slices.Contains(pins.Devices, topicDevice) {
		return nil, posture.Key{}, ReasonUnknownDevice
	}
	if rec.DeviceID != topicDevice {
		return nil, posture.Key{}, ReasonDeviceMismatch
	}
	key, pinned := pins.Keys[topicDevice]
	if !pinned {
		return nil, posture.Key{}, ReasonNoPinnedKey
	}
	if rec.KeyIdentity != key.Identity() {
		return nil, posture.Key{}, ReasonKeyMismatch
	}
	// Every pin was admitted under ed25519-key-admission/v1 when the
	// configuration was loaded (posture.ParsePin), so crypto/ed25519's
	// cofactorless equation with strict decoding gives
	// ed25519-verification/v1's verdict.
	if !ed25519.Verify(ed25519.PublicKey(key[:]), rec.signingInput(), rec.signature) {
		return nil, posture.Key{}, ReasonSignatureInvalid
	}
	return rec, key, ""
}
