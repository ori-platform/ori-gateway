// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package posture receives runtime-posture/v1 records: it judges each one
// under that contract's Receiving checks 3 to 11, holds the accepted record
// per device and recognised key, and reports each configured device's
// posture state for site health to carry. It carries the runtime's bytes
// unchanged and never re-serialises, re-signs, merges or edits one. A record
// is a report: nothing here grants, withholds or changes any authority, and
// no verdict is ever answered or sent to a device.
package posture

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"slices"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"
)

// Refusal reasons of Receiving checks 3 to 10, and the verdicts of check 11.
const (
	ReasonNotCanonical     = "not_canonical"
	ReasonMalformed        = "malformed"
	ReasonUnknownDevice    = "unknown_device"
	ReasonDeviceMismatch   = "device_mismatch"
	ReasonNoPinnedKey      = "no_pinned_key"
	ReasonKeyMismatch      = "key_mismatch"
	ReasonSignatureInvalid = "signature_invalid"
	ReasonStaleTimestamp   = "stale_timestamp"
	ReasonFutureTimestamp  = "future_timestamp"

	VerdictAccepted         = "accepted"
	VerdictReplayed         = "replayed"
	VerdictConflict         = "conflict"
	VerdictLowerTuple       = "lower_tuple"
	VerdictStoreUnavailable = "store_unavailable"
)

// Bounds of runtime-posture/v1, in milliseconds.
const (
	// SkewBound is check 10's bound, whatever skew envelopes are judged under.
	SkewBound = 300000
	// RegressionBound is how far a greater pair's issued_at_ms may fall below
	// the held record's before the pair is a conflict.
	RegressionBound = 300000
	// CurrentBound is the greatest age at which a held record is current.
	CurrentBound = 900000
)

// signingDomain prefixes the signing input, followed by one NUL byte.
const signingDomain = "ori.runtime_posture.v1"

const maxInteger = 1<<53 - 1

var (
	integerToken  = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
	devicePattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	// releasePattern admits only -rc.N pre-releases; the length is bounded apart.
	releasePattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?$`)
	digestPattern  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	classPattern   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	profiles       = []string{"development", "staging", "production"}
)

const (
	maxReleaseLength = 64
	maxAlertClasses  = 10
)

var recordMembers = []string{
	"alert_classes", "boot_generation", "commissioned_binding", "deployment_profile",
	"device_id", "issued_at_ms", "key_identity", "posture_seq", "release", "signature", "v",
}

// Record is a record that passed checks 3 and 4: its exact bytes and the
// members ordering and judgement read.
type Record struct {
	Bytes          []byte
	DeviceID       string
	KeyIdentity    string
	BootGeneration uint64
	PostureSeq     uint64
	IssuedAtMS     int64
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
	var members map[string]json.RawMessage
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	if err := decoder.Decode(&members); err != nil || members == nil {
		return nil, ReasonMalformed
	}
	if len(members) != len(recordMembers) {
		return nil, ReasonMalformed
	}
	for _, name := range recordMembers {
		if _, ok := members[name]; !ok {
			return nil, ReasonMalformed
		}
	}
	rec := &Record{Bytes: payload, members: members}
	var ok bool
	if v, ok := integer(members["v"]); !ok || v != 1 {
		return nil, ReasonMalformed
	}
	if rec.BootGeneration, ok = integer(members["boot_generation"]); !ok {
		return nil, ReasonMalformed
	}
	if rec.PostureSeq, ok = integer(members["posture_seq"]); !ok {
		return nil, ReasonMalformed
	}
	issued, ok := integer(members["issued_at_ms"])
	if !ok {
		return nil, ReasonMalformed
	}
	rec.IssuedAtMS = int64(issued)
	if rec.DeviceID, ok = matching(members["device_id"], devicePattern); !ok {
		return nil, ReasonMalformed
	}
	if rec.KeyIdentity, ok = matching(members["key_identity"], digestPattern); !ok {
		return nil, ReasonMalformed
	}
	if !isNull(members["release"]) {
		release, ok := matching(members["release"], releasePattern)
		if !ok || len(release) > maxReleaseLength {
			return nil, ReasonMalformed
		}
	}
	profile, ok := str(members["deployment_profile"])
	if !ok || !slices.Contains(profiles, profile) {
		return nil, ReasonMalformed
	}
	if !isNull(members["commissioned_binding"]) {
		if _, ok := matching(members["commissioned_binding"], digestPattern); !ok {
			return nil, ReasonMalformed
		}
	}
	if !alertClasses(members["alert_classes"]) {
		return nil, ReasonMalformed
	}
	encoded, ok := str(members["signature"])
	if !ok {
		return nil, ReasonMalformed
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(signature) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(signature) != encoded {
		return nil, ReasonMalformed
	}
	rec.signature = signature
	return rec, ""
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

func isNull(raw json.RawMessage) bool { return string(raw) == "null" }

// str reads a JSON string. Checks 3 and 4 have run, so it is ASCII once its
// pattern holds; a string that needs an escape is not canonical bytes of any
// value a pattern admits.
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

// alertClasses holds alert_classes to its form: an array of at most 10
// strings, each matching the class pattern, in strictly ascending byte order.
func alertClasses(raw json.RawMessage) bool {
	if len(raw) == 0 || raw[0] != '[' {
		return false
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil || len(entries) > maxAlertClasses {
		return false
	}
	previous := ""
	for i, entry := range entries {
		name, ok := matching(entry, classPattern)
		if !ok || (i > 0 && name <= previous) {
			return false
		}
		previous = name
	}
	return true
}

// signingInput is the domain, one NUL byte, and the canonical bytes of the
// record without its signature member. The record's bytes are canonical, so
// each member's value is already in canonical form and the names need no
// escape: the unsigned canonical bytes are the remaining members in name
// order, written as they arrived.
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

// Pins is the configuration a record is judged against: the configured
// devices and each pinned device's key.
type Pins struct {
	Devices []string
	Keys    map[string]Key
}

func (p Pins) configured(deviceID string) bool { return slices.Contains(p.Devices, deviceID) }

// Judge applies checks 3 to 10 to a message on topicDevice's posture topic,
// received when the gateway's wall clock read wallMS. It returns the record
// and its pinned key, or the reason of the first check that fails. It changes
// nothing.
func Judge(pins Pins, topicDevice string, payload []byte, wallMS int64) (*Record, Key, string) {
	rec, reason := Parse(payload)
	if reason != "" {
		return nil, Key{}, reason
	}
	if !pins.configured(topicDevice) {
		return nil, Key{}, ReasonUnknownDevice
	}
	if rec.DeviceID != topicDevice {
		return nil, Key{}, ReasonDeviceMismatch
	}
	key, pinned := pins.Keys[topicDevice]
	if !pinned {
		return nil, Key{}, ReasonNoPinnedKey
	}
	if rec.KeyIdentity != key.Identity() {
		return nil, Key{}, ReasonKeyMismatch
	}
	// Every pin was admitted under ed25519-key-admission/v1 before it is
	// used (ParsePin, NewReceiver), so crypto/ed25519's cofactorless
	// equation with strict decoding gives ed25519-verification/v1's verdict.
	if !ed25519.Verify(ed25519.PublicKey(key[:]), rec.signingInput(), rec.signature) {
		return nil, Key{}, ReasonSignatureInvalid
	}
	switch {
	case wallMS-rec.IssuedAtMS > SkewBound:
		return nil, Key{}, ReasonStaleTimestamp
	case rec.IssuedAtMS-wallMS > SkewBound:
		return nil, Key{}, ReasonFutureTimestamp
	}
	return rec, key, ""
}
