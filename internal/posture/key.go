// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package posture

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/ori-platform/ori-gateway/internal/canonb64"
)

// Key is a runtime's 32-byte Ed25519 posture key, as gateway-config/v2
// posture.runtime_keys pins it.
type Key [32]byte

// Recognised is the key's identity under ed25519-key-admission/v1
// Recognising a key: its bytes with bit 255 cleared. A key and its negation
// share it, and runtime-posture/v1 keeps one held state for it.
type Recognised [32]byte

// Recognised returns the key's recognised identity.
func (k Key) Recognised() Recognised {
	r := Recognised(k)
	r[31] &= 0x7f
	return r
}

// spkiPrefix is the RFC 8410 SubjectPublicKeyInfo DER prefix of an Ed25519
// public key.
var spkiPrefix = []byte{0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00}

// Identity is the key's runtime-posture/v1 key_identity: sha256: and the hex
// SHA-256 of its SubjectPublicKeyInfo DER. It compares encodings, so a key and
// its negation have different identities.
func (k Key) Identity() string {
	sum := sha256.Sum256(append(append([]byte{}, spkiPrefix...), k[:]...))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Admission applies ed25519-key-admission/v1's refusal clauses to the key:
// the first clause that holds, or "" when it is admitted.
func (k Key) Admission() string { return admitKey(k) }

// Pin load rules of gateway-config/v2 posture, in their order.
const (
	RuleUnknownDevice   = "unknown_device"
	RuleMalformedKey    = "malformed_key"
	RuleInadmissibleKey = "inadmissible_key"
	RuleDuplicateKey    = "duplicate_key"
)

// PinError refuses a posture configuration under one load rule.
type PinError struct {
	Rule   string
	Device string
}

func (e *PinError) Error() string {
	return fmt.Sprintf("posture.runtime_keys: %s (device %q)", e.Rule, e.Device)
}

const pinPrefix = "ed25519:"

// ParsePin reads one posture.runtime_keys value: ed25519: followed by
// canonical padded Base64 of exactly 32 bytes. It returns the
// RuleMalformedKey or RuleInadmissibleKey failure, or the key.
func ParsePin(value string) (Key, string) {
	var key Key
	encoded, ok := strings.CutPrefix(value, pinPrefix)
	if !ok {
		return key, RuleMalformedKey
	}
	raw, ok := canonb64.Std(encoded)
	if !ok || len(raw) != len(key) {
		return key, RuleMalformedKey
	}
	copy(key[:], raw)
	if admitKey(key) != "" {
		return key, RuleInadmissibleKey
	}
	return key, ""
}
