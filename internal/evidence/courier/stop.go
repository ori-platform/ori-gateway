// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"
)

// stopDomain binds a stop projection's MAC to its purpose
// (evidence-transport/v2, Stopped scopes).
const stopDomain = "ori.evidence_ingest_stop.v1"

// The two scopes a stop projection may carry.
const (
	StopScopeEpoch    = "epoch"
	StopScopeIdentity = "identity"
)

// stopMembers are exactly the members a stop projection carries.
var stopMembers = []string{
	"v", "device_id", "scope", "anchor_epoch_id", "artifact_digest", "disposition_digest",
	"decided_at_ms", "key_id", "mac",
}

// Stop is a verified stop projection: the authenticated instruction that
// places gateway-custodied bytes in its scope into stopped custody. It is
// never an evidence artifact and is never forwarded. Only the fields that
// decide the scope are carried past verification.
type Stop struct {
	DeviceID          string
	Scope             string
	AnchorEpochID     string
	DispositionDigest string
}

type wireStop struct {
	V                 int    `json:"v"`
	DeviceID          string `json:"device_id"`
	Scope             string `json:"scope"`
	AnchorEpochID     string `json:"anchor_epoch_id"`
	ArtifactDigest    string `json:"artifact_digest"`
	DispositionDigest string `json:"disposition_digest"`
	DecidedAtMS       int64  `json:"decided_at_ms"`
	KeyID             string `json:"key_id"`
	MAC               string `json:"mac"`
}

// stopBinding is what a stop projection must name: the request it answers and
// the dispositions the same response carries.
type stopBinding struct {
	deviceID       string
	artifactDigest string
	keyID          string
	// dispositions are the digests, over their wire bytes, of every
	// evidence_disposition the response's authority_artifacts carry.
	dispositions []string
}

// verifyStop verifies raw, a stop member, against binding under secret, the
// ingest secret the request was signed with. It carries exactly the stop's
// members, v is 1, scope is epoch or identity, anchor_epoch_id and the two
// digests are sha256 digests, the MAC verifies in constant time, device_id,
// artifact_digest and key_id are the request's, and disposition_digest names
// an evidence disposition the same response carries. Anything else is an
// error: the response is then an unrecognised outcome and stops nothing. The
// disposition's own fields are never read.
func verifyStop(raw json.RawMessage, binding stopBinding, secret []byte) (Stop, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil || members == nil {
		return Stop{}, fmt.Errorf("stop is not an object")
	}
	// Every defined member is present here; DisallowUnknownFields below
	// refuses any other.
	for _, member := range stopMembers {
		if _, ok := members[member]; !ok {
			return Stop{}, fmt.Errorf("stop member %s is absent", member)
		}
	}
	var wire wireStop
	if err := refuseAmbiguousMembers(raw, &wire); err != nil {
		return Stop{}, fmt.Errorf("ambiguous stop member")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return Stop{}, fmt.Errorf("malformed stop")
	}
	if wire.V != 1 {
		return Stop{}, fmt.Errorf("unsupported stop version")
	}
	if wire.Scope != StopScopeEpoch && wire.Scope != StopScopeIdentity {
		return Stop{}, fmt.Errorf("stop scope is neither epoch nor identity")
	}
	if !lowerHexDigest(wire.AnchorEpochID, "sha256:") || !lowerHexDigest(wire.ArtifactDigest, "sha256:") ||
		!lowerHexDigest(wire.DispositionDigest, "sha256:") {
		return Stop{}, fmt.Errorf("stop digest is malformed")
	}
	if !lowerHexDigest(wire.MAC, "hmac-sha256:") {
		return Stop{}, fmt.Errorf("stop mac is malformed")
	}
	preimage, err := stopPreimage(wire)
	if err != nil {
		return Stop{}, err
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(preimage)
	want := "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(want), []byte(wire.MAC)) {
		return Stop{}, fmt.Errorf("stop mac does not verify")
	}
	if wire.DeviceID != binding.deviceID || wire.ArtifactDigest != binding.artifactDigest || wire.KeyID != binding.keyID {
		return Stop{}, fmt.Errorf("stop does not bind the request")
	}
	if !slices.Contains(binding.dispositions, wire.DispositionDigest) {
		return Stop{}, fmt.Errorf("stop names a disposition the response does not carry")
	}
	return Stop{
		DeviceID: wire.DeviceID, Scope: wire.Scope, AnchorEpochID: wire.AnchorEpochID,
		DispositionDigest: wire.DispositionDigest,
	}, nil
}

// stopPreimage is the domain, a NUL, then the canonical stop without its mac.
func stopPreimage(wire wireStop) ([]byte, error) {
	canonical, err := canonicaljson.Marshal(map[string]any{
		"v":                  json.Number(strconv.Itoa(wire.V)),
		"device_id":          wire.DeviceID,
		"scope":              wire.Scope,
		"anchor_epoch_id":    wire.AnchorEpochID,
		"artifact_digest":    wire.ArtifactDigest,
		"disposition_digest": wire.DispositionDigest,
		"decided_at_ms":      json.Number(strconv.FormatInt(wire.DecidedAtMS, 10)),
		"key_id":             wire.KeyID,
	})
	if err != nil {
		return nil, fmt.Errorf("stop is not canonicalisable")
	}
	out := make([]byte, 0, len(stopDomain)+1+len(canonical))
	out = append(out, stopDomain...)
	out = append(out, 0)
	return append(out, canonical...), nil
}

// dispositionDigests is the digest, over its wire bytes, of every evidence
// disposition among returned.
func dispositionDigests(returned []AuthorityArtifact) []string {
	var out []string
	for _, artifact := range returned {
		if artifact.Type == AuthorityEvidenceDisposition {
			out = append(out, payloadDigest(artifact.Payload))
		}
	}
	return out
}
