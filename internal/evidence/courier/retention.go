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
	"strconv"
	"strings"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"
)

// retentionDomain binds a retention's MAC to its purpose
// (evidence-transport/v2, Retained refusals).
const retentionDomain = "ori.evidence_ingest_retention.v1"

// retentionMembers are exactly the members a retention carries.
var retentionMembers = []string{
	"v", "artifact_digest", "artifact_type", "device_id", "anchor_epoch_id",
	"refusal_status", "reason", "decided_at_ms", "key_id", "mac",
}

// Retention is a verified refused_retained attestation: the authority holds
// the refused artifact's exact bytes. Only the fields an incident keeps are
// carried past verification.
type Retention struct {
	ArtifactDigest string
	ArtifactType   ArtifactType
	DeviceID       string
	AnchorEpochID  string
	RefusalStatus  int
	Reason         string
}

type wireRetention struct {
	V              int    `json:"v"`
	ArtifactDigest string `json:"artifact_digest"`
	ArtifactType   string `json:"artifact_type"`
	DeviceID       string `json:"device_id"`
	AnchorEpochID  string `json:"anchor_epoch_id"`
	RefusalStatus  int    `json:"refusal_status"`
	Reason         string `json:"reason"`
	DecidedAtMS    int64  `json:"decided_at_ms"`
	KeyID          string `json:"key_id"`
	MAC            string `json:"mac"`
}

// retentionBinding is what a retention must name: the queued artifact as it
// was sent, and the response that carried it.
type retentionBinding struct {
	artifactDigest string
	artifactType   ArtifactType
	deviceID       string
	status         int
	reason         string
}

// verifyRetention verifies raw, a retention member, against binding under
// secret, the ingest secret the request was signed with. It carries exactly
// the retention's members, v is 1, anchor_epoch_id is "" or a sha256 digest,
// the MAC verifies, and every bound field equals the request's and the
// response's. Anything else is an error: the response is then an
// unrecognised outcome and releases nothing.
func verifyRetention(raw json.RawMessage, binding retentionBinding, secret []byte) (Retention, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil || members == nil {
		return Retention{}, fmt.Errorf("retention is not an object")
	}
	if len(members) != len(retentionMembers) {
		return Retention{}, fmt.Errorf("retention members are not exactly the defined ones")
	}
	for _, member := range retentionMembers {
		if _, ok := members[member]; !ok {
			return Retention{}, fmt.Errorf("retention member %s is absent", member)
		}
	}
	var wire wireRetention
	if err := refuseAmbiguousMembers(raw, &wire); err != nil {
		return Retention{}, fmt.Errorf("ambiguous retention member")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return Retention{}, fmt.Errorf("malformed retention")
	}
	if wire.V != 1 {
		return Retention{}, fmt.Errorf("unsupported retention version")
	}
	if wire.AnchorEpochID != "" && !lowerHexDigest(wire.AnchorEpochID, "sha256:") {
		return Retention{}, fmt.Errorf("retention anchor_epoch_id is not a digest")
	}
	if !lowerHexDigest(wire.MAC, "hmac-sha256:") {
		return Retention{}, fmt.Errorf("retention mac is malformed")
	}
	preimage, err := retentionPreimage(wire)
	if err != nil {
		return Retention{}, err
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(preimage)
	want := "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(want), []byte(wire.MAC)) {
		return Retention{}, fmt.Errorf("retention mac does not verify")
	}
	if wire.ArtifactDigest != binding.artifactDigest || wire.ArtifactType != string(binding.artifactType) ||
		wire.DeviceID != binding.deviceID || wire.RefusalStatus != binding.status || wire.Reason != binding.reason {
		return Retention{}, fmt.Errorf("retention does not bind the refused artifact and response")
	}
	return Retention{
		ArtifactDigest: wire.ArtifactDigest, ArtifactType: binding.artifactType, DeviceID: wire.DeviceID,
		AnchorEpochID: wire.AnchorEpochID, RefusalStatus: wire.RefusalStatus, Reason: wire.Reason,
	}, nil
}

// retentionPreimage is the domain, a NUL, then the canonical retention
// without its mac.
func retentionPreimage(wire wireRetention) ([]byte, error) {
	canonical, err := canonicaljson.Marshal(map[string]any{
		"v":               json.Number(strconv.Itoa(wire.V)),
		"artifact_digest": wire.ArtifactDigest,
		"artifact_type":   wire.ArtifactType,
		"device_id":       wire.DeviceID,
		"anchor_epoch_id": wire.AnchorEpochID,
		"refusal_status":  json.Number(strconv.Itoa(wire.RefusalStatus)),
		"reason":          wire.Reason,
		"decided_at_ms":   json.Number(strconv.FormatInt(wire.DecidedAtMS, 10)),
		"key_id":          wire.KeyID,
	})
	if err != nil {
		return nil, fmt.Errorf("retention is not canonicalisable")
	}
	out := make([]byte, 0, len(retentionDomain)+1+len(canonical))
	out = append(out, retentionDomain...)
	out = append(out, 0)
	return append(out, canonical...), nil
}

// lowerHexDigest reports whether value is prefix then 64 lowercase hex.
func lowerHexDigest(value, prefix string) bool {
	digest, ok := strings.CutPrefix(value, prefix)
	if !ok || len(digest) != 64 {
		return false
	}
	for _, char := range digest {
		if (char < '0' || char > '9') && (char < 'a' || char > 'f') {
			return false
		}
	}
	return true
}
