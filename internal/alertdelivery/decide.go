// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package alertdelivery

import (
	"crypto/sha256"
	"encoding/hex"
)

// Outcomes of a custody acknowledgement.
const (
	OutcomeQueued  = "queued"
	OutcomeRefused = "refused"
)

// Decision is what the gateway decided about one message: its verdict, and
// the acknowledgement's members when it answers one.
type Decision struct {
	// Verdict is queued, replayed, or the refusing check's reason.
	Verdict string
	// Answer is false for a message on an unconfigured device's topic, which
	// is neither admitted nor answered.
	Answer       bool
	DeviceID     string
	Outcome      string
	Reason       string
	RecordDigest string
}

// Decide applies checks 3 to 7 of Carriage and custody to a message that
// passed checks 1 and 2 on topicDevice's alert-delivery topic, committing it
// to store when every check holds. A commit or a replay is acknowledged
// queued; a refusal at checks 3 to 7 is acknowledged refused with its reason,
// for a configured device only.
func Decide(store *Store, configured func(string) bool, topicDevice string, payload []byte) Decision {
	d := Decision{DeviceID: topicDevice, Answer: configured(topicDevice)}
	if d.Verdict = Judge(configured, topicDevice, payload); d.Verdict == "" {
		d.Verdict, d.RecordDigest = store.Commit(topicDevice, payload)
	} else {
		sum := sha256.Sum256(payload)
		d.RecordDigest = hex.EncodeToString(sum[:])
	}
	d.RecordDigest = "sha256:" + d.RecordDigest
	switch d.Verdict {
	case VerdictQueued, VerdictReplayed:
		d.Outcome = OutcomeQueued
	default:
		d.Outcome, d.Reason = OutcomeRefused, d.Verdict
	}
	return d
}
