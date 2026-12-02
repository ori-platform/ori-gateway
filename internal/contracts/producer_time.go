// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package contracts

import (
	"encoding/json"
	"strconv"
)

// ProducerTime says what a reading's timestamp is, under gateway-api/v2's
// Producer Time section. A consumer reads one of three values: a member that
// is absent, outside the three, or of another JSON type reads Unknown, and
// never Reported, so an old runtime's reading is not asserted as measured.
type ProducerTime string

const (
	// ProducerTimeReported: the timestamp is the measurement's time.
	ProducerTimeReported ProducerTime = "reported"
	// ProducerTimeNotReported: the timestamp is the value's arrival at the
	// runtime; nothing reported when the world was measured.
	ProducerTimeNotReported ProducerTime = "not_reported"
	// ProducerTimeUnknown: the timestamp is of unstated basis.
	ProducerTimeUnknown ProducerTime = "unknown"
)

// Verdicts of the readings steps of gateway-api/v2's export row checks.
const (
	VerdictProducerTimeInvalid = "producer_time_invalid"
	VerdictReceiptMissing      = "receipt_missing"
)

// maxReceiptMS is the largest integer a receipt may be, 2^53-1.
const maxReceiptMS = int64(1)<<53 - 1

// Basis returns the value a consumer reads: the member's own value when it is
// one of the three, and Unknown for the zero value, which is an absent member,
// and for anything else.
func (p ProducerTime) Basis() ProducerTime {
	switch p {
	case ProducerTimeReported, ProducerTimeNotReported, ProducerTimeUnknown:
		return p
	default:
		return ProducerTimeUnknown
	}
}

// UnmarshalJSON reads a producer_time member without ever refusing the
// payload that holds it: a value outside the three, of another JSON type, or
// null reads Unknown.
func (p *ProducerTime) UnmarshalJSON(raw []byte) error {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		*p = ProducerTimeUnknown
		return nil
	}
	*p = ProducerTime(s).Basis()
	return nil
}

// ReadReceipt reads received_at_ms from its JSON text, as export row check 2
// requires: an integer from 1 to 9007199254740991 written without a sign, a
// fraction or an exponent. Anything else, absent and null included, is 0,
// which means the reading carries no receipt.
func ReadReceipt(raw []byte) int64 {
	if len(raw) == 0 || raw[0] < '1' || raw[0] > '9' {
		return 0
	}
	for _, c := range raw {
		if c < '0' || c > '9' {
			return 0
		}
	}
	n, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil || n > maxReceiptMS {
		return 0
	}
	return n
}

// CheckReading applies steps 1 and 2 of the export row checks to a reading:
// producerTime is the member as decoded (nil with present false when absent)
// and receiptRequired says step 2 applies, as it does to a history point or
// an unbucketed raw row. It returns how the consumer reads the reading's
// timestamp and the verdict of the first check that fails, empty when none
// does. A reading that fails a check reads Unknown.
func CheckReading(producerTime any, present bool, receiptRequired bool, receiptMS int64) (ProducerTime, string) {
	basis := ProducerTimeUnknown
	if present {
		s, ok := producerTime.(string)
		if !ok || ProducerTime(s).Basis() != ProducerTime(s) {
			return ProducerTimeUnknown, VerdictProducerTimeInvalid
		}
		basis = ProducerTime(s)
	}
	if basis == ProducerTimeNotReported && receiptRequired && receiptMS <= 0 {
		return ProducerTimeUnknown, VerdictReceiptMissing
	}
	return basis, ""
}
