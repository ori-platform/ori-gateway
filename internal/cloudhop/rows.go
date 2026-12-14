// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package cloudhop

import (
	"encoding/json"
	"strconv"
	"strings"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"
)

// Why an item is not sent, gateway-cloud-hop/v1 *Tier C decision rows*.
const (
	NotSentMemberAbsent      = "member_absent"
	NotSentMemberType        = "member_type"
	NotSentNullNotAllowed    = "null_not_allowed"
	NotSentIntegerOutOfRange = "integer_out_of_range"
	NotSentOverBodyBound     = "over_body_bound"
)

// TierCWindowMS is the window each send carries: rows whose created_at is at
// least the gateway's wall clock less 7 days.
const TierCWindowMS = 604800000

const maxSafeInteger = 1<<53 - 1

type memberType int

const (
	typeString memberType = iota
	typeInteger
	typeIntegerOrNull
	typeBoolean
)

// rowMembers are the members a row takes from its item, each with its type.
// device_id is the gateway's own, never the item's.
var rowMembers = []struct {
	name string
	typ  memberType
}{
	{"proposal_id", typeString},
	{"created_at", typeInteger},
	{"proposed_action", typeString},
	{"operator_decision", typeString},
	{"operator_response_channel", typeString},
	{"operator_response_received_at_ms", typeIntegerOrNull},
	{"approval_timeout_seconds", typeInteger},
	{"safe_default_action", typeString},
	{"safe_default_used", typeBoolean},
	{"action_taken", typeString},
	{"action_executed", typeBoolean},
}

// Row is one reduced row: its canonical bytes and its created_at.
type Row struct {
	Canonical []byte
	CreatedAt int64
}

// ReduceRow reduces one admitted tier_c_decision_log item, exported for
// device, to its row, or names the one way it is not sent. The item is as
// the export client decoded it, numbers as json.Number. The item's own
// device_id is never read.
func ReduceRow(item map[string]any, device string) (Row, string) {
	row := map[string]any{"device_id": device}
	var createdAt int64
	for _, m := range rowMembers {
		value, present := item[m.name]
		if !present {
			return Row{}, NotSentMemberAbsent
		}
		switch m.typ {
		case typeString:
			// A null is of another type; null_not_allowed is a null
			// where only an integer is allowed.
			s, ok := value.(string)
			if !ok || strings.ContainsRune(s, 0) {
				return Row{}, NotSentMemberType
			}
			row[m.name] = s
		case typeBoolean:
			b, ok := value.(bool)
			if !ok {
				return Row{}, NotSentMemberType
			}
			row[m.name] = b
		case typeInteger, typeIntegerOrNull:
			if value == nil {
				if m.typ == typeIntegerOrNull {
					row[m.name] = nil
					continue
				}
				return Row{}, NotSentNullNotAllowed
			}
			number, ok := value.(json.Number)
			if !ok {
				return Row{}, NotSentMemberType
			}
			n, verdict := integerValue(string(number))
			if verdict != "" {
				return Row{}, verdict
			}
			if m.name == "created_at" {
				createdAt = n
			}
			row[m.name] = json.Number(strconv.FormatInt(n, 10))
		}
	}
	canonical, err := canonicaljson.Marshal(row)
	if err != nil {
		return Row{}, NotSentMemberType
	}
	if len(pageBody([][]byte{canonical})) > MaxBodyBytes {
		return Row{}, NotSentOverBodyBound
	}
	return Row{Canonical: canonical, CreatedAt: createdAt}, ""
}

// integerValue judges a JSON number by its value: a whole number from
// -(2^53-1) to 2^53-1, whatever its spelling, so 300.0 and 3e2 are 300. A
// number that is not whole is member_type; a whole one outside the range is
// integer_out_of_range. It never builds a value wider than the range, so an
// exponent of any size costs nothing.
func integerValue(s string) (int64, string) {
	negative := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	mantissa, exponent := s, ""
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		mantissa, exponent = s[:i], s[i+1:]
	}
	whole, fraction, _ := strings.Cut(mantissa, ".")
	digits := strings.TrimLeft(whole+fraction, "0")
	// The value is digits * 10^shift once trailing zeros move to the shift.
	trimmed := strings.TrimRight(digits, "0")
	if trimmed == "" {
		return 0, ""
	}
	shift := int64(len(digits)-len(trimmed)) - int64(len(fraction))
	digits = trimmed
	exp, ok := boundedExponent(exponent)
	if !ok {
		// An exponent beyond any range: past the range when positive, a
		// fraction when negative.
		if strings.HasPrefix(exponent, "-") {
			return 0, NotSentMemberType
		}
		return 0, NotSentIntegerOutOfRange
	}
	shift += exp
	if shift < 0 {
		return 0, NotSentMemberType
	}
	if int64(len(digits))+shift > 16 {
		return 0, NotSentIntegerOutOfRange
	}
	n, err := strconv.ParseInt(digits+strings.Repeat("0", int(shift)), 10, 64)
	if err != nil || n > maxSafeInteger {
		return 0, NotSentIntegerOutOfRange
	}
	if negative {
		n = -n
	}
	return n, ""
}

// boundedExponent parses an exponent of at most 9 digits; a longer one is
// reported as not bounded.
func boundedExponent(e string) (int64, bool) {
	if e == "" {
		return 0, true
	}
	sign := int64(1)
	switch e[0] {
	case '-':
		sign, e = -1, e[1:]
	case '+':
		e = e[1:]
	}
	e = strings.TrimLeft(e, "0")
	if len(e) > 9 {
		return 0, false
	}
	if e == "" {
		return 0, true
	}
	n, err := strconv.ParseInt(e, 10, 64)
	if err != nil {
		return 0, false
	}
	return sign * n, true
}

// pageBody is the canonical bytes of {"items":[rows...],"v":1}: the members
// sort as items then v, and each row is already canonical.
func pageBody(rows [][]byte) []byte {
	size := len(`{"items":[],"v":1}`) + len(rows)
	for _, r := range rows {
		size += len(r)
	}
	body := make([]byte, 0, size)
	body = append(body, `{"items":[`...)
	for i, r := range rows {
		if i > 0 {
			body = append(body, ',')
		}
		body = append(body, r...)
	}
	return append(body, `],"v":1}`...)
}

// Pages splits rows, all for one device, into as few page bodies as the body
// bound needs, in order. Every row fits a page of its own, as ReduceRow
// leaves out any that does not.
func Pages(rows []Row) [][]byte {
	full, rest := splitPages(rows)
	if len(rest) > 0 {
		full = append(full, pageBody(canonicals(rest)))
	}
	return full
}

// splitPages packs rows greedily, in order, and returns the page bodies that
// are full, each closed because the next row would not fit, and the rows of
// the page still open, which a later row may still join.
func splitPages(rows []Row) (full [][]byte, rest []Row) {
	size := len(`{"items":[],"v":1}`)
	start := 0
	for i, r := range rows {
		added := len(r.Canonical)
		if i > start {
			added++
		}
		if i > start && size+added > MaxBodyBytes {
			full = append(full, pageBody(canonicals(rows[start:i])))
			start, size = i, len(`{"items":[],"v":1}`)
			added = len(r.Canonical)
		}
		size += added
	}
	return full, rows[start:]
}

func canonicals(rows []Row) [][]byte {
	out := make([][]byte, len(rows))
	for i, r := range rows {
		out[i] = r.Canonical
	}
	return out
}
