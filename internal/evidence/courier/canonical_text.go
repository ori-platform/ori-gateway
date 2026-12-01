// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"errors"
	"math"
	"strconv"
	"strings"
)

// maxCanonicalInteger is evidence-exchange/v2's integer bound, 2^53-1.
const maxCanonicalInteger = 1<<53 - 1

// errNoCanonicalForm reports an authority artifact whose JSON text holds a
// number or a string escape evidence-exchange/v2's canonicalisation cannot
// encode (gateway-evidence-carriage/v1, Artifact Bytes).
var errNoCanonicalForm = errors.New("evidence: authority artifact has no canonical form")

// requireCanonicalText tests an authority artifact's JSON text, token by
// token, against evidence-exchange/v2: every number within the numeric zone,
// and every string, keys included, valid UTF-8 whose escapes encode only
// Unicode scalar values. It reads tokens only and decides nothing about what
// the artifact says. text is JSON the caller has already parsed.
func requireCanonicalText(text []byte) error {
	for i := 0; i < len(text); {
		switch c := text[i]; {
		case c == '"':
			end := stringEnd(text, i)
			if end < 0 || !scalarValueString(text[i:end+1]) {
				return errNoCanonicalForm
			}
			i = end + 1
		case c == '-' || (c >= '0' && c <= '9'):
			start := i
			for i < len(text) && strings.IndexByte("+-.eE0123456789", text[i]) >= 0 {
				i++
			}
			if !canonicalNumber(string(text[start:i])) {
				return errNoCanonicalForm
			}
		default:
			i++
		}
	}
	return nil
}

// stringEnd returns the index of the closing quote of the string that opens
// at text[open], or -1.
func stringEnd(text []byte, open int) int {
	for i := open + 1; i < len(text); i++ {
		switch text[i] {
		case '\\':
			i++
		case '"':
			return i
		}
	}
	return -1
}

// canonicalNumber reports whether a JSON number token is inside
// evidence-exchange/v2's numeric zone. A token with a fraction or an exponent
// is a non-integer, as a JSON reader that keeps the two apart decodes it: it
// is either exactly zero or of magnitude in [1e-4, 1e16), judged both on the
// token's exact decimal value and on the double it decodes to, because a
// decode can move a value across a bound without trace and canonical bytes
// come from the double. Any other token is an integer of magnitude at most
// 2^53-1.
func canonicalNumber(token string) bool {
	if strings.ContainsAny(token, ".eE") {
		v, err := strconv.ParseFloat(token, 64)
		if err != nil || math.IsInf(v, 0) || math.IsNaN(v) {
			return false
		}
		v = math.Abs(v)
		decoded := v == 0 || (v >= 1e-4 && v < 1e16)
		return decoded && exactDecimalInZone(token)
	}
	v, err := strconv.ParseInt(token, 10, 64)
	return err == nil && v >= -maxCanonicalInteger && v <= maxCanonicalInteger
}

// exactDecimalInZone judges a non-integer token's exact decimal value, read
// from its digits without decoding: zero, or a magnitude in [1e-4, 1e16).
// With the significant digits D (leading zeros removed) the value is 0.D x
// 10^m, so it lies in [10^(m-1), 10^m) and the zone is -3 <= m <= 16.
func exactDecimalInZone(token string) bool {
	token = strings.TrimPrefix(token, "-")
	mantissa, exponent := token, "0"
	if i := strings.IndexAny(token, "eE"); i >= 0 {
		mantissa, exponent = token[:i], token[i+1:]
	}
	whole, fraction, _ := strings.Cut(mantissa, ".")
	digits := whole + fraction
	significant := strings.TrimLeft(digits, "0")
	if significant == "" {
		return true // exactly zero, whatever the exponent
	}
	e, err := strconv.ParseInt(exponent, 10, 32)
	if err != nil {
		return false // a non-zero value with an exponent beyond any bound
	}
	m := int64(len(whole)) - int64(len(digits)-len(significant)) + e
	return m >= -3 && m <= 16
}
