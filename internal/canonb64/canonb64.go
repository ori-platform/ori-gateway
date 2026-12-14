// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package canonb64 is the gateway's one decoder for the RFC 4648 Base64 a
// contract names: each byte string has exactly one admitted text. Go's
// strict decoders refuse non-zero padding bits but skip CR and LF, so a
// decode alone admits text a contract does not; these also require the text
// to re-encode to itself. No other gateway code decodes Base64.
package canonb64

import "encoding/base64"

// Std decodes RFC 4648 section 4 standard Base64 with padding, in its one
// canonical text.
func Std(text string) ([]byte, bool) {
	return decode(base64.StdEncoding, text)
}

// RawURL decodes RFC 4648 section 5 URL-safe Base64 without padding, in its
// one canonical text.
func RawURL(text string) ([]byte, bool) {
	return decode(base64.RawURLEncoding, text)
}

func decode(encoding *base64.Encoding, text string) ([]byte, bool) {
	raw, err := encoding.Strict().DecodeString(text)
	if err != nil || encoding.EncodeToString(raw) != text {
		return nil, false
	}
	return raw, true
}
