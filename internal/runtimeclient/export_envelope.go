// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package runtimeclient

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// exportMemberType is a JSON type gateway-api/v2's Runtime Export Response
// Payload gives an envelope member.
type exportMemberType int

const (
	typeArray exportMemberType = iota
	typeString
	typeBoolean
	typeNullOrNonEmptyString
)

// exportMemberTypes is the type table of the Runtime Export Response Payload.
// request_id, export_type and device_id are not typed by the table; the
// gateway compares each to its request as a string.
var exportMemberTypes = map[string]exportMemberType{
	"items":           typeArray,
	"next_page_token": typeString,
	"complete":        typeBoolean,
	"error":           typeNullOrNonEmptyString,
}

// checkExportEnvelopeTypes refuses a page whose typed envelope member has
// another JSON type than the contract's table gives it, judged on the page's
// JSON after decryption and the strict decode. A member present as null has
// the type null, so a null items, next_page_token or complete is refused, and
// an items element that is not an object is refused. Presence is checked by
// the strict decode before this.
func checkExportEnvelopeTypes(page []byte) error {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(page, &members); err != nil {
		return fmt.Errorf("export response is not an object: %w", err)
	}
	for name, want := range exportMemberTypes {
		raw := bytes.TrimSpace(members[name])
		if len(raw) == 0 {
			return fmt.Errorf("member %q is absent", name)
		}
		ok := false
		switch want {
		case typeArray:
			if raw[0] == '[' {
				var elems []json.RawMessage
				if err := json.Unmarshal(raw, &elems); err != nil {
					return fmt.Errorf("member %q: %w", name, err)
				}
				ok = true
				for _, e := range elems {
					if e = bytes.TrimSpace(e); len(e) == 0 || e[0] != '{' {
						return fmt.Errorf("member %q holds an element that is not an object", name)
					}
				}
			}
		case typeString:
			ok = raw[0] == '"'
		case typeBoolean:
			ok = string(raw) == "true" || string(raw) == "false"
		case typeNullOrNonEmptyString:
			ok = string(raw) == "null" || (raw[0] == '"' && string(raw) != `""`)
		}
		if !ok {
			return fmt.Errorf("member %q has the wrong JSON type", name)
		}
	}
	return nil
}
