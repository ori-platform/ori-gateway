// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package appnoticetest builds app-notice/v1 notices for tests: a notice's
// record, of gateway-cloud-hop/v2 kind app_notice, as its canonical bytes,
// and the notice that carries it. The record's signature is a placeholder,
// since the gateway judges none. Only tests import it.
package appnoticetest

import (
	"encoding/base64"
	"encoding/json"
	"strings"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"
)

// Body is a notice record's body: alert_id, notice, class (nil for null),
// text and created_at_ms.
type Body = map[string]any

// OptionalBody is the body of an optional notice of alertID.
func OptionalBody(alertID string) Body {
	return Body{
		"alert_id": alertID, "notice": "optional", "class": "grid_power_restored",
		"text": "Grid power is back.", "created_at_ms": 1787000000000,
	}
}

// Record is the canonical bytes of device's app_notice record of body, with
// record_id id and one signature. It panics on a body that does not encode.
func Record(device string, id int64, body Body) []byte {
	return RecordWithSignatures(device, id, body, 1)
}

// RecordWithSignatures is Record with n placeholder signatures.
func RecordWithSignatures(device string, id int64, body Body, n int) []byte {
	signatures := make([]string, n)
	for i := range signatures {
		signatures[i] = "ed25519:" + base64.StdEncoding.EncodeToString(make([]byte, 64))
	}
	encoded, err := json.Marshal(map[string]any{
		"v": 1, "kind": "app_notice", "device_id": device, "store_epoch": "ba436f21f7ebc41802ae2c8a7270c889",
		"record_id": id, "key_identity": "sha256:" + strings.Repeat("ab", 32), "body": body,
		"signatures": signatures,
	})
	if err != nil {
		panic(err)
	}
	record, err := canonicaljson.MarshalWire(encoded)
	if err != nil {
		panic(err)
	}
	return record
}

// Notice is the unsigned members of device's notice carrying record, its
// alert_id the body's.
func Notice(device string, record []byte, alertID string) map[string]any {
	return map[string]any{
		"v": 1, "message_type": "app_notice", "device_id": device, "alert_id": alertID,
		"record_b64": base64.StdEncoding.EncodeToString(record),
	}
}
