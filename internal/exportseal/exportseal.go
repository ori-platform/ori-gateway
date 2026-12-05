// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package exportseal seals a runtime export response as a conforming runtime
// does under gateway-api/v2 Export Encryption: format ori.gateway_export.v1,
// under one secret, the runtime's current one, with a fresh 12-byte nonce from
// crypto/rand. Only tests import it; the gateway opens export responses and
// never seals one. It derives its key and key_id on its own, sharing no code
// with the gateway's opener, and the contract's known answers hold both.
package exportseal

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"
)

// Format is the format identifier this package seals under.
const Format = "ori.gateway_export.v1"

// Destination is the request a sealed response answers.
type Destination struct {
	DeviceID   string
	RequestID  string
	ExportType string
}

// KeyID returns the key_id gateway-api/v2 derives from secret.
func KeyID(secret string) (string, error) {
	id, err := hkdf.Key(sha256.New, []byte(strings.TrimSpace(secret)), []byte("ori-runtime-gateway-mqtt-v1"), "ori.gateway_export.key_id.v1", 16)
	if err != nil {
		return "", err
	}
	return "hkdf-sha256:" + hex.EncodeToString(id), nil
}

// Payload seals payload, with any auth removed, under secret, for the
// destination its own request_id, device_id and export_type name. The
// plaintext is its canonical JSON.
func Payload(secret string, payload map[string]any) (map[string]any, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	var plain map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&plain); err != nil {
		return nil, err
	}
	delete(plain, "auth")
	canonical, err := canonicaljson.Marshal(plain)
	if err != nil {
		return nil, err
	}
	dest := Destination{}
	for member, into := range map[string]*string{"device_id": &dest.DeviceID, "request_id": &dest.RequestID, "export_type": &dest.ExportType} {
		value, ok := plain[member].(string)
		if !ok {
			return nil, fmt.Errorf("exportseal: payload carries no string %s", member)
		}
		*into = value
	}
	return Bytes(secret, canonical, dest)
}

// Bytes seals plaintext exactly as given under secret for dest, so a test can
// seal bytes no conforming runtime would. The envelope's clear routing
// members are dest's.
func Bytes(secret string, plaintext []byte, dest Destination) (map[string]any, error) {
	trimmed := []byte(strings.TrimSpace(secret))
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("exportseal: empty secret")
	}
	key, err := hkdf.Key(sha256.New, trimmed, []byte("ori-runtime-gateway-mqtt-v1"), "ori.gateway-mqtt.export-encryption.v1", 32)
	if err != nil {
		return nil, err
	}
	keyID, err := KeyID(secret)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	aad, err := canonicaljson.Marshal(map[string]any{
		"device_id":    dest.DeviceID,
		"export_type":  dest.ExportType,
		"format":       Format,
		"key_id":       keyID,
		"message_type": "export_response",
		"request_id":   dest.RequestID,
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"request_id":  dest.RequestID,
		"device_id":   dest.DeviceID,
		"export_type": dest.ExportType,
		"encrypted":   true,
		"encryption": map[string]any{
			"format":     Format,
			"key_id":     keyID,
			"nonce":      base64.RawURLEncoding.EncodeToString(nonce),
			"ciphertext": base64.RawURLEncoding.EncodeToString(aead.Seal(nil, nonce, plaintext, aad)),
		},
	}, nil
}
