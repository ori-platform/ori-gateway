// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package mqttauth

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"
	"github.com/ori-platform/ori-gateway/internal/contracts"
)

// ExportFormat is the one format a sensitive export response is opened under
// (gateway-api/v2 Export Encryption). A later algorithm or layout is a new
// identifier, which this gateway does not know.
const ExportFormat = "ori.gateway_export.v1"

// ExportSecretMinBytes is the fewest bytes the current or previous shared
// secret may hold, once trimmed, while gateway.encryption.enabled is true.
const ExportSecretMinBytes = 32

const (
	exportKeySalt     = "ori-runtime-gateway-mqtt-v1"
	exportKeyInfo     = "ori.gateway-mqtt.export-encryption.v1"
	exportKeyIDInfo   = "ori.gateway_export.key_id.v1"
	exportKeyIDPrefix = "hkdf-sha256:"
	exportNonceBytes  = 12
	exportTagBytes    = 16
)

// The reasons a sensitive export response is refused before or after it is
// opened, in the contract's order. The Payload Member Rule, at order 6,
// refuses with its own reason as a *contracts.MemberRuleError. A reason names
// a refusal in logs only and joins no reply vocabulary.
const (
	ReasonExportFormatUnknown       = "export_format_unknown"
	ReasonExportKeyUnknown          = "export_key_unknown"
	ReasonExportEncodingMalformed   = "export_encoding_malformed"
	ReasonExportDestinationMismatch = "export_destination_mismatch"
	ReasonExportDecryptionFailed    = "export_decryption_failed"
)

// ExportRefusal is a sensitive export response refused at order 1 to 5 or 7.
// Its message is the reason alone: nothing of the envelope, key or plaintext.
type ExportRefusal struct {
	Reason string
}

func (e *ExportRefusal) Error() string { return "export response refused: " + e.Reason }

func refuse(reason string) error { return &ExportRefusal{Reason: reason} }

// ExportDestination is the request a response answers, as the gateway sent
// it. The associated data and both destination checks are built from it,
// never from the envelope received.
type ExportDestination struct {
	DeviceID   string
	RequestID  string
	ExportType string
}

// TrimSecret removes the white space gateway-api/v2 Export Encryption lists
// from both ends of a shared secret: U+0009 to U+000D, U+0020, U+0085,
// U+00A0, U+1680, U+2000 to U+200A, U+2028, U+2029, U+202F, U+205F and
// U+3000. That is exactly the set strings.TrimSpace removes, which the
// envelope secrets are read with, so one reading serves both; a test holds
// the two equal over every code point.
func TrimSecret(secret string) string { return strings.TrimSpace(secret) }

// CheckExportSecret refuses a shared secret that cannot key export
// encryption: fewer than ExportSecretMinBytes once trimmed, or holding any of
// U+001C to U+001F, which one common library trims as white space and
// another does not. Its error never carries the secret.
func CheckExportSecret(secret string) error {
	trimmed := TrimSecret(secret)
	if strings.ContainsFunc(trimmed, func(r rune) bool { return r >= 0x1C && r <= 0x1F }) {
		return fmt.Errorf("the secret holds a character from U+001C to U+001F")
	}
	if len(trimmed) < ExportSecretMinBytes {
		return fmt.Errorf("the secret holds fewer than %d bytes once surrounding white space is removed", ExportSecretMinBytes)
	}
	return nil
}

// exportKey is one secret's export key, and the key_id that names it.
type exportKey struct {
	aead  cipher.AEAD
	keyID string
}

func deriveExportKey(secret string) (exportKey, error) {
	ikm := []byte(TrimSecret(secret))
	key, err := hkdf.Key(sha256.New, ikm, []byte(exportKeySalt), exportKeyInfo, 32)
	if err != nil {
		return exportKey{}, err
	}
	id, err := hkdf.Key(sha256.New, ikm, []byte(exportKeySalt), exportKeyIDInfo, 16)
	if err != nil {
		return exportKey{}, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return exportKey{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return exportKey{}, err
	}
	return exportKey{aead: aead, keyID: exportKeyIDPrefix + hex.EncodeToString(id)}, nil
}

// ExportOpener opens sensitive export responses sealed in ExportFormat under
// the gateway's current secret or, while it holds one, its previous secret.
// It never seals: the previous secret decrypts and never encrypts, and the
// gateway sends nothing in this format.
type ExportOpener struct {
	keys []exportKey
}

// NewExportOpener derives the export key and key_id of the current secret
// and, unless previous is empty once trimmed, of the previous one. Each
// secret held must pass CheckExportSecret.
func NewExportOpener(current, previous string) (*ExportOpener, error) {
	if err := CheckExportSecret(current); err != nil {
		return nil, fmt.Errorf("export encryption current secret: %w", err)
	}
	secrets := []string{current}
	if TrimSecret(previous) != "" {
		if err := CheckExportSecret(previous); err != nil {
			return nil, fmt.Errorf("export encryption previous secret: %w", err)
		}
		if TrimSecret(previous) == TrimSecret(current) {
			return nil, fmt.Errorf("export encryption previous secret must differ from the current secret")
		}
		secrets = append(secrets, previous)
	}
	opener := &ExportOpener{}
	for _, secret := range secrets {
		key, err := deriveExportKey(secret)
		if err != nil {
			return nil, fmt.Errorf("derive export key: %w", err)
		}
		opener.keys = append(opener.keys, key)
	}
	return opener, nil
}

// ExportAAD is the associated data of an export response: the canonical JSON
// of the request's device_id, export_type and request_id, the format, the
// key_id of the secret sealing or opening, and message_type export_response.
func ExportAAD(dest ExportDestination, keyID string) ([]byte, error) {
	return canonicaljson.Marshal(map[string]any{
		"device_id":    dest.DeviceID,
		"export_type":  dest.ExportType,
		"format":       ExportFormat,
		"key_id":       keyID,
		"message_type": contracts.ExportResponseMessageType,
		"request_id":   dest.RequestID,
	})
}

// Open opens a verified export response, with auth removed, sent in answer to
// dest, and returns its plaintext payload. It refuses the response at the
// first of gateway-api/v2 Export Encryption's orders that holds: an
// *ExportRefusal at orders 1 to 5 and 7, and a *contracts.MemberRuleError at
// order 6. It never falls back to the clear payload, another secret or
// another format.
func (o *ExportOpener) Open(payload map[string]any, dest ExportDestination) (map[string]any, error) {
	if o == nil || len(o.keys) == 0 {
		return nil, errors.New("export opener holds no key")
	}
	// Order 1: the format.
	envelope, ok := payload["encryption"].(map[string]any)
	if encrypted, isBool := payload["encrypted"].(bool); !isBool || !encrypted || !ok {
		return nil, refuse(ReasonExportFormatUnknown)
	}
	if format, isString := envelope["format"].(string); !isString || format != ExportFormat {
		return nil, refuse(ReasonExportFormatUnknown)
	}
	// Order 2: the one secret whose key_id the envelope names. No other is
	// tried.
	keyID, isString := envelope["key_id"].(string)
	var key *exportKey
	for i := range o.keys {
		if isString && keyID == o.keys[i].keyID {
			key = &o.keys[i]
			break
		}
	}
	if key == nil {
		return nil, refuse(ReasonExportKeyUnknown)
	}
	// Order 3: the encoding.
	nonce, ok := decodeUnpaddedURLBase64(envelope["nonce"])
	if !ok || len(nonce) != exportNonceBytes {
		return nil, refuse(ReasonExportEncodingMalformed)
	}
	ciphertext, ok := decodeUnpaddedURLBase64(envelope["ciphertext"])
	if !ok || len(ciphertext) < exportTagBytes {
		return nil, refuse(ReasonExportEncodingMalformed)
	}
	// Order 4: the clear routing members.
	if !namesDestination(payload, dest) {
		return nil, refuse(ReasonExportDestinationMismatch)
	}
	// Order 5: the tag, under associated data built from the request.
	aad, err := ExportAAD(dest, key.keyID)
	if err != nil {
		return nil, refuse(ReasonExportDecryptionFailed)
	}
	plaintext, err := key.aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, refuse(ReasonExportDecryptionFailed)
	}
	// Order 6: the plaintext is a JSON text in its own right, admitted under
	// the Payload Member Rule before any member of it is read.
	if err := contracts.AdmitPayload(contracts.FamilyExportResponse, plaintext); err != nil {
		return nil, err
	}
	var decoded map[string]any
	dec := json.NewDecoder(bytes.NewReader(plaintext))
	dec.UseNumber()
	if err := dec.Decode(&decoded); err != nil {
		return nil, &contracts.MemberRuleError{Reason: contracts.ReasonMalformedJSON}
	}
	// Order 7: the routing members inside the plaintext.
	if !namesDestination(decoded, dest) {
		return nil, refuse(ReasonExportDestinationMismatch)
	}
	return decoded, nil
}

// namesDestination reports whether payload's device_id, request_id and
// export_type are each the string dest gives it.
func namesDestination(payload map[string]any, dest ExportDestination) bool {
	for member, want := range map[string]string{
		"device_id":   dest.DeviceID,
		"request_id":  dest.RequestID,
		"export_type": dest.ExportType,
	} {
		if got, ok := payload[member].(string); !ok || got != want {
			return false
		}
	}
	return true
}

// decodeUnpaddedURLBase64 decodes a string in RFC 4648 section 5's alphabet
// with no padding, refusing any other character (line breaks included), a
// length that leaves a remainder of 1 when divided by 4, and a last
// character carrying a non-zero bit beyond the encoded bytes, so each byte
// string has exactly one encoding.
func decodeUnpaddedURLBase64(value any) ([]byte, bool) {
	text, ok := value.(string)
	if !ok {
		return nil, false
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return nil, false
		}
	}
	// The decoder itself refuses a length leaving a remainder of 1.
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(text)
	if err != nil {
		return nil, false
	}
	return decoded, true
}
