// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package mqttauth

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/exportseal"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

type exportEncryptionVectors struct {
	Format  string            `json:"format"`
	Secrets map[string]string `json:"secrets"`
	Derived map[string]struct {
		Secret string `json:"secret"`
		KeyHex string `json:"key_hex"`
		KeyID  string `json:"key_id"`
	} `json:"derived"`
	StripsWhiteSpace struct {
		Secret string `json:"secret"`
		KeyID  string `json:"key_id"`
	} `json:"derivation_strips_white_space"`
	KnownAnswer struct {
		KeyHex        string `json:"key_hex"`
		NonceHex      string `json:"nonce_hex"`
		AAD           string `json:"aad"`
		Plaintext     string `json:"plaintext"`
		CiphertextHex string `json:"ciphertext_hex"`
	} `json:"known_answer"`
	SecretFloor []struct {
		Name     string `json:"name"`
		Secret   string `json:"secret"`
		Length   int    `json:"utf8_length_after_strip"`
		Expected string `json:"expected"`
	} `json:"secret_floor"`
	Cases []struct {
		Name   string `json:"name"`
		Reader struct {
			Request struct {
				DeviceID   string `json:"device_id"`
				RequestID  string `json:"request_id"`
				ExportType string `json:"export_type"`
			} `json:"request"`
			Holds []string `json:"holds"`
		} `json:"reader"`
		Response map[string]any `json:"response"`
		Expected string         `json:"expected"`
	} `json:"cases"`
}

func loadExportEncryptionVectors(t *testing.T) exportEncryptionVectors {
	t.Helper()
	raw, err := specvectors.Read("gateway-api/vectors/export-encryption-v2.json")
	if err != nil {
		t.Fatalf("the export-encryption vectors are required: %v", err)
	}
	var v exportEncryptionVectors
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	if v.Format != ExportFormat || len(v.Derived) != 2 || len(v.SecretFloor) == 0 || len(v.Cases) == 0 {
		t.Fatal("the vectors lack their format, derived keys, secret floor or cases")
	}
	return v
}

// TestExportKeysAndKeyIDsMatchTheContract derives each vector secret's key
// and key_id, a secret wrapped in listed white space included, and the test
// sealer's key_id, and opens the known answer's ciphertext under its
// associated data.
func TestExportKeysAndKeyIDsMatchTheContract(t *testing.T) {
	v := loadExportEncryptionVectors(t)
	for name, d := range v.Derived {
		key, err := deriveExportKey(d.Secret)
		if err != nil {
			t.Fatal(err)
		}
		if key.keyID != d.KeyID {
			t.Errorf("%s: key_id %s, want %s", name, key.keyID, d.KeyID)
		}
		if sealer, err := exportseal.KeyID(d.Secret); err != nil || sealer != d.KeyID {
			t.Errorf("%s: the test sealer derives key_id %s (%v), want %s", name, sealer, err, d.KeyID)
		}
	}
	stripped, err := deriveExportKey(v.StripsWhiteSpace.Secret)
	if err != nil || stripped.keyID != v.StripsWhiteSpace.KeyID {
		t.Errorf("a secret in surrounding white space derives %s (%v), want %s", stripped.keyID, err, v.StripsWhiteSpace.KeyID)
	}

	ka := v.KnownAnswer
	if ka.KeyHex != v.Derived["current"].KeyHex {
		t.Fatal("the known answer is not under the current secret")
	}
	aad, err := ExportAAD(ExportDestination{DeviceID: "site-a-edge-01", RequestID: "6f1c2a9e0b7d4c3f8e5a1b2c3d4e5f60", ExportType: "action_log"},
		v.Derived["current"].KeyID)
	if err != nil || string(aad) != ka.AAD {
		t.Fatalf("associated data %s (%v), want %s", aad, err, ka.AAD)
	}
	current, err := deriveExportKey(v.Derived["current"].Secret)
	if err != nil {
		t.Fatal(err)
	}
	nonce, _ := hex.DecodeString(ka.NonceHex)
	ciphertext, _ := hex.DecodeString(ka.CiphertextHex)
	plaintext, err := current.aead.Open(nil, nonce, ciphertext, aad)
	if err != nil || string(plaintext) != ka.Plaintext {
		t.Fatalf("the known answer opens to %q (%v), want %q", plaintext, err, ka.Plaintext)
	}
}

// TestExportOpenerFollowsTheCorpus opens every case under the reader's
// secrets and requires its verdict and reason. The client test drives the
// same cases through verification first.
func TestExportOpenerFollowsTheCorpus(t *testing.T) {
	v := loadExportEncryptionVectors(t)
	for _, tc := range v.Cases {
		previous := ""
		for _, held := range tc.Reader.Holds {
			if held == "previous" {
				previous = v.Secrets["previous"]
			}
		}
		opener, err := exportOpener(tc.Reader.Request.DeviceID, v.Secrets["current"], previous)
		if err != nil {
			t.Fatal(err)
		}
		req := tc.Reader.Request
		_, err = opener.Open(tc.Response, ExportDestination{DeviceID: req.DeviceID, RequestID: req.RequestID, ExportType: req.ExportType})
		got := "accepted"
		if refusal, ok := errors.AsType[*ExportRefusal](err); ok {
			got = refusal.Reason
		} else if member, ok := errors.AsType[*contracts.MemberRuleError](err); ok {
			got = member.Reason
		} else if err != nil {
			got = err.Error()
		}
		if got != tc.Expected {
			t.Errorf("%s: %s, want %s", tc.Name, got, tc.Expected)
		}
		if err != nil && (strings.Contains(err.Error(), v.Secrets["current"]) || strings.Contains(err.Error(), v.Secrets["previous"])) {
			t.Errorf("%s: the refusal carries a secret", tc.Name)
		}
	}
}

// contractWhiteSpace is the white space gateway-api/v2 Export Encryption
// trims from a secret.
func contractWhiteSpace(r rune) bool {
	switch {
	case r >= 0x09 && r <= 0x0D, r == 0x20, r == 0x85, r == 0xA0, r == 0x1680,
		r >= 0x2000 && r <= 0x200A, r == 0x2028, r == 0x2029, r == 0x202F, r == 0x205F, r == 0x3000:
		return true
	}
	return false
}

// TestTrimSecretRemovesExactlyTheContractWhiteSpace holds the reading the
// envelope secrets share (strings.TrimSpace) to the contract's set over every
// code point, so a Unicode update to Go cannot move the export key apart from
// the runtime's.
func TestTrimSecretRemovesExactlyTheContractWhiteSpace(t *testing.T) {
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if !utf8.ValidRune(r) {
			continue
		}
		secret := string(r) + "x" + string(r)
		want := "x"
		if !contractWhiteSpace(r) {
			want = secret
		}
		if got := TrimSecret(secret); got != want {
			t.Fatalf("U+%04X: trimmed to %q, want %q", r, got, want)
		}
	}
}

// TestExportSecretFloor applies the vectors' secret floor to the current and
// the previous secret alike.
func TestExportSecretFloor(t *testing.T) {
	v := loadExportEncryptionVectors(t)
	other := v.Secrets["other"]
	for _, tc := range v.SecretFloor {
		if got := len(TrimSecret(tc.Secret)); got != tc.Length {
			t.Errorf("%s: %d bytes once trimmed, want %d", tc.Name, got, tc.Length)
		}
		_, asCurrent := exportOpener("dev-01", tc.Secret, "")
		_, asPrevious := exportOpener("dev-01", other, tc.Secret)
		for role, err := range map[string]error{"current": asCurrent, "previous": asPrevious} {
			if (err == nil) != (tc.Expected == "starts") {
				t.Errorf("%s as the %s secret: %v, want %s", tc.Name, role, err, tc.Expected)
			}
			if err != nil && strings.Contains(err.Error(), TrimSecret(tc.Secret)) {
				t.Errorf("%s: the refusal carries the secret", tc.Name)
			}
		}
		if err := CheckExportSecret(tc.Secret); (err == nil) != (tc.Expected == "starts") {
			t.Errorf("%s: CheckExportSecret = %v, want %s", tc.Name, err, tc.Expected)
		}
	}
}

// TestAnEmptyPreviousSecretIsNone: a previous secret that is empty once
// trimmed is no previous secret, derives no key_id and is not held to the
// floor; one equal to the current secret is refused.
func TestAnEmptyPreviousSecretIsNone(t *testing.T) {
	const current = "export-current-secret-0123456789abcdef"
	for _, previous := range []string{"", " \t　"} {
		opener, err := exportOpener("dev-01", current, previous)
		if err != nil || len(opener.keys["dev-01"]) != 1 {
			t.Fatalf("previous %q: %v, want only the current key held", previous, err)
		}
	}
	if opener, err := exportOpener("dev-01", current, " "+current); err != nil || len(opener.keys["dev-01"]) != 1 {
		t.Fatalf("a previous secret equal to the current one once trimmed: %v, want held as none", err)
	}
}

// TestUnpaddedURLBase64IsStrict accepts each byte string's one encoding and
// refuses padding, the standard alphabet, line breaks, a length leaving a
// remainder of 1, and unused bits set.
func TestUnpaddedURLBase64IsStrict(t *testing.T) {
	for text, want := range map[string]bool{
		"AQEBAQEBAQEBAQEB": true, "-_8": true, "AA": true, "": true,
		"AQ==": false, "+/8": false, "AQEB\nAQEB": false, "AQEB\r": false, " AQ": false,
		"AQEBA": false, "AB": false, "AAB": false, "A": false,
	} {
		if _, got := decodeUnpaddedURLBase64(text); got != want {
			t.Errorf("%q: decodes %t, want %t", text, got, want)
		}
	}
	if _, ok := decodeUnpaddedURLBase64(json.Number("12")); ok {
		t.Error("a value that is not a string decoded")
	}
}

// TestTheAssociatedDataComesFromTheRequest: a page whose clear export_type
// is rewritten to the request's still fails its tag, since the associated
// data is the request's, and the clear members never stand in for it.
func TestTheAssociatedDataComesFromTheRequest(t *testing.T) {
	const secret = "export-current-secret-0123456789abcdef"
	opener, err := exportOpener("d", secret, "")
	if err != nil {
		t.Fatal(err)
	}
	plain := map[string]any{"request_id": "r", "device_id": "d", "export_type": "action_log", "items": []any{},
		"next_page_token": "", "complete": true, "error": nil}
	sealed, err := exportseal.Payload(secret, plain)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := opener.Open(sealed, ExportDestination{DeviceID: "d", RequestID: "r", ExportType: "action_log"}); err != nil {
		t.Fatalf("a page sealed for its request was refused: %v", err)
	}
	// Order 1: a sealed envelope whose encrypted flag is not true carries no
	// format the gateway knows.
	for _, flag := range []any{false, "true", nil} {
		unflagged := maps.Clone(sealed)
		unflagged["encrypted"] = flag
		_, err := opener.Open(unflagged, ExportDestination{DeviceID: "d", RequestID: "r", ExportType: "action_log"})
		if refusal, ok := errors.AsType[*ExportRefusal](err); !ok || refusal.Reason != ReasonExportFormatUnknown {
			t.Fatalf("encrypted %v: %v, want %s", flag, err, ReasonExportFormatUnknown)
		}
	}
	sealed["export_type"] = "reasoning_log"
	_, err = opener.Open(sealed, ExportDestination{DeviceID: "d", RequestID: "r", ExportType: "reasoning_log"})
	if refusal, ok := errors.AsType[*ExportRefusal](err); !ok || refusal.Reason != ReasonExportDecryptionFailed {
		t.Fatalf("a page moved to another export type: %v, want %s", err, ReasonExportDecryptionFailed)
	}
}

// TestTheAssociatedDataIsCanonicalJSON: an identifier json.Marshal would
// escape is written as the runtime writes it.
func TestTheAssociatedDataIsCanonicalJSON(t *testing.T) {
	aad, err := ExportAAD(ExportDestination{DeviceID: "dev&01", RequestID: "r<1>", ExportType: "action_log"}, "hkdf-sha256:00")
	if err != nil {
		t.Fatal(err)
	}
	want := `{"device_id":"dev&01","export_type":"action_log","format":"ori.gateway_export.v1","key_id":"hkdf-sha256:00","message_type":"export_response","request_id":"r<1>"}`
	if string(aad) != want {
		t.Fatalf("associated data\n got %s\nwant %s", aad, want)
	}
}

// TestExportRefusalReasonsReachNoReplyVocabulary: the reasons name a refusal
// in logs only. No production file outside this package spells one or names
// its constant, so none can join a reply, a site health token or a fault
// vocabulary; the export client logs a refusal's Reason and fails the export.
func TestExportRefusalReasonsReachNoReplyVocabulary(t *testing.T) {
	reasons := []string{
		ReasonExportFormatUnknown, ReasonExportKeyUnknown, ReasonExportEncodingMalformed,
		ReasonExportDestinationMismatch, ReasonExportDecryptionFailed,
	}
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root {
				if _, err := os.Lstat(filepath.Join(path, ".git")); err == nil {
					return filepath.SkipDir
				}
			}
			if d.Name() == ".git" || d.Name() == "vectors" || d.Name() == "mqttauth" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, reason := range reasons {
			if bytes.Contains(body, []byte(reason)) {
				t.Errorf("%s spells the export refusal reason %s", path, reason)
			}
		}
		if bytes.Contains(body, []byte("mqttauth.ReasonExport")) {
			t.Errorf("%s names an export refusal reason constant", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestOnlyTheInformationSeparatorsAreRefused places each code point from
// U+001B to U+0020 inside a 40-byte secret: exactly U+001C to U+001F refuse.
func TestOnlyTheInformationSeparatorsAreRefused(t *testing.T) {
	for r := rune(0x1B); r <= 0x20; r++ {
		secret := strings.Repeat("a", 20) + string(r) + strings.Repeat("b", 19)
		refused := CheckExportSecret(secret) != nil
		if want := r >= 0x1C && r <= 0x1F; refused != want {
			t.Errorf("U+%04X inside the secret: refused %v, want %v", r, refused, want)
		}
	}
}
