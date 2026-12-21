// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package mqttauth

import (
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/exportseal"
)

// TestDecryptedPlaintextIsHeldToTheMemberRule refuses an export plaintext
// carrying a case variant of a member the export response defines, before
// any member of it is read.
func TestDecryptedPlaintextIsHeldToTheMemberRule(t *testing.T) {
	const secret = "site-local-export-secret-0123456789abcdef"
	opener, err := exportOpener("dev-01", secret, "")
	if err != nil {
		t.Fatal(err)
	}
	open := func(plain map[string]any) error {
		t.Helper()
		sealed, err := exportseal.Payload(secret, plain)
		if err != nil {
			t.Fatal(err)
		}
		_, err = opener.Open(sealed, ExportDestination{DeviceID: "dev-01", RequestID: "req-1", ExportType: plain["export_type"].(string)})
		return err
	}
	var refused *contracts.MemberRuleError
	if err := open(map[string]any{
		"request_id": "req-1", "device_id": "dev-01", "export_type": "action_log",
		"items": []any{}, "COMPLETE": true,
	}); !errors.As(err, &refused) || refused.Reason != contracts.ReasonCaseVariantMember {
		t.Fatalf("Open = %v, want refused as %s", err, contracts.ReasonCaseVariantMember)
	}
	// An item member's variant in an element of items is refused on the
	// decrypted path too, and the same name nested inside an element is not.
	for _, tc := range []struct {
		items []any
		want  string
	}{
		{[]any{map[string]any{"Status": "ok"}}, contracts.ReasonCaseVariantMember},
		{[]any{map[string]any{"safety": map[string]any{"Status": "ok"}}}, ""},
	} {
		err := open(map[string]any{
			"request_id": "req-1", "device_id": "dev-01", "export_type": "health",
			"items": tc.items, "next_page_token": "", "complete": true, "error": nil,
		})
		got := ""
		if errors.As(err, &refused) {
			got = refused.Reason
		} else if err != nil {
			t.Fatalf("items %v: %v", tc.items, err)
		}
		if got != tc.want {
			t.Fatalf("items %v: refused as %q, want %q", tc.items, got, tc.want)
		}
	}
}

// TestVerifierFoldsNamesOnlyByTheClosedFold admits a signed payload whose
// names differ only outside the closed fold (σ and ς, ß and ẞ), which the
// member rule compares exactly, and refuses one whose names are equal under
// it.
func TestVerifierFoldsNamesOnlyByTheClosedFold(t *testing.T) {
	now := time.UnixMilli(1_787_000_000_000)
	verifier, err := NewVerifier(Config{Credentials: testCredentials(t, "site-local-secret", ""), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	signed := func(payload map[string]any, raw string) []byte {
		auth, err := Sign(payload, contracts.RuntimeHeartbeatMessageType, "dev-01", "", now.UnixMilli(), "site-local-secret")
		if err != nil {
			t.Fatal(err)
		}
		return []byte(`{` + raw + `,"auth":{"scheme":"` + auth.Scheme + `","signed_at_ms":` +
			strconv.FormatInt(auth.SignedAtMS, 10) + `,"signature":"` + auth.Signature + `"}}`)
	}
	exact := signed(map[string]any{"device_id": "dev-01", "σ": 1, "ς": 2, "ß": 3, "ẞ": 4},
		`"device_id":"dev-01","σ":1,"ς":2,"ß":3,"ẞ":4`)
	if _, err := verifier.VerifyJSON(exact, contracts.RuntimeHeartbeatMessageType, "dev-01", ""); err != nil {
		t.Fatalf("names the closed fold keeps apart were refused: %v", err)
	}
	folded := signed(map[string]any{"device_id": "dev-01", "kelvin": 1, "Kelvin": 2},
		`"device_id":"dev-01","kelvin":1,"Kelvin":2`)
	if _, err := verifier.VerifyJSON(folded, contracts.RuntimeHeartbeatMessageType, "dev-01", ""); err == nil {
		t.Fatal("names equal under the closed fold were admitted")
	}
}
