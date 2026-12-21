// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package runtimeclient

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// contractMemberTypes is gateway-api/v2's Runtime Export Response Payload type
// table, taken from the contract's text and kept apart from the decoder's own
// table. Each value lists the JSON kinds the contract allows the member.
var contractMemberTypes = map[string][]string{
	"items":           {"array"},
	"next_page_token": {"string"},
	"complete":        {"boolean"},
	"error":           {"null", "string"},
}

func TestTheEnforcedEnvelopeTypesAreTheContractsTypes(t *testing.T) {
	var got, want []string
	for name := range exportMemberTypes {
		got = append(got, name)
	}
	for name := range contractMemberTypes {
		want = append(want, name)
	}
	if !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(want))) {
		t.Fatalf("decoder types %v, the contract types %v", got, want)
	}
}

// TestAnExportPageWithAMistypedEnvelopeMemberFailsTheExport answers, through
// requestPage, a signed page whose typed member holds each JSON type in turn,
// plus an empty error string and an items element that is not an object: the
// contract's types succeed, every other is refused as malformed at once, and
// the export fails with no rows. "error": null stays "no error". A non-empty
// error string is a valid type and fails the export as an error.
func TestAnExportPageWithAMistypedEnvelopeMemberFailsTheExport(t *testing.T) {
	now := time.UnixMilli(1787000003000)
	values := map[string]any{
		"null": nil, "string": "tok", "number": json.Number("7"), "boolean": true,
		"array": []any{map[string]any{"proposal_id": "relay_off"}}, "object": map[string]any{},
	}
	for member, allowed := range contractMemberTypes {
		for kind, value := range values {
			want := outcomeMalformed
			switch {
			case member == "error" && kind == "string":
				want = outcomeError
			case slices.Contains(allowed, kind):
				want = outcomeRows
			}
			t.Run(member+" as "+kind, func(t *testing.T) {
				typedPage(t, now, map[string]any{member: value}, want, false)
			})
		}
	}
	t.Run("error as an empty string", func(t *testing.T) { typedPage(t, now, map[string]any{"error": ""}, outcomeMalformed, false) })
	t.Run("items holding a null element", func(t *testing.T) { typedPage(t, now, map[string]any{"items": []any{nil}}, outcomeMalformed, false) })
	t.Run("items holding a string element", func(t *testing.T) { typedPage(t, now, map[string]any{"items": []any{"x"}}, outcomeMalformed, false) })
	// A null complete beside a next page token would otherwise read as
	// incomplete and fetch the next page: only the type check refuses it.
	t.Run("complete as null with a next page", func(t *testing.T) {
		typedPage(t, now, map[string]any{"complete": nil, "next_page_token": "p1"}, outcomeMalformed, false)
	})
}

// TestAnEncryptedExportPageWithAMistypedEnvelopeMemberFailsTheExport judges
// the members of the decrypted plaintext, as gateway-api/v2 requires for a
// sensitive export, through requestPage with auth and encryption on.
func TestAnEncryptedExportPageWithAMistypedEnvelopeMemberFailsTheExport(t *testing.T) {
	now := time.UnixMilli(1787000003000)
	cases := map[string]map[string]any{
		"items as null":                     {"items": nil},
		"items holding a number":            {"items": []any{json.Number("1")}},
		"complete as a string":              {"complete": "true"},
		"next_page_token as null":           {"next_page_token": nil},
		"error as an empty string":          {"error": ""},
		"error as a number":                 {"error": json.Number("0")},
		"complete as null with a next page": {"complete": nil, "next_page_token": "p1"},
	}
	for name, fields := range cases {
		t.Run(name, func(t *testing.T) { typedPage(t, now, fields, outcomeMalformed, true) })
	}
	t.Run("a well typed page", func(t *testing.T) { typedPage(t, now, nil, outcomeRows, true) })
}

const (
	outcomeRows      = "one row"
	outcomeMalformed = "refused as malformed"
	outcomeError     = "failed as the runtime's error"
)

// typedPage answers an action_log export with a well-formed page whose members
// fields replaces, signed, and sealed when encrypted, and requires the
// outcome: one row, a refusal as malformed with no rows and no wait, or the
// runtime's own error.
func typedPage(t *testing.T, now time.Time, fields map[string]any, want string, encrypted bool) {
	t.Helper()
	b := newFakeBroker()
	opts := []MQTTClientOption{WithLogger(slog.New(slog.DiscardHandler)), WithExportWait(200 * time.Millisecond), instantPacing(),
		WithMessageAuth(testCreds(t, exportCurrentSecret, ""), func() time.Time { return now })}
	if encrypted {
		opts = append(opts, WithRequestIDFunc(func() (string, error) { return "r", nil }), WithMessageEncryption(testCreds(t, exportCurrentSecret, "")))
	}
	c, err := newClient(b, opts...)
	if err != nil {
		t.Fatal(err)
	}
	b.publishHook = func(_ string, payload []byte) {
		var req exportRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			t.Error(err)
			return
		}
		page := map[string]any{
			"request_id": req.RequestID, "export_type": "tier_c_decision_log", "device_id": req.DeviceID,
			"items": []any{map[string]any{"proposal_id": "relay_off"}}, "next_page_token": "", "complete": true, "error": nil,
		}
		maps.Copy(page, fields)
		if encrypted {
			plaintext, err := json.Marshal(page)
			if err != nil {
				t.Error(err)
				return
			}
			b.respondRaw(req.DeviceID, req.RequestID, sealedExport(t, plaintext, now, 0))
			return
		}
		auth, err := mqttauth.Sign(page, contracts.ExportResponseMessageType, req.DeviceID, req.RequestID, now.UnixMilli(), deviceSecretFor(exportCurrentSecret, req.DeviceID))
		if err != nil {
			t.Error(err)
			return
		}
		page["auth"] = auth
		encoded, err := json.Marshal(page)
		if err != nil {
			t.Error(err)
			return
		}
		b.respondRaw(req.DeviceID, req.RequestID, encoded)
	}
	rows, err := readTierC(context.Background(), c, TierCDecisionLogRequest{DeviceID: "edge-1", SinceMS: 1, Limit: 10})
	switch want {
	case outcomeRows:
		if err != nil || len(rows) != 1 {
			t.Fatalf("a correctly typed page = %d rows, %v; want the row", len(rows), err)
		}
	case outcomeMalformed:
		switch {
		case err == nil:
			t.Fatalf("%v read as %d rows, want it refused as malformed", fields, len(rows))
		case errors.Is(err, ErrExportTimeout):
			t.Fatalf("%v left the export waiting, want it refused as malformed: %v", fields, err)
		case !strings.Contains(err.Error(), "malformed export response"):
			t.Fatalf("%v failed as %v, want it refused as malformed", fields, err)
		case len(rows) != 0:
			t.Fatalf("%v returned %d rows", fields, len(rows))
		}
	case outcomeError:
		if err == nil || strings.Contains(err.Error(), "malformed") || len(rows) != 0 {
			t.Fatalf("%v = %d rows, %v; want the runtime's error and no rows", fields, len(rows), err)
		}
	}
}

// TestExportEnvelopeVectorCases runs every envelopes case of gateway-api/v2's
// export-rows-v2 corpus through the two admission steps decodeResponsePayload
// applies to a page, in its order: the strict decode with the envelope's
// members required, then the envelope's member types. A refused case must be
// refused naming one of the members the corpus names; an admitted one must
// pass both.
func TestExportEnvelopeVectorCases(t *testing.T) {
	raw, err := specvectors.Read("gateway-api/vectors/export-rows-v2.json")
	if err != nil {
		t.Fatalf("the export-rows vectors are required: %v", err)
	}
	var corpus struct {
		Envelopes []struct {
			Name     string          `json:"name"`
			Response json.RawMessage `json:"response"`
			Expected struct {
				Refused bool     `json:"refused"`
				Members []string `json:"members"`
			} `json:"expected"`
		} `json:"envelopes"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	if len(corpus.Envelopes) == 0 {
		t.Fatal("the corpus has no envelope cases")
	}
	for _, tc := range corpus.Envelopes {
		t.Run(tc.Name, func(t *testing.T) {
			_, err := canonicaljson.DecodeStrict(tc.Response, &canonicaljson.Shape{
				Members:  contracts.DefinedMembers(contracts.FamilyExportResponse),
				Required: exportEnvelope,
			})
			if err == nil {
				err = checkExportEnvelopeTypes(tc.Response)
			}
			switch {
			case !tc.Expected.Refused && err != nil:
				t.Fatalf("refused: %v; the corpus admits it", err)
			case tc.Expected.Refused && err == nil:
				t.Fatalf("admitted; the corpus refuses it for %v", tc.Expected.Members)
			case tc.Expected.Refused && !slices.ContainsFunc(tc.Expected.Members, func(m string) bool { return strings.Contains(err.Error(), `"`+m+`"`) }):
				t.Fatalf("refused as %v, naming none of %v", err, tc.Expected.Members)
			}
		})
	}
}
