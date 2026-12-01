// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package contracts_test

import (
	"errors"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/contracts/membertest"
)

// TestRuntimeFacingStructsNameOnlyDefinedMembers holds every struct the
// gateway decodes a runtime payload into, or encodes one from, to its
// family's defined members, so a struct decode reads members by exact name.
func TestRuntimeFacingStructsNameOnlyDefinedMembers(t *testing.T) {
	for _, c := range []struct {
		family string
		value  any
	}{
		{contracts.FamilyReasoningRequest, contracts.ReasoningRequest{}},
		{contracts.FamilyReasoningResponse, contracts.ReasoningResponse{}},
		{contracts.FamilyEnrichmentRequest, contracts.TierCEnrichmentRequest{}},
		{contracts.FamilyEnrichmentResponse, contracts.TierCEnrichmentResponse{}},
		{contracts.FamilyRuntimeHeartbeat, contracts.RuntimeNodeHeartbeat{}},
		{contracts.FamilyGatewayHealth, contracts.Heartbeat{}},
	} {
		if undefined := membertest.UndefinedNames(c.family, c.value); len(undefined) != 0 {
			t.Errorf("%s: %T names %v, which the family does not define", c.family, c.value, undefined)
		}
	}
}

// TestItemMembersHoldOnlyForItemsElements drives the scope of the export
// response's item members: they hold for the direct members of each object
// in the top-level items array, not for the payload's own members, not for
// an object nested inside an element, and not for an items array that is not
// the payload's own.
func TestItemMembersHoldOnlyForItemsElements(t *testing.T) {
	envelope := `"request_id":"r","export_type":"health","device_id":"d","next_page_token":"","complete":true,"error":null`
	for _, tc := range []struct {
		name, payload, want string
	}{
		{"an element's exact name", `{` + envelope + `,"items":[{"status":"ok"}]}`, ""},
		{"an element's variant", `{` + envelope + `,"items":[{"Status":"ok"}]}`, contracts.ReasonCaseVariantMember},
		{"a later element's variant", `{` + envelope + `,"items":[{"status":"ok"},7,{"Uptime_S":1}]}`, contracts.ReasonCaseVariantMember},
		{"a variant nested in an element", `{` + envelope + `,"items":[{"safety":{"Status":"ok"}}]}`, ""},
		{"a variant in an array in an element", `{` + envelope + `,"items":[{"sensors":[{"Status":"ok"}]}]}`, ""},
		{"a variant among the payload's own members", `{` + envelope + `,"Status":"ok","items":[]}`, ""},
		{"a variant in a nested items array", `{` + envelope + `,"items":[{"projection":{"items":[{"Status":"ok"}]}}]}`, ""},
		{"items that is not an array", `{` + envelope + `,"items":{"Status":"ok"}}`, ""},
		{"a non-ASCII fold variant", `{` + envelope + `,"items":[{"uptime_ſ":1}]}`, contracts.ReasonCaseVariantMember},
	} {
		got := ""
		var refused *contracts.MemberRuleError
		if err := contracts.AdmitPayload(contracts.FamilyExportResponse, []byte(tc.payload)); errors.As(err, &refused) {
			got = refused.Reason
		} else if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
	if contracts.AdmitPayload(contracts.FamilyExportRequest, []byte(`{"items":[{"Status":"ok"}]}`)) != nil {
		t.Error("item members held on a family that has none")
	}
}
