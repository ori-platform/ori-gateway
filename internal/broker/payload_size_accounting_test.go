// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package broker

import (
	"encoding/json"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// sizeSectionDispositions accounts for every `paging`, `envelopes` and
// `replies` case of the payload-size corpus: driven names the test that
// builds it against the gateway's own code; anything else is not applicable,
// with the contract's reason. `cases` are accounted in
// TestPayloadSizeVectorCases.
var sizeSectionDispositions = map[string]map[string]string{
	"paging": {
		// The runtime is the export producer and builds the pages
		// (gateway-api/v3 Payload Size, an export page); the gateway's one duty
		// is the error case's, in runtimeclient
		// TestAnItemTooLargeForAPageEndsTheExportWithoutRequestingItAgain.
		"pages_of_three":            "not applicable: the runtime builds the pages",
		"an_item_too_large_alone":   "not applicable: the runtime builds the pages; the gateway's duty is runtimeclient TestAnItemTooLargeForAPageEndsTheExportWithoutRequestingItAgain",
		"a_page_filled_to_the_byte": "not applicable: the runtime builds the pages",
		"one_item_at_the_limit":     "not applicable: the runtime builds the pages",
		"small_items":               "not applicable: the runtime builds the pages",
	},
	"envelopes": {
		"evidence_outbound_at_bound":          "not applicable: the runtime sends outbound evidence; the gateway's admission is by length, driven by the evidence_outbound cases",
		"evidence_outbound_ack_at_bound":      "driven: courier TestRequiredRepliesFitTheFloor",
		"evidence_inbound_canonical_at_bound": "driven: courier TestInboundEvidenceIsPublishedCanonical",
		"evidence_inbound_escaped_at_bound":   "driven: courier TestInboundEvidenceIsPublishedCanonical (the escaped form is refused)",
		"evidence_inbound_ack_at_bound":       "not applicable: the runtime sends the inbound acknowledgement; the gateway's admission is by length, driven by the evidence_inbound_ack cases",
	},
	"replies": {
		"reasoning_error":               "driven: dispatcher TestRequiredRepliesFitTheFloor",
		"export_error_encrypted":        "not applicable: the runtime answers an export",
		"runtime_heartbeat_no_triggers": "not applicable: the runtime sends its node heartbeat",
		"gateway_heartbeat":             "driven: heartbeat TestRequiredRepliesFitTheFloor",
		"alert_delivery_ack":            "driven: alertdelivery TestTheAcknowledgementFitsTheFloor",
	},
}

// TestEverySizeSectionCaseIsAccountedFor fails on a corpus case in none of
// the dispositions above, and on a disposition naming no corpus case.
func TestEverySizeSectionCaseIsAccountedFor(t *testing.T) {
	raw, err := specvectors.Read("gateway-api/vectors/payload-size-v3.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus map[string]json.RawMessage
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	for section, accounted := range sizeSectionDispositions {
		var cases []struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(corpus[section], &cases); err != nil || len(cases) == 0 {
			t.Fatalf("%s: unreadable or empty section: %v", section, err)
		}
		held := map[string]bool{}
		for _, c := range cases {
			held[c.Name] = true
			if accounted[c.Name] == "" {
				t.Errorf("%s case %q is neither driven, pinned nor recorded as not applicable", section, c.Name)
			}
		}
		for name := range accounted {
			if !held[name] {
				t.Errorf("%s disposition %q names no corpus case", section, name)
			}
		}
	}
	for section, raw := range corpus {
		var cases []json.RawMessage
		if json.Unmarshal(raw, &cases) == nil && section != "cases" && sizeSectionDispositions[section] == nil {
			t.Errorf("corpus section %q has no dispositions", section)
		}
	}
}
