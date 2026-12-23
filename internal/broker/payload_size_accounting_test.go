// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package broker

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// sizeDisposition is what becomes of one corpus case: driven by a named test
// in a named package, which must name the case, or not applicable, with the
// contract's reason. A case is one or the other, never both or neither.
type sizeDisposition struct {
	// pkg is the package directory under internal/ and test the test there
	// that builds the case against the gateway's own code.
	pkg, test string
	// notApplicable is the contract's reason the gateway has nothing to do.
	notApplicable string
}

func driven(pkg, test string) sizeDisposition { return sizeDisposition{pkg: pkg, test: test} }

func notApplicable(reason string) sizeDisposition { return sizeDisposition{notApplicable: reason} }

// The runtime is the export producer and builds the pages (gateway-api/v3
// Payload Size, an export page). The gateway's one duty, on the error case, is
// held by runtimeclient
// TestAnItemTooLargeForAPageEndsTheExportWithoutRequestingItAgain.
const runtimeBuildsPages = "the runtime builds the pages"

// sizeSectionDispositions accounts for every `paging`, `envelopes` and
// `replies` case of the payload-size corpus. `cases` are accounted in
// TestPayloadSizeVectorCases.
var sizeSectionDispositions = map[string]map[string]sizeDisposition{
	"paging": {
		"pages_of_three":            notApplicable(runtimeBuildsPages),
		"an_item_too_large_alone":   notApplicable(runtimeBuildsPages),
		"a_page_filled_to_the_byte": notApplicable(runtimeBuildsPages),
		"one_item_at_the_limit":     notApplicable(runtimeBuildsPages),
		"small_items":               notApplicable(runtimeBuildsPages),
	},
	"envelopes": {
		"evidence_outbound_at_bound":          notApplicable("the runtime sends outbound evidence; the gateway admits it by length, driven by the evidence_outbound cases"),
		"evidence_outbound_ack_at_bound":      driven("evidence/courier", "TestRequiredRepliesFitTheFloor"),
		"evidence_inbound_canonical_at_bound": driven("evidence/courier", "TestInboundEvidenceIsPublishedCanonical"),
		"evidence_inbound_escaped_at_bound":   driven("evidence/courier", "TestInboundEvidenceIsPublishedCanonical"),
		"evidence_inbound_ack_at_bound":       notApplicable("the runtime sends the inbound acknowledgement; the gateway admits it by length, driven by the evidence_inbound_ack cases"),
	},
	"replies": {
		"reasoning_error":               driven("dispatcher", "TestRequiredRepliesFitTheFloor"),
		"export_error_encrypted":        notApplicable("the runtime answers an export"),
		"runtime_heartbeat_no_triggers": notApplicable("the runtime sends its node heartbeat"),
		"gateway_heartbeat":             driven("heartbeat", "TestRequiredRepliesFitTheFloor"),
		"alert_delivery_ack":            driven("alertdelivery", "TestTheAcknowledgementFitsTheFloor"),
	},
}

// testBody is the source of the named test function in the package's test
// files, or "" when no test file declares it.
func testBody(t *testing.T, pkg, test string) string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", filepath.FromSlash(pkg), "*_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		text := string(src)
		at := strings.Index(text, "\nfunc "+test+"(")
		if at < 0 {
			continue
		}
		body := text[at+1:]
		if next := strings.Index(body, "\nfunc "); next >= 0 {
			body = body[:next]
		}
		return body
	}
	return ""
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
			d, ok := accounted[c.Name]
			switch {
			case !ok:
				t.Errorf("%s case %q is neither driven, pinned nor recorded as not applicable", section, c.Name)
			case (d.test == "") == (d.notApplicable == "") || (d.test == "") != (d.pkg == ""):
				t.Errorf("%s case %q must be driven by one named test or not applicable, not both or neither", section, c.Name)
			case d.test != "":
				// A driven case's test must exist and name the case, so
				// deleting a reader's lookup cannot leave the case
				// silently undriven.
				body := testBody(t, d.pkg, d.test)
				if body == "" {
					t.Errorf("%s case %q: %s declares no %s", section, c.Name, d.pkg, d.test)
				} else if !strings.Contains(body, strconv.Quote(c.Name)) {
					t.Errorf("%s case %q: %s %s does not name the case", section, c.Name, d.pkg, d.test)
				}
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
