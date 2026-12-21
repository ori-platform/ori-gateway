// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package broker

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

type memberCorpus struct {
	Reasons     []string            `json:"reasons"`
	Families    map[string][]string `json:"families"`
	ItemMembers map[string][]string `json:"item_members"`
	Cases       []struct {
		Name       string  `json:"name"`
		PayloadHex string  `json:"payload_hex"`
		Family     *string `json:"family"`
		Expected   string  `json:"expected"`
	} `json:"cases"`
}

func loadMemberCorpus(t *testing.T) memberCorpus {
	t.Helper()
	raw, err := specvectors.Read("gateway-api/vectors/payload-members-v3.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus memberCorpus
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	return corpus
}

// appNoticeMembers are app-notice/v1's two topics' defined members, from its
// corpus: that contract applies gateway-api/v2's Payload Member Rule to them.
func appNoticeMembers(t *testing.T) map[string][]string {
	t.Helper()
	raw, err := specvectors.Read("app-notice/vectors/app-notice-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		DefinedMembers map[string][]string `json:"defined_members"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil || len(corpus.DefinedMembers) != 2 {
		t.Fatalf("app-notice defined members: %v", err)
	}
	return corpus.DefinedMembers
}

// TestDefinedMembersMatchTheCorpus holds the gateway's member table equal to
// the corpora's lists of every topic's defined members: gateway-api/v2's,
// and app-notice/v1's for its two topics.
func TestDefinedMembersMatchTheCorpus(t *testing.T) {
	corpus := loadMemberCorpus(t)
	for family, members := range appNoticeMembers(t) {
		if _, clash := corpus.Families[family]; clash {
			t.Fatalf("%s is in both corpora", family)
		}
		corpus.Families[family] = members
	}
	families := map[string]string{}
	for family := range corpus.Families {
		families[family] = family
	}
	checkPinsExist(t, familyPins, families)
	for family := range contracts.PayloadMaxima {
		if _, ok := families[family]; !ok {
			t.Errorf("%s: in the gateway's table, not in the corpus", family)
		}
	}
	for family, want := range corpus.Families {
		observed := ""
		if _, ok := contracts.PayloadMaxima[family]; !ok {
			observed = "not in the gateway's member table"
		}
		if checkPin(t, familyPins, family, observed) {
			continue
		}
		got := slices.Clone(contracts.DefinedMembers(family))
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: gateway members %v, corpus %v", family, got, want)
		}
	}
	for family := range contracts.PayloadMaxima {
		got := slices.Clone(contracts.ItemMembers(family))
		slices.Sort(got)
		if want := corpus.ItemMembers[family]; !slices.Equal(got, want) {
			t.Errorf("%s: gateway item members %v, corpus %v", family, got, want)
		}
	}
	for family := range corpus.ItemMembers {
		if _, ok := contracts.PayloadMaxima[family]; !ok {
			t.Errorf("%s: item members in the corpus for a family outside the gateway's table", family)
		}
	}
	reasons := []string{contracts.ReasonInvalidUnicode, contracts.ReasonMalformedJSON, contracts.ReasonNestingTooDeep,
		contracts.ReasonTrailingData, contracts.ReasonDuplicateMember, contracts.ReasonCaseVariantMember, contracts.ReasonNotAnObject}
	if !slices.Equal(reasons, corpus.Reasons) {
		t.Fatalf("reasons %v, corpus %v", reasons, corpus.Reasons)
	}
}

// TestPayloadMemberVectorCases drives every corpus case. A case on a family
// the gateway receives goes through the real message wrapper: an admitted
// payload reaches its handler, a refused one never does and is logged with
// its reason. Every other case goes through the same admission with its
// family's members, or none.
func TestPayloadMemberVectorCases(t *testing.T) {
	corpus := loadMemberCorpus(t)
	received := map[string]bool{}
	for _, family := range contracts.ReceivedFamilies {
		received[family] = true
	}
	names := map[string]string{}
	for _, c := range corpus.Cases {
		if c.Family != nil {
			names[c.Name] = *c.Family
		} else {
			names[c.Name] = ""
		}
	}
	checkPinsExist(t, memberCasePins, names)
	// A case on a received family runs through the wrapper, never through a
	// pin, so a pin there could never fire.
	for name, pin := range memberCasePins {
		if received[pin.Family] {
			t.Errorf("pin %q is on %s, a family the gateway receives; its case never reaches the pin", name, pin.Family)
		}
	}
	throughWrapper := 0
	for _, c := range corpus.Cases {
		payload, err := hex.DecodeString(c.PayloadHex)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if c.Family != nil && received[*c.Family] {
			throughWrapper++
			r := newIngressRig(t)
			handled := r.subscription(t, ingressTopics[*c.Family])(payload)
			if handled != (c.Expected == "accept") {
				t.Errorf("%s: handled=%v, want %s", c.Name, handled, c.Expected)
				continue
			}
			if c.Expected != "accept" {
				assertLogged(t, r, "reason="+c.Expected)
			}
			continue
		}
		var members []string
		if c.Family != nil {
			members = contracts.DefinedMembers(*c.Family)
		}
		got := "accept"
		var refused *contracts.MemberRuleError
		if err := contracts.AdmitPayloadWithMembers(members, payload); errors.As(err, &refused) {
			got = refused.Reason
		} else if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		observed := ""
		if got != c.Expected {
			observed = got + ", want " + c.Expected
		}
		checkPin(t, memberCasePins, c.Name, observed)
	}
	if throughWrapper == 0 {
		t.Fatal("no corpus case reached the message wrapper")
	}
}

// assertLogged requires the log to hold want now: the first refusal for a
// family and reason is written synchronously.
func assertLogged(t *testing.T, r *ingressRig, want string) {
	t.Helper()
	r.client.flushLogs(t)
	if !strings.Contains(r.logs.String(), want) {
		t.Fatalf("log lacks %q:\n%s", want, r.logs.String())
	}
}
