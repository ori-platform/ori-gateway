// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package contracts

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// TestRelayBodyMembersMatchTheCorpus: each kind's body names are the relay
// corpus's kind_bodies, and the kinds are its closed set.
func TestRelayBodyMembersMatchTheCorpus(t *testing.T) {
	raw, err := specvectors.Read("gateway-cloud-hop/vectors/gateway-cloud-hop-relay-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Constants struct {
			KindBodies map[string]map[string]string `json:"kind_bodies"`
		} `json:"constants"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil || len(corpus.Constants.KindBodies) == 0 {
		t.Fatalf("relay corpus: %v", err)
	}
	if len(corpus.Constants.KindBodies) != len(relayBodyMembers) {
		t.Fatalf("%d kinds, the corpus %d", len(relayBodyMembers), len(corpus.Constants.KindBodies))
	}
	for kind, body := range corpus.Constants.KindBodies {
		var want []string
		for name := range body {
			want = append(want, name)
		}
		slices.Sort(want)
		if got := RelayBodyMembers(kind); !slices.Equal(got, want) {
			t.Errorf("%s: %v, the corpus %v", kind, got, want)
		}
	}
}

// TestARelayBatchIsAdmittedPerObject: each object of a decoded batch is
// judged against its own names, and only its own: the batch's, a record's,
// and its kind's body names.
func TestARelayBatchIsAdmittedPerObject(t *testing.T) {
	record := func(kind, body string) string {
		return `{"body":` + body + `,"device_id":"d","key_identity":"k","kind":"` + kind + `","record_id":1,"signatures":[],"store_epoch":"e","v":1}`
	}
	batch := func(records ...string) []byte {
		out := `{"device_id":"d","records":[`
		for i, r := range records {
			if i > 0 {
				out += ","
			}
			out += r
		}
		return []byte(out + `],"v":1}`)
	}
	admitted := map[string][]byte{
		"a clean batch":                        batch(record("reading", `{"sensor_id":"s"}`)),
		"another kind's name in a body":        batch(record("install_status", `{"Sensor_ID":"s"}`)),
		"an unknown kind's body":               batch(record("other", `{"Sensor_ID":"s"}`)),
		"a body name at the batch":             []byte(`{"Sensor_ID":"s","device_id":"d","records":[],"v":1}`),
		"a record name at the batch":           []byte(`{"Store_Epoch":"s","device_id":"d","records":[],"v":1}`),
		"a batch name in a body":               batch(record("reading", `{"Records":[]}`)),
		"an unknown member":                    []byte(`{"device_id":"d","extra":1,"records":[],"v":1}`),
		"records not an array":                 []byte(`{"device_id":"d","records":{"Kind":1},"v":1}`),
		"a record not an object":               batch(`[1]`),
		"a kind not a string":                  []byte(`{"device_id":"d","records":[{"body":{"Sensor_ID":1},"kind":1}],"v":1}`),
		"a nested object in a body":            batch(record("reading", `{"x":{"Sensor_ID":1}}`)),
		"a kelvin sign in an undefined name":   batch(record("reading", `{"\u212aind":"x"}`)),
		"a variant of a name another kind has": batch(record("reading", `{"Trigger_Name":"t"}`)),
	}
	for name, raw := range admitted {
		if err := AdmitRelayBatch(raw); err != nil {
			t.Errorf("%s: refused %v", name, err)
		}
	}
	variants := map[string][]byte{
		"at the batch":                   []byte(`{"Device_ID":"d","records":[],"v":1}`),
		"at the batch, long s":           []byte(`{"device_id":"d","recordſ":[],"v":1}`),
		"at a record":                    batch(`{"KIND":"reading"}`),
		"at a record, kelvin sign":       batch(`{"\u212aey_identity":"k"}`),
		"in its kind's body":             batch(record("reading", `{"Sensor_ID":"s"}`)),
		"in a later record's body":       batch(record("reading", `{}`), record("action_log", `{"Zone_ID":"z"}`)),
		"two names in one nested object": batch(record("reading", `{"x":{"a":1,"A":2}}`)),
	}
	for name, raw := range variants {
		var refused *MemberRuleError
		if err := AdmitRelayBatch(raw); !errors.As(err, &refused) || refused.Reason != ReasonCaseVariantMember {
			t.Errorf("%s: %v, want case_variant_member", name, err)
		}
	}
	structural := map[string][2]string{
		"duplicate deep": {`{"device_id":"d","records":[{"body":{"a":1,"a":2}}],"v":1}`, ReasonDuplicateMember},
		"not an object":  {`[]`, ReasonNotAnObject},
		"trailing data":  {`{} {}`, ReasonTrailingData},
		"malformed":      {`{"a":`, ReasonMalformedJSON},
		"invalid":        {"{\"a\":\"\xff\"}", ReasonInvalidUnicode},
	}
	for name, c := range structural {
		var refused *MemberRuleError
		if err := AdmitRelayBatch([]byte(c[0])); !errors.As(err, &refused) || refused.Reason != c[1] {
			t.Errorf("%s: %v, want %s", name, err, c[1])
		}
	}
}

// TestRelayBatchDeviceReadsOnlyAString: the routing member is read only as
// a JSON string.
func TestRelayBatchDeviceReadsOnlyAString(t *testing.T) {
	for raw, want := range map[string]string{
		`{"device_id":"d","v":1}`: "d",
		`{"device_id":1}`:         "",
		`{"device_id":null}`:      "",
		`{"v":1}`:                 "",
	} {
		got, ok := RelayBatchDevice([]byte(raw))
		if got != want || ok != (want != "") {
			t.Errorf("%s: %q %t", raw, got, ok)
		}
	}
}
