// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package operatorsocket

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// TestCheckAnswerReadsOnlyTheContractsForm holds the client's reading of an
// answer: the corpus's own answers pass (TestTheOperatorSocketCorpus), and
// every shape below, each one an answer some lenient reading would take as a
// success or a refusal, is not an answer.
func TestCheckAnswerReadsOnlyTheContractsForm(t *testing.T) {
	d := "sha256:" + strings.Repeat("a", 64)
	key := `"device_id":"site-a-edge-01","anchor_epoch_id":"","artifact_type":"checkpoint","refusal_status":409,"reason":"conflict"`
	keyObj := "{" + key + "}"
	entry := func(ack string) string {
		return `{` + key + `,"count":1,"first_refused_at_ms":1,"last_refused_at_ms":1,"first_digest":"` + d + `","latest_digest":"` + d + `","acknowledgement":` + ack + `}`
	}
	acked := entry(`{"at_ms":2,"uid":0,"count":1}`)
	list := `{"operation":"incidents","after":null}`
	members := `{"operation":"incident_members","incident":` + keyObj + `,"start":0}`
	ack := `{"operation":"acknowledge","incident":` + keyObj + `}`
	success := func(result string) string { return `{"schema_version":1,"ok":true,"result":` + result + `}` }
	refusal := func(e string) string { return `{"schema_version":1,"ok":false,"error":` + e + `}` }

	for _, tc := range []struct {
		request, answer string
		ok              bool
		code            string
	}{
		{list, success(`{"incidents":[` + entry("null") + `],"next":null}`), true, ""},
		{list, success(`{"incidents":[],"next":null}`), true, ""},
		{members, success(`{"incident":` + entry("null") + `,"members":["` + d + `"],"next":null}`), true, ""},
		{ack, success(`{"incident":` + acked + `}`), true, ""},
		{ack, refusal(`{"code":"store_unavailable","detail":"x"}`), false, CodeStoreUnavailable},
	} {
		ok, code, err := CheckAnswer([]byte(tc.request), []byte(tc.answer))
		if err != nil || ok != tc.ok || code != tc.code {
			t.Errorf("%s: ok=%v code=%q err=%v; want ok=%v code=%q", tc.answer, ok, code, err, tc.ok, tc.code)
		}
	}

	other := strings.Replace(acked, "site-a-edge-01", "site-a-edge-02", 1)
	digest := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	// counted is an unacknowledged entry with count members, its first and
	// latest digests as given.
	counted := func(count int, first, latest string) string {
		return fmt.Sprintf(`{%s,"count":%d,"first_refused_at_ms":1,"last_refused_at_ms":2,"first_digest":"%s","latest_digest":"%s","acknowledgement":null}`, key, count, first, latest)
	}
	three := counted(3, digest("a"), digest("c"))
	threeMembers := func(page string) string {
		return success(`{"incident":` + three + `,"members":[` + page + `],"next":null}`)
	}
	quoted := func(cs ...string) string {
		out := make([]string, len(cs))
		for i, c := range cs {
			out[i] = `"` + digest(c) + `"`
		}
		return strings.Join(out, ",")
	}
	// pageWith is a full members page from start of an incident of 200,
	// distinct filler digests but for the first at index 0, the latest at
	// index 199, and c at index at.
	pageWith := func(start, at int, c string) string {
		out := []string{}
		for i := start; i < min(start+MembersPageSize, 200); i++ {
			switch {
			case i == at:
				out = append(out, `"`+digest(c)+`"`)
			case i == 0:
				out = append(out, `"`+digest("a")+`"`)
			case i == 199:
				out = append(out, `"`+digest("f")+`"`)
			default:
				out = append(out, fmt.Sprintf(`"sha256:%064x"`, 0x1000+i))
			}
		}
		return strings.Join(out, ",")
	}
	if ok, _, err := CheckAnswer([]byte(`{"operation":"incident_members","incident":`+keyObj+`,"start":128}`), []byte(success(`{"incident":`+counted(200, digest("a"), digest("f"))+`,"members":[`+pageWith(128, -1, "")+`],"next":null}`))); err != nil || !ok {
		t.Fatalf("a last page of 200: ok=%v err=%v", ok, err)
	}
	if ok, _, err := CheckAnswer([]byte(`{"operation":"incidents","after":`+strings.Replace(keyObj, "site-a-edge-01", "site-a-edge-00", 1)+`}`), []byte(success(`{"incidents":[`+entry("null")+`],"next":null}`))); err != nil || !ok {
		t.Fatalf("an incident after after: ok=%v err=%v", ok, err)
	}
	if ok, _, err := CheckAnswer([]byte(members), []byte(threeMembers(quoted("a", "b", "c")))); err != nil || !ok {
		t.Fatalf("a three-member page: ok=%v err=%v", ok, err)
	}
	for name, tc := range map[string][2]string{
		"duplicate ok":                  {ack, `{"schema_version":1,"ok":false,"ok":true,"result":{"incident":` + acked + `}}`},
		"schema 2":                      {ack, `{"schema_version":2,"ok":true,"result":{"incident":` + acked + `}}`},
		"extra top member":              {ack, `{"schema_version":1,"ok":true,"result":{"incident":` + acked + `},"x":1}`},
		"ok a string":                   {ack, `{"schema_version":1,"ok":"true","result":{"incident":` + acked + `}}`},
		"acknowledgement null":          {ack, success(`{"incident":` + entry("null") + `}`)},
		"acknowledgement absent":        {ack, success(`{"incident":` + strings.Replace(acked, `,"acknowledgement":{"at_ms":2,"uid":0,"count":1}`, "", 1) + `}`)},
		"another incident":              {ack, success(`{"incident":` + other + `}`)},
		"name in another case":          {ack, success(`{"incident":` + strings.Replace(acked, `"device_id"`, `"DEVICE_ID"`, 1) + `}`)},
		"epoch null":                    {ack, success(`{"incident":` + strings.Replace(acked, `"anchor_epoch_id":""`, `"anchor_epoch_id":null`, 1) + `}`)},
		"device twice":                  {ack, success(`{"incident":` + strings.Replace(acked, `"device_id":"site-a-edge-01"`, `"device_id":"zz","device_id":"site-a-edge-01"`, 1) + `}`)},
		"result member not the op's":    {ack, success(`{"incident":` + acked + `,"bogus":1}`)},
		"empty result":                  {list, success(`{}`)},
		"result an array":               {list, success(`[]`)},
		"member not a digest":           {members, success(`{"incident":` + entry("null") + `,"members":["sha256:aa"],"next":null}`)},
		"incidents page over its limit": {list, success(`{"incidents":[` + strings.Repeat(entry("null")+",", IncidentsPageSize) + entry("null") + `],"next":null}`)},
		"members page over its limit":   {`{"operation":"incident_members","incident":` + keyObj + `,"start":0}`, success(`{"incident":` + counted(200, digest("a"), digest("f")) + `,"members":[` + pageWith(0, -1, "") + `,"` + digest("e") + `"],"next":null}`)},
		"negative count":                {list, success(`{"incidents":[` + strings.Replace(entry("null"), `"count":1`, `"count":-1`, 1) + `],"next":null}`)},
		"negative members next":         {members, success(`{"incident":` + entry("null") + `,"members":["` + d + `"],"next":-1}`)},
		"count 0":                       {list, success(`{"incidents":[` + strings.Replace(entry("null"), `"count":1`, `"count":0`, 1) + `],"next":null}`)},
		"acknowledgement count 0":       {ack, success(`{"incident":` + strings.Replace(acked, `"count":1}`, `"count":0}`, 1) + `}`)},
		"members next at start":         {members, success(`{"incident":` + entry("null") + `,"members":["` + d + `"],"next":0}`)},
		"an incident at after":          {`{"operation":"incidents","after":` + keyObj + `}`, success(`{"incidents":[` + entry("null") + `],"next":null}`)},
		"an incident before after":      {`{"operation":"incidents","after":` + strings.Replace(keyObj, "site-a-edge-01", "site-a-edge-02", 1) + `}`, success(`{"incidents":[` + entry("null") + `],"next":null}`)},
		"incidents next at after":       {`{"operation":"incidents","after":` + keyObj + `}`, success(`{"incidents":[],"next":` + keyObj + `}`)},
		"incidents next before after":   {`{"operation":"incidents","after":` + strings.Replace(keyObj, "site-a-edge-01", "site-a-edge-02", 1) + `}`, success(`{"incidents":[],"next":` + keyObj + `}`)},
		"acknowledged by uid 1":         {ack, success(`{"incident":` + strings.Replace(acked, `"uid":0`, `"uid":1`, 1) + `}`)},
		"code in another case":          {ack, refusal(`{"CODE":"stopping","detail":"x"}`)},
		"code outside the list":         {ack, refusal(`{"code":"retry_later","detail":"x"}`)},
		"detail missing":                {ack, refusal(`{"code":"stopping"}`)},
		"refusal member extra":          {ack, refusal(`{"code":"stopping","detail":"x","x":1}`)},
		"unknown_incident on a list":    {list, refusal(`{"code":"unknown_incident","detail":"x"}`)},
		"not JSON":                      {list, `ok`},
		"request not one":               {`{"operation":"close"}`, success(`{}`)},
	} {
		if _, _, err := CheckAnswer([]byte(tc[0]), []byte(tc[1])); !errors.Is(err, ErrNotAnAnswer) {
			t.Errorf("%s: err=%v, want ErrNotAnAnswer", name, err)
		}
	}

	// Answers that contradict the store, or one member another, are the
	// gateway's word: CheckAnswer reads form and correspondence with the
	// request only, and accepts each of these.
	for name, tc := range map[string][2]string{
		"entries out of order":           {list, success(`{"incidents":[` + other + `,` + acked + `],"next":null}`)},
		"next not the last":              {list, success(`{"incidents":[` + acked + `],"next":` + strings.Replace(keyObj, "site-a-edge-01", "site-a-edge-09", 1) + `}`)},
		"members next wrong":             {members, success(`{"incident":` + entry("null") + `,"members":["` + d + `"],"next":5}`)},
		"short incidents page with next": {list, success(`{"incidents":[` + acked + `],"next":` + keyObj + `}`)},
		"members page short":             {members, success(`{"incident":` + three + `,"members":[` + quoted("a", "b") + `],"next":2}`)},
		"two members, one digest":        {list, success(`{"incidents":[` + counted(2, d, d) + `],"next":null}`)},
		"one member, two digests":        {list, success(`{"incidents":[` + counted(1, digest("a"), digest("b")) + `],"next":null}`)},
		"members repeat a digest":        {members, success(`{"incident":` + counted(4, digest("a"), digest("d")) + `,"members":[` + quoted("a", "b", "b", "d") + `],"next":null}`)},
		"first member not first_digest":  {members, threeMembers(quoted("b", "a", "c"))},
		"last member not latest_digest":  {members, threeMembers(quoted("a", "c", "b"))},
		"latest_digest early on a page":  {members, success(`{"incident":` + counted(200, digest("a"), digest("f")) + `,"members":[` + pageWith(0, 5, "f") + `],"next":128}`)},
		"first_digest late on a page":    {`{"operation":"incident_members","incident":` + keyObj + `,"start":128}`, success(`{"incident":` + counted(200, digest("a"), digest("f")) + `,"members":[` + pageWith(128, 130, "a") + `],"next":null}`)},
		"last refused before first":      {list, success(`{"incidents":[` + strings.Replace(counted(3, digest("a"), digest("c")), `"last_refused_at_ms":2`, `"last_refused_at_ms":0`, 1) + `],"next":null}`)},
		"members next not start+len":     {members, success(`{"incident":` + counted(200, digest("a"), digest("f")) + `,"members":[` + pageWith(0, -1, "") + `],"next":7}`)},
		"ack covers fewer":               {ack, success(`{"incident":` + strings.Replace(acked, `"uid":0,"count":1}`, `"uid":0,"count":2}`, 1) + `}`)},
	} {
		if _, _, err := CheckAnswer([]byte(tc[0]), []byte(tc[1])); err != nil {
			t.Errorf("%s: err=%v, want the gateway's word accepted", name, err)
		}
	}
}
