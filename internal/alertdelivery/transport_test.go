// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package alertdelivery

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

type transportCorpus struct {
	KeyIDs []struct {
		Name   string `json:"name"`
		Secret string `json:"secret"`
		KeyID  string `json:"key_id"`
	} `json:"key_ids"`
	Requests []struct {
		Name    string `json:"name"`
		Request struct {
			RequestLine string      `json:"request_line"`
			Headers     [][2]string `json:"headers"`
			Body        string      `json:"body"`
		} `json:"request"`
		HMACInputHex *string `json:"hmac_input_hex"`
		Verdict      struct {
			Check  *int `json:"check"`
			Status int  `json:"status"`
		} `json:"verdict"`
	} `json:"requests"`
	Responses []struct {
		Name          string `json:"name"`
		RequestDigest string `json:"request_digest"`
		Response      struct {
			Status int    `json:"status"`
			Body   string `json:"body"`
		} `json:"response"`
		Action         string `json:"action"`
		Row            string `json:"row"`
		RetiresNothing string `json:"retires_nothing"`
	} `json:"responses"`
}

func loadTransportCorpus(t *testing.T) transportCorpus {
	t.Helper()
	raw, err := specvectors.Read("alert-delivery-transport/vectors/alert-delivery-transport-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus transportCorpus
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	if len(corpus.KeyIDs) == 0 || len(corpus.Requests) == 0 || len(corpus.Responses) == 0 {
		t.Fatal("alert-delivery-transport corpus is empty")
	}
	return corpus
}

// singleHeader returns the one value of name, compared without regard to
// case, and whether it appears exactly once.
func singleHeader(headers [][2]string, name string) (string, bool) {
	value, seen := "", 0
	for _, h := range headers {
		if strings.EqualFold(h[0], name) {
			value, seen = h[1], seen+1
		}
	}
	return value, seen == 1
}

func TestForwardKeyIDMatchesCorpus(t *testing.T) {
	for _, tc := range loadTransportCorpus(t).KeyIDs {
		got, err := ForwardKeyID(tc.Secret)
		if err != nil {
			t.Fatal(err)
		}
		if got != tc.KeyID {
			t.Errorf("%s: key id %s, want %s", tc.Name, got, tc.KeyID)
		}
	}
}

// TestForwardHMACInputMatchesCorpus: for every request whose HMAC input the
// corpus gives, the input built from its headers is those bytes.
func TestForwardHMACInputMatchesCorpus(t *testing.T) {
	checked := 0
	for _, tc := range loadTransportCorpus(t).Requests {
		if tc.HMACInputHex == nil {
			continue
		}
		h := tc.Request.Headers
		client, _ := singleHeader(h, HeaderForwardClient)
		keyID, _ := singleHeader(h, HeaderForwardKeyID)
		sentRaw, _ := singleHeader(h, HeaderForwardSentAt)
		nonce, _ := singleHeader(h, HeaderForwardNonce)
		digest, _ := singleHeader(h, HeaderForwardDigest)
		sent, err := strconv.ParseInt(sentRaw, 10, 64)
		if err != nil {
			t.Fatalf("%s: sent-at %q: %v", tc.Name, sentRaw, err)
		}
		input, err := ForwardHMACInput(client, keyID, sent, nonce, digest)
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(input); got != *tc.HMACInputHex {
			t.Errorf("%s: HMAC input\n got %s\nwant %s", tc.Name, got, *tc.HMACInputHex)
		}
		checked++
	}
	if checked < 90 {
		t.Fatalf("checked %d HMAC inputs, want the corpus's (at least 90)", checked)
	}
}

// TestSignForwardReproducesEveryAcceptedRequest: the gateway's own signing
// reproduces, header for header, every request the receiver accepts, and
// every request it refuses only past the credential checks (5 onward).
func TestSignForwardReproducesEveryAcceptedRequest(t *testing.T) {
	corpus := loadTransportCorpus(t)
	secrets := map[string]string{}
	for _, k := range corpus.KeyIDs {
		secrets[k.KeyID] = k.Secret
	}
	checked := 0
	for _, tc := range corpus.Requests {
		if tc.Verdict.Check != nil && *tc.Verdict.Check < 5 {
			continue
		}
		h := tc.Request.Headers
		client, _ := singleHeader(h, HeaderForwardClient)
		keyID, _ := singleHeader(h, HeaderForwardKeyID)
		sentRaw, _ := singleHeader(h, HeaderForwardSentAt)
		nonce, _ := singleHeader(h, HeaderForwardNonce)
		digest, _ := singleHeader(h, HeaderForwardDigest)
		secret, known := secrets[keyID]
		if !known {
			t.Fatalf("%s: key id %s has no corpus secret", tc.Name, keyID)
		}
		sent, err := strconv.ParseInt(sentRaw, 10, 64)
		if err != nil {
			t.Fatalf("%s: sent-at %q: %v", tc.Name, sentRaw, err)
		}
		body := []byte(tc.Request.Body)
		if RecordDigest(body) != digest {
			// A request refused for its digest header: the gateway's digest
			// is always its body's.
			continue
		}
		req, err := SignForward(secret, client, keyID, sent, nonce, body)
		if err != nil {
			t.Fatalf("%s: %v", tc.Name, err)
		}
		for _, pair := range req.Headers() {
			want, once := singleHeader(h, pair[0])
			// A media type compares without regard to case; the corpus
			// accepts one spelled in another case.
			same := want == pair[1] || (pair[0] == "Content-Type" && strings.EqualFold(want, pair[1]))
			if !once || !same {
				t.Errorf("%s: %s %q, corpus %q (once %v)", tc.Name, pair[0], pair[1], want, once)
			}
		}
		checked++
	}
	if checked < 29 {
		t.Fatalf("reproduced %d requests, want at least the 29 accepted", checked)
	}
}

// TestForwardBadHMACCasesDoNotVerify: the corpus's check 4 requests carry an
// Authorization the gateway's signing never produces.
func TestForwardBadHMACCasesDoNotVerify(t *testing.T) {
	corpus := loadTransportCorpus(t)
	secrets := map[string]string{}
	for _, k := range corpus.KeyIDs {
		secrets[k.KeyID] = k.Secret
	}
	checked := 0
	for _, tc := range corpus.Requests {
		if tc.Verdict.Check == nil || *tc.Verdict.Check != 4 || tc.HMACInputHex == nil {
			continue
		}
		keyID, _ := singleHeader(tc.Request.Headers, HeaderForwardKeyID)
		auth, _ := singleHeader(tc.Request.Headers, "Authorization")
		input, err := hex.DecodeString(*tc.HMACInputHex)
		if err != nil {
			t.Fatal(err)
		}
		mac := hmac.New(sha256.New, []byte(secrets[keyID]))
		mac.Write(input)
		if auth == forwardAuthPrefix+hex.EncodeToString(mac.Sum(nil)) {
			t.Errorf("%s: a bad-HMAC case verifies", tc.Name)
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("no check 4 case")
	}
}

// TestClassifyForwardResponseMatchesCorpus: every response case's action, and
// for the five that retire nothing, the class that decides it.
func TestClassifyForwardResponseMatchesCorpus(t *testing.T) {
	classes := map[string]ForwardClass{
		"another_digest":  ClassAnotherDigest,
		"unparsable":      ClassUnparsable,
		"unpaired":        ClassUnpaired,
		"unauthenticated": ClassUnauthenticated,
	}
	for _, tc := range loadTransportCorpus(t).Responses {
		got := ClassifyForwardResponse(tc.Response.Status, []byte(tc.Response.Body), tc.RequestDigest)
		if string(got.Action) != tc.Action {
			t.Errorf("%s: action %s, want %s (%+v)", tc.Name, got.Action, tc.Action, got)
		}
		if tc.RetiresNothing != "" {
			want, ok := classes[tc.RetiresNothing]
			if !ok {
				t.Fatalf("%s: unknown retires_nothing %q", tc.Name, tc.RetiresNothing)
			}
			if got.Class != want {
				t.Errorf("%s: class %s, want %s", tc.Name, got.Class, want)
			}
		}
		if tc.Row != "" && strings.Fields(tc.Row)[1] != got.Outcome {
			t.Errorf("%s: outcome %q, row %q", tc.Name, got.Outcome, tc.Row)
		}
	}
}

// TestHeldBackRowsAreTheHoldRows: only 202 key_not_enrolled and 403
// not_owned are held back under the bounded hold; 202 unsupported_version
// is a long back-off with no hold.
func TestHeldBackRowsAreTheHoldRows(t *testing.T) {
	d := RecordDigest([]byte("r"))
	body := func(outcome, reason string) []byte {
		return []byte(`{"outcome":"` + outcome + `","reason":"` + reason + `","record_digest":"` + d + `","v":1}`)
	}
	for _, tc := range []struct {
		status          int
		outcome, reason string
		want            ForwardClass
	}{
		{202, "retry_later", "key_not_enrolled", ClassHeldBack},
		{403, "refused", "not_owned", ClassHeldBack},
		{202, "retry_later", "unsupported_version", ClassRetryLater},
		{429, "retry_later", "", ClassBackpressure},
		{503, "retry_later", "", ClassBackpressure},
	} {
		got := ClassifyForwardResponse(tc.status, body(tc.outcome, tc.reason), d)
		if got.Class != tc.want || got.Action != ForwardKeep {
			t.Errorf("%d %s %s: %+v, want keep %s", tc.status, tc.outcome, tc.reason, got, tc.want)
		}
	}
}

func TestSignForwardRefusesOutOfRangeInputs(t *testing.T) {
	nonce := strings.Repeat("a", 32)
	for _, tc := range []struct {
		sent  int64
		nonce string
	}{
		{0, nonce}, {-1, nonce}, {1 << 53, nonce},
		{1, strings.Repeat("A", 32)}, {1, strings.Repeat("a", 31)}, {1, ""},
	} {
		if _, err := SignForward("s", "c", "k", tc.sent, tc.nonce, []byte("r")); err == nil {
			t.Errorf("sent %d nonce %q signed", tc.sent, tc.nonce)
		}
	}
	got, err := ForwardNonce()
	if err != nil || !nonceForm.MatchString(got) {
		t.Fatalf("nonce %q %v", got, err)
	}
}

// TestAResponseMemberOfTheWrongTypeRetiresNothing: a member is judged by its
// JSON type before its value. A v that is not the integer 1, or a null or
// non-string outcome, reason or digest, does not parse, and neither form
// is satisfied without each of its members.
func TestAResponseMemberOfTheWrongTypeRetiresNothing(t *testing.T) {
	d := RecordDigest([]byte("r"))
	authenticated := func(v, outcome, reason, digest string) []byte {
		return []byte(`{"outcome":` + outcome + `,"reason":` + reason + `,"record_digest":` + digest + `,"v":` + v + `}`)
	}
	q := func(s string) string { return `"` + s + `"` }
	for name, tc := range map[string]struct {
		status int
		body   []byte
		class  ForwardClass
	}{
		"v string":               {200, authenticated(`"1"`, q("stored"), q(""), q(d)), ClassUnparsable},
		"v fraction":             {200, authenticated(`1.0`, q("stored"), q(""), q(d)), ClassUnparsable},
		"v exponent":             {200, authenticated(`1e0`, q("stored"), q(""), q(d)), ClassUnparsable},
		"v scaled exponent":      {200, authenticated(`10e-1`, q("stored"), q(""), q(d)), ClassUnparsable},
		"v null":                 {200, authenticated(`null`, q("stored"), q(""), q(d)), ClassUnparsable},
		"reason null":            {200, authenticated(`1`, q("stored"), `null`, q(d)), ClassUnparsable},
		"outcome null":           {200, authenticated(`1`, `null`, q(""), q(d)), ClassUnparsable},
		"digest null":            {200, authenticated(`1`, q("stored"), q(""), `null`), ClassUnparsable},
		"reason number":          {200, authenticated(`1`, q("stored"), `0`, q(d)), ClassUnparsable},
		"reject with v string":   {422, authenticated(`"1"`, q("refused"), q("key_revoked"), q(d)), ClassUnparsable},
		"unauthenticated, null":  {401, []byte(`{"outcome":"refused","reason":null,"v":1}`), ClassUnparsable},
		"unauthenticated digest": {400, []byte(`{"outcome":"refused","record_digest":"` + d + `","v":1}`), ClassUnparsable},
		"the stored row":         {200, authenticated(`1`, q("stored"), q(""), q(d)), ClassHeld},
		"the unauthenticated":    {401, []byte(`{"outcome":"refused","reason":"","v":1}`), ClassUnauthenticated},
	} {
		got := ClassifyForwardResponse(tc.status, tc.body, d)
		if got.Class != tc.class {
			t.Errorf("%s: %+v, want %s", name, got, tc.class)
		}
		if tc.class != ClassHeld && got.Action != ForwardKeep {
			t.Errorf("%s: action %s", name, got.Action)
		}
	}
}
