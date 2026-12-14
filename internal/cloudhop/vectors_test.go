// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package cloudhop

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// hopPin is a corpus case the sender does not yet satisfy: the deviation it
// shows, and the requirement and issue that own it.
type hopPin struct {
	Requirement string
	Issue       string
	Observed    string
}

// hopPins are keyed by section and case: the site_binding and time_assertion
// exchanges serve LAN pairing, which this sender does not build.
var hopPins = map[string]hopPin{
	"paths/site_binding":                                 {Requirement: "missing_requirement:lan-pairing", Issue: "https://github.com/ori-platform/ori-gateway/issues/117", Observed: `path "", corpus "/v1/gateway/site-binding"`},
	"paths/time_assertion":                               {Requirement: "missing_requirement:lan-pairing", Issue: "https://github.com/ori-platform/ori-gateway/issues/117", Observed: `path "", corpus "/v1/gateway/time-assertion"`},
	"responses/site_binding_stored":                      {Requirement: "missing_requirement:lan-pairing", Issue: "https://github.com/ori-platform/ori-gateway/issues/117", Observed: "stored=false, corpus stored"},
	"responses/site_binding_stored_empty":                {Requirement: "missing_requirement:lan-pairing", Issue: "https://github.com/ori-platform/ori-gateway/issues/117", Observed: "stored=false, corpus stored"},
	"responses/site_binding_stored_incomplete":           {Requirement: "missing_requirement:lan-pairing", Issue: "https://github.com/ori-platform/ori-gateway/issues/117", Observed: "stored=false, corpus stored"},
	"responses/site_binding_stored_code_point_order":     {Requirement: "missing_requirement:lan-pairing", Issue: "https://github.com/ori-platform/ori-gateway/issues/117", Observed: "stored=false, corpus stored"},
	"responses/site_binding_stored_customer_id_64_bytes": {Requirement: "missing_requirement:lan-pairing", Issue: "https://github.com/ori-platform/ori-gateway/issues/117", Observed: "stored=false, corpus stored"},
	"responses/site_binding_stored_256_entries":          {Requirement: "missing_requirement:lan-pairing", Issue: "https://github.com/ori-platform/ori-gateway/issues/117", Observed: "stored=false, corpus stored"},
	"responses/site_binding_stored_32768_bytes":          {Requirement: "missing_requirement:lan-pairing", Issue: "https://github.com/ori-platform/ori-gateway/issues/117", Observed: "stored=false, corpus stored"},
	"responses/site_binding_stored_4097_bytes":           {Requirement: "missing_requirement:lan-pairing", Issue: "https://github.com/ori-platform/ori-gateway/issues/117", Observed: "stored=false, corpus stored"},
	"responses/site_binding_not_stored_plain":            {Requirement: "missing_requirement:lan-pairing", Issue: "https://github.com/ori-platform/ori-gateway/issues/117", Observed: "stored=true, corpus not_stored"},
	"responses/time_assertion_answered":                  {Requirement: "missing_requirement:lan-pairing", Issue: "https://github.com/ori-platform/ori-gateway/issues/117", Observed: "class answered is not one the sender makes"},
	"responses/time_assertion_answered_text_bytes":       {Requirement: "missing_requirement:lan-pairing", Issue: "https://github.com/ori-platform/ori-gateway/issues/117", Observed: "class answered is not one the sender makes"},
}

// checkHopPin holds a case to its pin: unpinned, it must conform; pinned, it
// must deviate exactly as recorded.
func checkHopPin(t *testing.T, key, observed string) {
	t.Helper()
	pin, pinned := hopPins[key]
	switch {
	case !pinned && observed == "":
	case !pinned:
		t.Error(observed)
	case observed == "":
		t.Errorf("%s now conforms; remove its pin (%s, %s)", key, pin.Requirement, pin.Issue)
	case observed != pin.Observed:
		t.Errorf("%s pinned for %q (%s) but deviated with %q", key, pin.Observed, pin.Requirement, observed)
	default:
		t.Logf("expected failure, %s (%s): %s", pin.Requirement, pin.Issue, observed)
	}
}

// TestHopPinsNameCases: every pin names a case of the corpus.
func TestHopPinsNameCases(t *testing.T) {
	c := loadHopCorpus(t)
	have := map[string]bool{}
	for _, kind := range c.Endpoint.Paths {
		have["paths/"+kind] = true
	}
	for _, r := range c.Responses {
		have["responses/"+r.Name] = true
	}
	for key, pin := range hopPins {
		if !have[key] {
			t.Errorf("pin %s names no corpus case", key)
		}
		if pin.Requirement == "" || pin.Issue == "" || pin.Observed == "" {
			t.Errorf("pin %s is incomplete", key)
		}
	}
}

type hopCorpus struct {
	Endpoint struct {
		Paths               map[string]string `json:"paths"`
		MaxBodyBytes        int               `json:"max_body_bytes"`
		HMACDomainHex       string            `json:"hmac_domain_hex"`
		AuthorizationPrefix string            `json:"authorization_prefix"`
		KeyIDSalt           string            `json:"key_id_salt"`
		KeyIDInfo           string            `json:"key_id_info"`
	} `json:"endpoint"`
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
			Body        *string     `json:"body"`
			BodyHex     *string     `json:"body_hex"`
		} `json:"request"`
		HMACInputHex *string `json:"hmac_input_hex"`
		Verdict      struct {
			Outcome      string  `json:"outcome"`
			Check        *int    `json:"check"`
			Status       int     `json:"status"`
			ResponseBody *string `json:"response_body"`
		} `json:"verdict"`
	} `json:"requests"`
	Responses []struct {
		Name          string `json:"name"`
		Kind          string `json:"kind"`
		RequestDigest string `json:"request_digest"`
		Response      struct {
			Status  int               `json:"status"`
			Headers map[string]string `json:"headers"`
			Body    *string           `json:"body"`
			BodyHex *string           `json:"body_hex"`
		} `json:"response"`
		Class              string `json:"class"`
		RetryAfterHonoured bool   `json:"retry_after_honoured"`
		DelayS             *int64 `json:"delay_s"`
	} `json:"responses"`
	Rows []struct {
		Name              string          `json:"name"`
		RequestedDeviceID string          `json:"requested_device_id"`
		Item              json.RawMessage `json:"item"`
		Outcome           string          `json:"outcome"`
		RowCanonical      *string         `json:"row_canonical"`
		NotSentBecause    string          `json:"not_sent_because"`
	} `json:"rows"`
}

func loadHopCorpus(t *testing.T) hopCorpus {
	t.Helper()
	raw, err := specvectors.Read("gateway-cloud-hop/vectors/gateway-cloud-hop-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var c hopCorpus
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.KeyIDs) == 0 || len(c.Requests) == 0 || len(c.Responses) == 0 || len(c.Rows) == 0 {
		t.Fatal("the corpus is missing a section")
	}
	return c
}

func bodyBytes(t *testing.T, text, hexText *string) []byte {
	t.Helper()
	switch {
	case text != nil:
		return []byte(*text)
	case hexText != nil:
		b, err := hex.DecodeString(*hexText)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return nil
}

// TestHopEndpointConstants holds the package's constants to the corpus.
func TestHopEndpointConstants(t *testing.T) {
	c := loadHopCorpus(t)
	for path, kind := range c.Endpoint.Paths {
		observed := ""
		if Kind(kind).Path() != path {
			observed = fmt.Sprintf("path %q, corpus %q", Kind(kind).Path(), path)
		}
		checkHopPin(t, "paths/"+kind, observed)
	}
	if c.Endpoint.MaxBodyBytes != MaxBodyBytes || c.Endpoint.AuthorizationPrefix != authPrefix ||
		c.Endpoint.KeyIDSalt != keyIDSalt || c.Endpoint.KeyIDInfo != keyIDInfo ||
		c.Endpoint.HMACDomainHex != hex.EncodeToString(append([]byte(hmacDomain), 0)) {
		t.Errorf("endpoint constants disagree with the corpus: %+v", c.Endpoint)
	}
}

// TestHopKeyIDVectors derives every test secret's identifier.
func TestHopKeyIDVectors(t *testing.T) {
	for _, k := range loadHopCorpus(t).KeyIDs {
		got, err := KeyID(k.Secret)
		if err != nil || got != k.KeyID {
			t.Errorf("%s: key id %q (%v), corpus %q", k.Name, got, err, k.KeyID)
		}
	}
}

// TestHopRequestVectors rebuilds each corpus request's HMAC input from its
// headers, where the corpus gives one, and, for every request the receiver
// accepts, the gateway's whole signed request from the same inputs: the body
// digest, and the Authorization header under the secret of its key_id. The
// receiver's checks are the cloud receiver's; the gateway is held to what it sends.
func TestHopRequestVectors(t *testing.T) {
	c := loadHopCorpus(t)
	secrets := map[string]string{}
	for _, k := range c.KeyIDs {
		secrets[k.KeyID] = k.Secret
	}
	inputs, signed := 0, 0
	for _, tc := range c.Requests {
		t.Run(tc.Name, func(t *testing.T) {
			headers := map[string][]string{}
			for _, h := range tc.Request.Headers {
				name := http.CanonicalHeaderKey(h[0])
				headers[name] = append(headers[name], strings.Trim(h[1], " \t"))
			}
			one := func(name string) string {
				if v := headers[http.CanonicalHeaderKey(name)]; len(v) == 1 {
					return v[0]
				}
				return ""
			}
			parts := strings.Split(tc.Request.RequestLine, " ")
			if tc.HMACInputHex == nil || len(parts) < 2 {
				return
			}
			path := parts[1]
			sentAt, err := strconv.ParseInt(one(HeaderSentAt), 10, 64)
			if err != nil {
				t.Fatalf("a case with an HMAC input carries no integer sent-at: %v", err)
			}
			input, err := HMACInput(one(HeaderClient), one(HeaderKeyID), sentAt, one(HeaderNonce), path, one(HeaderDigest))
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(input) != *tc.HMACInputHex {
				t.Fatalf("HMAC input %x, corpus %s", input, *tc.HMACInputHex)
			}
			inputs++
			if tc.Verdict.Outcome != "accepted" {
				return
			}
			body := bodyBytes(t, tc.Request.Body, tc.Request.BodyHex)
			if body == nil {
				// A case that gives only its body's length and digest.
				return
			}
			secret, ok := secrets[one(HeaderKeyID)]
			if !ok {
				t.Fatalf("no test secret derives %s", one(HeaderKeyID))
			}
			req, err := Sign(secret, one(HeaderClient), one(HeaderKeyID), sentAt, one(HeaderNonce), path, body)
			if err != nil {
				t.Fatal(err)
			}
			for _, h := range req.Headers() {
				if h[0] == "Content-Type" {
					continue
				}
				if got := one(h[0]); got != h[1] {
					t.Fatalf("%s %q, corpus %q", h[0], h[1], got)
				}
			}
			if !strings.EqualFold(one("Content-Type"), ContentType) {
				t.Fatalf("content type %q", one("Content-Type"))
			}
			if tc.Verdict.ResponseBody != nil {
				v := Classify(tc.Verdict.Status, http.Header{}, []byte(*tc.Verdict.ResponseBody), req.BodyDigest)
				if !v.Stored {
					t.Fatalf("the accepted response is not stored: %+v", v)
				}
			}
			if path == KindTierCDecisions.Path() {
				checkPageRebuilds(t, body)
			}
			signed++
		})
	}
	if inputs == 0 || signed == 0 {
		t.Fatalf("%d HMAC inputs and %d signed requests checked", inputs, signed)
	}
}

// checkPageRebuilds reduces an accepted page's items again, under the device
// they name, and requires the same bytes.
func checkPageRebuilds(t *testing.T, body []byte) {
	t.Helper()
	var page struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		t.Fatal(err)
	}
	var rows []Row
	for _, raw := range page.Items {
		item := decodeItem(t, raw)
		device, _ := item["device_id"].(string)
		row, why := ReduceRow(item, device)
		if why != "" {
			t.Fatalf("an accepted page's item is not sent: %s", why)
		}
		rows = append(rows, row)
	}
	pages := Pages(rows)
	if len(pages) != 1 || !bytes.Equal(pages[0], body) {
		t.Fatalf("the page rebuilds as %q, corpus %q", pages, body)
	}
}

func decodeItem(t *testing.T, raw json.RawMessage) map[string]any {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var item map[string]any
	if err := decoder.Decode(&item); err != nil {
		t.Fatal(err)
	}
	return item
}

// TestHopResponseVectors classes every corpus response.
func TestHopResponseVectors(t *testing.T) {
	for _, tc := range loadHopCorpus(t).Responses {
		t.Run(tc.Name, func(t *testing.T) {
			header := http.Header{}
			for k, v := range tc.Response.Headers {
				header.Add(k, v)
			}
			body := bodyBytes(t, tc.Response.Body, tc.Response.BodyHex)
			v := Classify(tc.Response.Status, header, body, tc.RequestDigest)
			observed := ""
			switch {
			case tc.Class != "stored" && tc.Class != "not_stored":
				observed = "class " + tc.Class + " is not one the sender makes"
			case v.Stored != (tc.Class == "stored"):
				observed = fmt.Sprintf("stored=%t, corpus %s", v.Stored, tc.Class)
			}
			checkHopPin(t, "responses/"+tc.Name, observed)
			if observed != "" {
				return
			}
			if v.RetryAfter != tc.RetryAfterHonoured {
				t.Fatalf("retry_after_honoured=%t, corpus %t", v.RetryAfter, tc.RetryAfterHonoured)
			}
			if tc.DelayS != nil && v.Delay != time.Duration(*tc.DelayS)*time.Second {
				t.Fatalf("delay %s, corpus %ds", v.Delay, *tc.DelayS)
			}
		})
	}
}

// TestHopRowVectors reduces every corpus item.
func TestHopRowVectors(t *testing.T) {
	for _, tc := range loadHopCorpus(t).Rows {
		t.Run(tc.Name, func(t *testing.T) {
			row, why := ReduceRow(decodeItem(t, tc.Item), tc.RequestedDeviceID)
			switch tc.Outcome {
			case "sent":
				if why != "" || tc.RowCanonical == nil || string(row.Canonical) != *tc.RowCanonical {
					t.Fatalf("row %q (%s), corpus %v", row.Canonical, why, tc.RowCanonical)
				}
			case "not_sent":
				if why != tc.NotSentBecause {
					t.Fatalf("not sent because %q, corpus %q", why, tc.NotSentBecause)
				}
			default:
				t.Fatalf("outcome %q", tc.Outcome)
			}
		})
	}
}
