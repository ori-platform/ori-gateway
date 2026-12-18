// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanapp

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

const admissionCorpus = "lan-app-api/vectors/admission.json"

type admission struct {
	PublicKeys map[string]string `json:"public_keys"`
	Fixtures   struct {
		AppSPKIB64          string   `json:"app_spki_b64"`
		SessionProof        rawProof `json:"session_proof"`
		ProductSessionProof rawProof `json:"product_session_proof"`
	} `json:"fixtures"`
	SessionCases        []sessionCase `json:"session_cases"`
	ProductSessionCases []sessionCase `json:"product_session_cases"`
}

// rawProof is a corpus proof with each member's bytes as the corpus writes
// them, so a member such as 1.0 reaches the gateway unchanged.
type rawProof map[string]json.RawMessage

// text is a member holding a JSON string.
func (p rawProof) text(t *testing.T, name string) string {
	t.Helper()
	var out string
	if err := json.Unmarshal(p[name], &out); err != nil {
		t.Fatalf("corpus proof %s: %v", name, err)
	}
	return out
}

type sessionCase struct {
	Name    string         `json:"name"`
	Expect  string         `json:"expect"`
	Context map[string]any `json:"context"`
	Proof   rawProof       `json:"proof"`
}

func readAdmission(t *testing.T) admission {
	t.Helper()
	raw, err := specvectors.Read(admissionCorpus)
	if err != nil {
		t.Fatalf("the lan-app-api admission vectors are required: %v", err)
	}
	var corpus admission
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	return corpus
}

// sessionBody is the HTTP body for a corpus proof: the proof without its
// signature, and the signature beside it.
func sessionBody(t *testing.T, proof rawProof) []byte {
	t.Helper()
	inner := rawProof{}
	for k, v := range proof {
		if k != "signature" {
			inner[k] = v
		}
	}
	raw, err := json.Marshal(map[string]any{"proof": inner, "signature": proof["signature"]})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func testServer(t *testing.T, now *time.Time) *Server {
	t.Helper()
	s, err := newServer(Options{
		ListenAddr: "127.0.0.1:0", SiteID: "site-a", DeviceID: "edge-01",
		Identity: testIdentity(t), Now: func() time.Time { return *now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestSessionCorpus runs every proposal-session case of the admission corpus
// through the gateway's check order. Each case's context is the corpus
// checker's: the challenge issued to the presenting key, its age at
// presentation, whether it was presented before, and whether the gateway
// restarted since issuing it.
func TestSessionCorpus(t *testing.T) {
	corpus := readAdmission(t)
	appKey, err := base64.StdEncoding.DecodeString(corpus.PublicKeys["app"])
	if err != nil || len(appKey) != ed25519.PublicKeySize {
		t.Fatal("the corpus app key is not an Ed25519 key")
	}
	spki, _ := base64.StdEncoding.DecodeString(corpus.Fixtures.AppSPKIB64)
	appDigest := sha256.Sum256(spki)
	if want := "sha256:" + hex.EncodeToString(appDigest[:]); corpus.Fixtures.SessionProof.text(t, "app_spki_sha256") != want {
		t.Fatalf("the corpus proof does not name the corpus key: %s", corpus.Fixtures.SessionProof["app_spki_sha256"])
	}
	if len(corpus.SessionCases) == 0 {
		t.Fatal("no session cases")
	}
	for _, c := range corpus.SessionCases {
		t.Run(c.Name, func(t *testing.T) {
			ctx := map[string]any{
				"challenge": "MDEyMzQ1Njc4OTo7PD0+Pw==", "app_spki_sha256": corpus.Fixtures.SessionProof.text(t, "app_spki_sha256"),
				"age_ms": 100.0, "used": false, "restarted": false,
			}
			maps.Copy(ctx, c.Context)
			raw, err := hex.DecodeString(strings.TrimPrefix(ctx["app_spki_sha256"].(string), "sha256:"))
			if err != nil || len(raw) != sha256.Size {
				t.Fatal("context digest")
			}
			var presenter [sha256.Size]byte
			copy(presenter[:], raw)

			start := time.Unix(1_787_000_000, 0)
			now := start
			s := testServer(t, &now)
			if ctx["restarted"] != true {
				if !s.challenges.issue(ctx["challenge"].(string), presenter, start) {
					t.Fatal("issue")
				}
				if ctx["used"] == true {
					s.challenges.byValue[ctx["challenge"].(string)].used = true
				}
			}
			now = start.Add(time.Duration(ctx["age_ms"].(float64)) * time.Millisecond)
			proof := c.Proof
			if proof == nil {
				proof = corpus.Fixtures.SessionProof
			}
			got := s.judgeSession(sessionBody(t, proof), presenter, appKey, now, sessionProofDomain)
			if got == "" {
				got = "session"
			}
			if got != c.Expect {
				t.Fatalf("got %s, want %s", got, c.Expect)
			}
		})
	}
}

// TestSessionPresentationUsesUpTheChallenge holds that a presentation uses
// up the challenge issued to its key at every check it can fail, the shape and
// the key proof included, whenever the body names that challenge readably:
// after the failed presentation, the right proof for the same challenge is
// refused nonce_reused. A body whose challenge cannot be read, and a key the
// challenge was not issued to, use up nothing.
func TestSessionPresentationUsesUpTheChallenge(t *testing.T) {
	corpus := readAdmission(t)
	appKey, _ := base64.StdEncoding.DecodeString(corpus.PublicKeys["app"])
	spki, _ := base64.StdEncoding.DecodeString(corpus.Fixtures.AppSPKIB64)
	digest := sha256.Sum256(spki)
	good := string(sessionBody(t, corpus.Fixtures.SessionProof))
	var otherKey [sha256.Size]byte
	otherKey[0] = 7
	for _, tc := range []struct {
		name      string
		body      string
		device    string
		presenter [sha256.Size]byte
		first     string
		usesUp    bool
	}{
		{"binding", good, "edge-02", digest, ReasonBindingMismatch, true},
		{"key proof, a tampered signature", strings.Replace(good, `"signature":"NsBO`, `"signature":"MsBO`, 1), "", digest, ReasonUnauthenticated, true},
		{"key proof, another key named", strings.Replace(good, "sha256:0b73df8b", "sha256:1b73df8b", 1), "", digest, ReasonUnauthenticated, true},
		{"shape, a wrong version", strings.Replace(good, `"v":1`, `"v":2`, 1), "", digest, ReasonMalformed, true},
		{"shape, an extra member", strings.Replace(good, `{"proof":`, `{"x":1,"proof":`, 1), "", digest, ReasonMalformed, true},
		{"shape, a short signature", strings.Replace(good, `CQ=="`, `"`, 1), "", digest, ReasonMalformed, true},
		{"shape, no signature", strings.Replace(good, `,"signature":"NsBOdBEVenKHO4u98yD6pqyuiaK7h3WluWAOTRE7rZ9c37llDl1qIubj3GWcZ84b5A7vC4n0a9wxRRASURcyCQ=="}`, `}`, 1), "", digest, ReasonMalformed, true},
		{"unreadable, trailing data", good + "{}", "", digest, ReasonMalformed, false},
		{"unreadable, a duplicate member", strings.Replace(good, `"challenge":`, `"challenge":"AAAAAAAAAAAAAAAAAAAAAA==","challenge":`, 1), "", digest, ReasonMalformed, false},
		{"unreadable, a case variant", strings.Replace(good, `"challenge":`, `"Challenge":`, 1), "", digest, ReasonMalformed, false},
		{"another key", good, "", otherKey, ReasonUnauthenticated, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Unix(1_787_000_000, 0)
			s := testServer(t, &now)
			s.challenges.issue("MDEyMzQ1Njc4OTo7PD0+Pw==", digest, now)
			if tc.device != "" {
				s.opts.DeviceID = tc.device
			}
			if got := s.judgeSession([]byte(tc.body), tc.presenter, appKey, now, sessionProofDomain); got != tc.first {
				t.Fatalf("first presentation: %q, want %q", got, tc.first)
			}
			s.opts.DeviceID = "edge-01"
			want := ""
			if tc.usesUp {
				want = ReasonNonceReused
			}
			if got := s.judgeSession([]byte(good), digest, appKey, now, sessionProofDomain); got != want {
				t.Fatalf("the right proof afterwards: %q, want %q", got, want)
			}
		})
	}
}

// TestSessionShape refuses, as malformed, every body that is not exactly the
// contract's form, before any signature is checked.
func TestSessionShape(t *testing.T) {
	corpus := readAdmission(t)
	appKey, _ := base64.StdEncoding.DecodeString(corpus.PublicKeys["app"])
	spki, _ := base64.StdEncoding.DecodeString(corpus.Fixtures.AppSPKIB64)
	digest := sha256.Sum256(spki)
	good := string(sessionBody(t, corpus.Fixtures.SessionProof))
	now := time.Unix(1_787_000_000, 0)
	for name, body := range map[string]string{
		"empty":               "",
		"not an object":       "[]",
		"trailing data":       good + " {}",
		"duplicate member":    strings.Replace(good, `{"proof":`, `{"signature":"x","proof":`, 1),
		"extra outer member":  strings.Replace(good, `{"proof":`, `{"x":1,"proof":`, 1),
		"case variant":        strings.Replace(good, `"signature":"Ns`, `"Signature":"Ns`, 1),
		"v a string":          strings.Replace(good, `"v":1`, `"v":"1"`, 1),
		"v two":               strings.Replace(good, `"v":1`, `"v":2`, 1),
		"v a float":           strings.Replace(good, `"v":1`, `"v":1.0`, 1),
		"challenge unpadded":  strings.Replace(good, `Pw=="`, `Pw"`, 1),
		"challenge 15 bytes":  strings.Replace(good, `"MDEyMzQ1Njc4OTo7PD0+Pw=="`, `"MDEyMzQ1Njc4OTo7PD0+"`, 1),
		"digest upper hex":    strings.Replace(good, "sha256:0b73df8b", "sha256:0B73DF8B", 1),
		"signature short":     strings.Replace(good, `CQ=="`, `"`, 1),
		"site_id empty":       strings.Replace(good, `"site_id":"site-a"`, `"site_id":""`, 1),
		"site_id a number":    strings.Replace(good, `"site_id":"site-a"`, `"site_id":7`, 1),
		"invalid UTF-8":       strings.Replace(good, "site-a", "site-\xff", 1),
		"lone surrogate":      strings.Replace(good, "site-a", `site-\ud800`, 1),
		"proof not an object": `{"proof":"x","signature":"x"}`,
		"over the body bound": `{"proof":{"pad":"` + strings.Repeat("a", MaxSessionBody) + `"},"signature":"x"}`,
	} {
		t.Run(name, func(t *testing.T) {
			s := testServer(t, &now)
			s.challenges.issue("MDEyMzQ1Njc4OTo7PD0+Pw==", digest, now)
			if len(body) > MaxSessionBody {
				// The handler refuses an oversized body before parsing;
				// judgeSession is never reached. Its read is held below.
				return
			}
			if got := s.judgeSession([]byte(body), digest, appKey, now, sessionProofDomain); got != ReasonMalformed {
				t.Fatalf("got %q, want malformed", got)
			}
		})
	}
}
