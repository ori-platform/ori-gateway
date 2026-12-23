// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package cloudhop is the gateway's sender for gateway-cloud-hop/v2: it sends
// the cloud receiver the site-health projection, each device's Tier C decision
// rows and each runtime's node-state record, and relays each runtime's record
// batches, under its own gateway_cloud_sync credential, with no custody. It shares no client, credential, store, queue, retry state or
// endpoint with the evidence courier or the alert-delivery forwarder, and
// carries no authority: nothing it sends or receives approves, refuses,
// delays or causes any action.
//
// This file holds the hop's request and response rules, with no network and
// no state.
package cloudhop

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"

	"github.com/ori-platform/ori-gateway/internal/canonb64"
)

// Kind is one of the hop's kinds, gateway-cloud-hop/v1 *Kinds*.
type Kind string

const (
	KindSiteHealth     Kind = "site_health"
	KindTierCDecisions Kind = "tier_c_decisions"
	KindNodeState      Kind = "node_state"
	// KindSiteBinding and KindTimeAssertion serve lan-app-api/v1 pairing,
	// and are sent only while lan_app is enabled.
	KindSiteBinding   Kind = "site_binding"
	KindTimeAssertion Kind = "time_assertion"
	// KindRecordRelay carries one runtime's relay batch as its exact bytes
	// (gateway-cloud-hop/v2 Record relay).
	KindRecordRelay Kind = "record_relay"
)

// Path is the kind's request path, appended to the configured origin.
func (k Kind) Path() string {
	switch k {
	case KindSiteHealth:
		return "/v1/gateway/site-health"
	case KindTierCDecisions:
		return "/v1/gateway/tier-c-decisions"
	case KindNodeState:
		return "/v1/gateway/node-state"
	case KindSiteBinding:
		return "/v1/gateway/site-binding"
	case KindTimeAssertion:
		return "/v1/gateway/time-assertion"
	case KindRecordRelay:
		return "/v1/gateway/record-relay"
	}
	return ""
}

// MaxResponse is the most of a response to kind the gateway reads.
func (k Kind) MaxResponse() int {
	if k == KindSiteBinding || k == KindRecordRelay {
		return MaxBindingResponseBytes
	}
	return MaxResponseBytes
}

const (
	// ContentType is the request body's media type.
	ContentType = "application/json"
	// MaxBodyBytes bounds a request body: an item whose body would exceed it
	// is not sent.
	MaxBodyBytes = 65536
	// MaxResponseBytes bounds the response body a gateway reads.
	MaxResponseBytes = 4096
	// MaxBindingResponseBytes bounds the response to site_binding and to
	// record_relay.
	MaxBindingResponseBytes = 32768
	// MaxRelayRecords bounds a relay batch's records, so a refused entry's
	// index is below it.
	MaxRelayRecords = 64
	// MaxRevocations bounds a site_binding answer's revocations.
	MaxRevocations = 256
	// MaxCustomerIDBytes bounds a revocation's customer_id.
	MaxCustomerIDBytes = 64
	// maxIssuedBeforeMS is the largest issued_before_ms.
	maxIssuedBeforeMS = 9007199254740991
	// MaxRetryAfter caps an honoured Retry-After.
	MaxRetryAfter = 3600 * time.Second

	keyIDSalt  = "ori.gateway_cloud_sync_key_id.v1"
	keyIDInfo  = "gateway_cloud_sync"
	hmacDomain = "ori.gateway_cloud_sync_request.v1"
	authPrefix = "Ori-Hop-HMAC hmac-sha256:"
	maxSentAt  = 1<<53 - 1
)

// The request headers gateway-cloud-hop/v1 *Client authentication* requires,
// beside Authorization.
const (
	HeaderClient = "X-Ori-Hop-Client"
	HeaderKeyID  = "X-Ori-Hop-Key-Id"
	HeaderSentAt = "X-Ori-Hop-Sent-At-Ms"
	HeaderNonce  = "X-Ori-Hop-Nonce"
	HeaderDigest = "X-Ori-Hop-Body-Digest"
)

var (
	nonceForm  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	digestForm = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// KeyID derives the secret's identifier: "hkdf-sha256:" and the lowercase hex
// of 16 bytes of HKDF-SHA256 over the secret's UTF-8 bytes.
func KeyID(secret string) (string, error) {
	key, err := hkdf.Key(sha256.New, []byte(secret), []byte(keyIDSalt), keyIDInfo, 16)
	if err != nil {
		return "", fmt.Errorf("cloudhop: derive key id: %w", err)
	}
	return "hkdf-sha256:" + hex.EncodeToString(key), nil
}

// BodyDigest is "sha256:" and the lowercase hex SHA-256 of the exact body.
func BodyDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ValidClientID reports whether id is in the X-Ori-Hop-Client form: 1 to 128
// characters, each from U+0020 to U+007E, the first and the last not U+0020.
func ValidClientID(id string) bool {
	if len(id) < 1 || len(id) > 128 || id[0] == ' ' || id[len(id)-1] == ' ' {
		return false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x20 || id[i] > 0x7e {
			return false
		}
	}
	return true
}

// Nonce returns 32 lowercase hex characters from 16 random bytes.
func Nonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("cloudhop: nonce: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// HMACInput is the bytes a request's HMAC covers: the domain, one NUL byte,
// then the canonical JSON of the request's authenticated members.
func HMACInput(clientID, keyID string, sentAtMS int64, nonce, path, bodyDigest string) ([]byte, error) {
	canonical, err := canonicaljson.Marshal(map[string]any{
		"body_digest": bodyDigest,
		"client_id":   clientID,
		"key_id":      keyID,
		"method":      http.MethodPost,
		"nonce":       nonce,
		"path":        path,
		"sent_at_ms":  json.Number(strconv.FormatInt(sentAtMS, 10)),
	})
	if err != nil {
		return nil, fmt.Errorf("cloudhop: request input: %w", err)
	}
	input := make([]byte, 0, len(hmacDomain)+1+len(canonical))
	input = append(input, hmacDomain...)
	input = append(input, 0)
	return append(input, canonical...), nil
}

// Request is one signed request's header values; the body is sent as given.
type Request struct {
	ClientID      string
	KeyID         string
	SentAtMS      int64
	Nonce         string
	BodyDigest    string
	Authorization string
}

// Headers returns the request's required headers, Content-Type among them.
func (r Request) Headers() [][2]string {
	return [][2]string{
		{"Content-Type", ContentType},
		{HeaderClient, r.ClientID},
		{HeaderKeyID, r.KeyID},
		{HeaderSentAt, strconv.FormatInt(r.SentAtMS, 10)},
		{HeaderNonce, r.Nonce},
		{HeaderDigest, r.BodyDigest},
		{"Authorization", r.Authorization},
	}
}

// Sign builds the signed request for body sent to path under secret. A retry
// carries the same body and digest under a fresh sentAtMS and nonce.
func Sign(secret, clientID, keyID string, sentAtMS int64, nonce, path string, body []byte) (Request, error) {
	if sentAtMS < 1 || sentAtMS > maxSentAt {
		return Request{}, fmt.Errorf("cloudhop: sending time %d is outside 1 to 2^53-1", sentAtMS)
	}
	if !nonceForm.MatchString(nonce) {
		return Request{}, errors.New("cloudhop: nonce is not 32 lowercase hex characters")
	}
	digest := BodyDigest(body)
	input, err := HMACInput(clientID, keyID, sentAtMS, nonce, path, digest)
	if err != nil {
		return Request{}, err
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(input)
	return Request{
		ClientID: clientID, KeyID: keyID, SentAtMS: sentAtMS, Nonce: nonce, BodyDigest: digest,
		Authorization: authPrefix + hex.EncodeToString(mac.Sum(nil)),
	}, nil
}

// Verdict is a classed response, gateway-cloud-hop/v1 *Response*.
type Verdict struct {
	// Stored is true only when every condition of the stored rule holds; for
	// time_assertion it is the class the contract names answered.
	Stored bool
	// RetryAfter is honoured when the response meets every condition of the
	// stored rule but its status is 429 or 503, its outcome retry_later, and
	// it carries exactly one Retry-After of ASCII digits; Delay is then that
	// many seconds, capped at MaxRetryAfter.
	RetryAfter bool
	Delay      time.Duration
	// Status is the HTTP status. Outcome and Reason are set only when the
	// body is of the authenticated form and both are strings a row of the
	// table names: the only strings from a response a log may carry.
	Status  int
	Outcome string
	Reason  string
	// Revocations and RevocationsComplete are a stored site_binding
	// answer's, under *Site binding*.
	Revocations         []Revocation
	RevocationsComplete bool
	// TimeAssertion is an answered time_assertion's document, its exact
	// bytes, not judged here.
	TimeAssertion []byte
	// Answer is a stored record_relay answer's exact bytes, the whole body,
	// carried to the runtime unchanged.
	Answer []byte
}

// Revocation is one entry of a site_binding answer: grants issued to
// CustomerID before IssuedBeforeMS, on the backend's clock, are revoked.
type Revocation struct {
	CustomerID     string
	IssuedBeforeMS int64
}

// tableRows are the authenticated form's (outcome, reason) pairs the table
// names.
var tableRows = map[string]map[string]bool{
	"stored":   {"": true},
	"answered": {"": true},
	"refused": {
		"malformed": true, "not_canonical": true, "not_owned": true, "key_not_enrolled": true,
		"key_revoked": true, "signature_invalid": true, "key_retired": true,
		"binding_conflict": true, "not_bound": true,
	},
	"retry_later": {"": true},
}

// baseMembers are the authenticated form's members; added are those a kind's
// 200 answer adds, and success its outcome there.
var (
	baseMembers = []string{"body_digest", "outcome", "reason", "v"}
	added       = map[Kind][]string{
		KindSiteBinding:   {"revocations", "revocations_complete"},
		KindTimeAssertion: {"time_assertion_b64"},
		KindRecordRelay:   {"acceptance_b64", "refused"},
	}
	revocationMembers = []string{"customer_id", "issued_before_ms"}
	refusalMembers    = []string{"index", "reason"}
	responseShapes    = map[Kind]*canonicaljson.Shape{
		KindSiteBinding:   {Members: append(append(append([]string(nil), baseMembers...), added[KindSiteBinding]...), revocationMembers...)},
		KindTimeAssertion: {Members: append(append([]string(nil), baseMembers...), added[KindTimeAssertion]...)},
		KindRecordRelay:   {Members: append(append(append([]string(nil), baseMembers...), added[KindRecordRelay]...), refusalMembers...)},
	}
	responseShape   = &canonicaljson.Shape{Members: baseMembers}
	revocationShape = &canonicaljson.Shape{Members: revocationMembers}
	refusalShape    = &canonicaljson.Shape{Members: refusalMembers}
	indexForm       = regexp.MustCompile(`^(0|[1-9][0-9]?)$`)
	// recordReasons are the reasons gateway-cloud-hop/v2 Verifying gives a
	// refused record.
	recordReasons = map[string]bool{
		"malformed": true, "unknown_kind": true, "not_owned": true, "key_not_enrolled": true,
		"key_revoked": true, "signature_invalid": true, "conflict": true,
	}
	issuedBeforeForm = regexp.MustCompile(`^[1-9][0-9]{0,15}$`)
)

func (k Kind) success() string {
	if k == KindTimeAssertion {
		return "answered"
	}
	return "stored"
}

// jsonString decodes raw into out only when raw is a JSON string: a null is
// no string.
func jsonString(raw json.RawMessage, out *string) bool {
	return len(raw) > 0 && raw[0] == '"' && json.Unmarshal(raw, out) == nil
}

// Classify classes a response to a request of kind whose body digest is
// requestDigest. body is at most kind.MaxResponse(); the caller treats a
// longer one as no response. Every response the stored rule does not admit
// is not_stored, and nothing else infers storage. A kind that adds members
// is stored only with exactly its own; every other answer to it is judged as
// for a kind that adds none.
func Classify(kind Kind, status int, header http.Header, body []byte, requestDigest string) Verdict {
	verdict := Verdict{Status: status}
	if len(body) > kind.MaxResponse() {
		return verdict
	}
	shape := responseShapes[kind]
	if shape == nil {
		shape = responseShape
	}
	// One JSON object: no member twice at any depth, no unpaired surrogate,
	// bounded nesting, only whitespace after it.
	members, err := canonicaljson.DecodeStrict(body, shape)
	if err != nil {
		return verdict
	}
	extra := added[kind]
	switch len(members) {
	case len(baseMembers):
		extra = nil
	case len(baseMembers) + len(extra):
	default:
		return verdict
	}
	for _, name := range append(append([]string(nil), baseMembers...), extra...) {
		if _, ok := members[name]; !ok {
			return verdict
		}
	}
	var outcome, reason, digest string
	if string(members["v"]) != "1" {
		return verdict
	}
	if !jsonString(members["outcome"], &outcome) || !jsonString(members["reason"], &reason) ||
		!jsonString(members["body_digest"], &digest) || !digestForm.MatchString(digest) {
		return verdict
	}
	if tableRows[outcome][reason] {
		verdict.Outcome, verdict.Reason = outcome, reason
	}
	if digest != requestDigest || reason != "" {
		return verdict
	}
	switch {
	case status == http.StatusOK && outcome == kind.success():
		if added[kind] == nil {
			verdict.Stored = true
		} else if extra != nil {
			verdict.Stored = addedMembers(kind, members, &verdict)
			if verdict.Stored && kind == KindRecordRelay {
				verdict.Answer = append([]byte(nil), body...)
			}
		}
	case extra == nil && (status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable) && outcome == "retry_later":
		if delay, ok := retryAfter(header); ok {
			verdict.RetryAfter, verdict.Delay = true, delay
		}
	}
	return verdict
}

// addedMembers judges the members kind adds, each in the form its section
// gives, and records them in verdict.
func addedMembers(kind Kind, members map[string]json.RawMessage, verdict *Verdict) bool {
	switch kind {
	case KindSiteBinding:
		revocations, ok := readRevocations(members["revocations"])
		if !ok {
			return false
		}
		switch string(members["revocations_complete"]) {
		case "true":
			verdict.RevocationsComplete = true
		case "false":
		default:
			return false
		}
		verdict.Revocations = revocations
		return true
	case KindTimeAssertion:
		var text string
		if !jsonString(members["time_assertion_b64"], &text) || text == "" {
			return false
		}
		document, ok := canonb64.Std(text)
		if !ok {
			return false
		}
		verdict.TimeAssertion = document
		return true
	case KindRecordRelay:
		var text string
		if !jsonString(members["acceptance_b64"], &text) {
			return false
		}
		if text != "" {
			if acceptance, ok := canonb64.Std(text); !ok || len(acceptance) == 0 {
				return false
			}
		}
		return relayRefusals(members["refused"])
	}
	return false
}

// relayRefusals judges a record_relay answer's refused: an array of objects
// with exactly index, a record's position from 0 below MaxRelayRecords
// written with no sign, fraction or exponent, and reason, a reason Verifying
// gives a record, in strictly ascending index. Which records the batch holds
// is the runtime's to judge: the gateway reads no record.
func relayRefusals(raw json.RawMessage) bool {
	if len(raw) == 0 || raw[0] != '[' {
		return false
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil || len(entries) > MaxRelayRecords {
		return false
	}
	last := -1
	for _, entry := range entries {
		members, err := canonicaljson.DecodeStrict(entry, refusalShape)
		if err != nil || len(members) != len(refusalMembers) {
			return false
		}
		number := string(members["index"])
		if !indexForm.MatchString(number) {
			return false
		}
		index, err := strconv.Atoi(number)
		if err != nil || index >= MaxRelayRecords || index <= last {
			return false
		}
		last = index
		var reason string
		if !jsonString(members["reason"], &reason) || !recordReasons[reason] {
			return false
		}
	}
	return true
}

// readRevocations reads a site_binding answer's revocations: an array of at
// most MaxRevocations objects with exactly customer_id, 1 to 64 bytes, and
// issued_before_ms, an integer from 1 to 9007199254740991 written with no
// fraction or exponent, sorted by customer_id by code point, none twice.
func readRevocations(raw json.RawMessage) ([]Revocation, bool) {
	if len(raw) == 0 || raw[0] != '[' {
		return nil, false
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil || len(entries) > MaxRevocations {
		return nil, false
	}
	out := make([]Revocation, 0, len(entries))
	for _, entry := range entries {
		members, err := canonicaljson.DecodeStrict(entry, revocationShape)
		if err != nil || len(members) != len(revocationMembers) {
			return nil, false
		}
		var r Revocation
		if !jsonString(members["customer_id"], &r.CustomerID) || r.CustomerID == "" || len(r.CustomerID) > MaxCustomerIDBytes {
			return nil, false
		}
		number := string(members["issued_before_ms"])
		if !issuedBeforeForm.MatchString(number) {
			return nil, false
		}
		n, err := strconv.ParseInt(number, 10, 64)
		if err != nil || n > maxIssuedBeforeMS {
			return nil, false
		}
		r.IssuedBeforeMS = n
		// UTF-8 byte order is code point order.
		if len(out) > 0 && out[len(out)-1].CustomerID >= r.CustomerID {
			return nil, false
		}
		out = append(out, r)
	}
	return out, true
}

// retryAfter reads exactly one Retry-After of one or more ASCII digits,
// judged after removing spaces and tabs at either end, capped at
// MaxRetryAfter.
func retryAfter(header http.Header) (time.Duration, bool) {
	values := header.Values("Retry-After")
	if len(values) != 1 {
		return 0, false
	}
	value := strings.Trim(values[0], " \t")
	if value == "" || strings.Trim(value, "0123456789") != "" {
		return 0, false
	}
	value = strings.TrimLeft(value, "0")
	if len(value) > 5 {
		// Beyond 99999 s, which is past the cap.
		return MaxRetryAfter, true
	}
	n := 0
	if value != "" {
		n, _ = strconv.Atoi(value)
	}
	return min(time.Duration(n)*time.Second, MaxRetryAfter), true
}
