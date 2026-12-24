// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package alertdelivery

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"
)

// The last hop, alert-delivery-transport/v2: the gateway POSTs one record's
// exact bytes to the report receiver and retires the record only on a
// response bound to that record's digest that says the receiver holds it.
// This file holds the hop's request and response rules, with no network and
// no state.
const (
	// ForwardPath is the request path, appended to the configured origin.
	ForwardPath = "/v1/runtime/alert-delivery-records"
	// ForwardContentType is the request body's media type.
	ForwardContentType = "application/octet-stream"
	// MaxForwardResponseBytes bounds the response body a gateway reads.
	MaxForwardResponseBytes = 4096

	forwardKeyIDSalt  = "ori.alert_delivery_forward_key_id.v1"
	forwardKeyIDInfo  = "alert_delivery_forward"
	forwardHMACDomain = "ori.alert_delivery_forward_request.v1"
	forwardAuthPrefix = "Ori-Alert-HMAC hmac-sha256:"
	maxSentAtMS       = 1<<53 - 1
)

// The request headers alert-delivery-transport/v2 *Client authentication*
// requires, beside Authorization.
const (
	HeaderForwardClient = "X-Ori-Alert-Client"
	HeaderForwardKeyID  = "X-Ori-Alert-Key-Id"
	HeaderForwardSentAt = "X-Ori-Alert-Sent-At-Ms"
	HeaderForwardNonce  = "X-Ori-Alert-Nonce"
	HeaderForwardDigest = "X-Ori-Alert-Record-Digest"
)

// ForwardKeyID derives the forwarding secret's identifier: "hkdf-sha256:" and
// the lowercase hex of 16 bytes of HKDF-SHA256 over the secret's UTF-8 bytes.
func ForwardKeyID(secret string) (string, error) {
	key, err := hkdf.Key(sha256.New, []byte(secret), []byte(forwardKeyIDSalt), forwardKeyIDInfo, 16)
	if err != nil {
		return "", fmt.Errorf("alertdelivery: derive forwarding key id: %w", err)
	}
	return "hkdf-sha256:" + hex.EncodeToString(key), nil
}

// RecordDigest is the digest a request and its response name: "sha256:" and
// the lowercase hex SHA-256 of the record's exact bytes.
func RecordDigest(record []byte) string {
	sum := sha256.Sum256(record)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ForwardRequest is one signed request's header values. Every member but the
// body is a header, and the body is the record's exact bytes.
type ForwardRequest struct {
	ClientID      string
	KeyID         string
	SentAtMS      int64
	Nonce         string
	RecordDigest  string
	Authorization string
}

// Headers returns the request's required headers, Content-Type among them.
func (r ForwardRequest) Headers() [][2]string {
	return [][2]string{
		{"Content-Type", ForwardContentType},
		{HeaderForwardClient, r.ClientID},
		{HeaderForwardKeyID, r.KeyID},
		{HeaderForwardSentAt, strconv.FormatInt(r.SentAtMS, 10)},
		{HeaderForwardNonce, r.Nonce},
		{HeaderForwardDigest, r.RecordDigest},
		{"Authorization", r.Authorization},
	}
}

// ForwardNonce returns 32 lowercase hex characters from 16 random bytes.
func ForwardNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("alertdelivery: forwarding nonce: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// ForwardHMACInput is the bytes a request's HMAC covers: the domain, one NUL
// byte, then the canonical JSON of the request's authenticated members.
func ForwardHMACInput(clientID, keyID string, sentAtMS int64, nonce, recordDigest string) ([]byte, error) {
	canonical, err := canonicaljson.Marshal(map[string]any{
		"client_id":     clientID,
		"key_id":        keyID,
		"method":        "POST",
		"nonce":         nonce,
		"path":          ForwardPath,
		"record_digest": recordDigest,
		"sent_at_ms":    json.Number(strconv.FormatInt(sentAtMS, 10)),
	})
	if err != nil {
		return nil, fmt.Errorf("alertdelivery: forwarding request input: %w", err)
	}
	input := make([]byte, 0, len(forwardHMACDomain)+1+len(canonical))
	input = append(input, forwardHMACDomain...)
	input = append(input, 0)
	return append(input, canonical...), nil
}

// SignForward builds the signed request for record under secret: the same
// bytes for every retry, under a fresh sentAtMS and nonce.
func SignForward(secret, clientID, keyID string, sentAtMS int64, nonce string, record []byte) (ForwardRequest, error) {
	if sentAtMS < 1 || sentAtMS > maxSentAtMS {
		return ForwardRequest{}, fmt.Errorf("alertdelivery: forwarding time %d is outside 1 to 2^53-1", sentAtMS)
	}
	if !nonceForm.MatchString(nonce) {
		return ForwardRequest{}, fmt.Errorf("alertdelivery: forwarding nonce is not 32 lowercase hex characters")
	}
	digest := RecordDigest(record)
	input, err := ForwardHMACInput(clientID, keyID, sentAtMS, nonce, digest)
	if err != nil {
		return ForwardRequest{}, err
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(input)
	return ForwardRequest{
		ClientID: clientID, KeyID: keyID, SentAtMS: sentAtMS, Nonce: nonce, RecordDigest: digest,
		Authorization: forwardAuthPrefix + hex.EncodeToString(mac.Sum(nil)),
	}, nil
}

// ForwardAction is what a gateway does with a record after a response.
type ForwardAction string

const (
	// ForwardRetire: the receiver holds the record; it leaves custody.
	ForwardRetire ForwardAction = "retire"
	// ForwardKeep: the record stays in custody and is sent again.
	ForwardKeep ForwardAction = "keep"
	// ForwardReject: the record moves from custody to the rejected store.
	ForwardReject ForwardAction = "reject"
)

// ForwardClass is why a response leads to its action, for back-off, the
// bounded hold and site health.
type ForwardClass string

const (
	// ClassHeld: an authenticated 200 stored, duplicate or superseded.
	ClassHeld ForwardClass = "held"
	// ClassHeldBack: 202 key_not_enrolled or 403 not_owned, the receiver's
	// state holding the record back, under the bounded hold.
	ClassHeldBack ForwardClass = "held_back"
	// ClassRetryLater: 202 unsupported_version: long back-off, no hold.
	ClassRetryLater ForwardClass = "retry_later"
	// ClassBackpressure: 429 or 503: after Retry-After, or back-off.
	ClassBackpressure ForwardClass = "backpressure"
	// ClassRefused: an authenticated 400 or 422 bound to the digest.
	ClassRefused ForwardClass = "refused"
	// ClassUnauthenticated: a 400 or 401 refused before the credential held,
	// or a 503 from a receiver that cannot complete checks 1 to 5; a 401 is a
	// credential fault, a 400 a malformed request.
	ClassUnauthenticated ForwardClass = "unauthenticated"
	// ClassUnparsable: not one JSON object of either form, or a reason its
	// row does not name.
	ClassUnparsable ForwardClass = "unparsable"
	// ClassAnotherDigest: an authenticated response naming another record.
	ClassAnotherDigest ForwardClass = "another_digest"
	// ClassUnpaired: an HTTP status the table pairs with no row of its
	// outcome.
	ClassUnpaired ForwardClass = "unpaired"
)

// ForwardVerdict is a classed response.
type ForwardVerdict struct {
	Action  ForwardAction
	Class   ForwardClass
	Status  int
	Outcome string
	Reason  string
}

var (
	nonceForm  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	digestForm = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// jsonString decodes raw into out only when raw is a JSON string: a null,
// which json.Unmarshal would leave out unchanged, is no string.
func jsonString(raw json.RawMessage, out *string) bool {
	return len(raw) > 0 && raw[0] == '"' && json.Unmarshal(raw, out) == nil
}

// forwardRows pairs each authenticated status with its outcome and the
// reasons that row names, under alert-delivery-transport/v2 *Response*.
var forwardRows = map[int]map[string]map[string]ForwardClass{
	200: {
		"stored":     {"": ClassHeld},
		"duplicate":  {"": ClassHeld},
		"superseded": {"lower_count": ClassHeld},
	},
	202: {"retry_later": {"key_not_enrolled": ClassHeldBack, "unsupported_version": ClassRetryLater}},
	400: {"refused": {"not_canonical": ClassRefused, "malformed": ClassRefused}},
	403: {"refused": {"not_owned": ClassHeldBack}},
	422: {"refused": {
		"key_revoked": ClassRefused, "signature_invalid": ClassRefused, "transition_refused": ClassRefused,
		"class_refused": ClassRefused, "detail_refused": ClassRefused,
	}},
	429: {"retry_later": {"": ClassBackpressure}},
	503: {"retry_later": {"": ClassBackpressure}},
}

var forwardOutcomes = map[string]bool{"stored": true, "duplicate": true, "superseded": true, "retry_later": true, "refused": true}

var forwardResponseShape = &canonicaljson.Shape{Members: []string{"v", "outcome", "reason", "record_digest"}}

// ClassifyForwardResponse classes a response to a request for requestDigest
// in the contract's order; the first that holds is the answer, and none of
// the first five retires anything. A body is judged as the JSON it parses
// to, never by its bytes.
func ClassifyForwardResponse(status int, body []byte, requestDigest string) ForwardVerdict {
	keep := func(class ForwardClass, outcome, reason string) ForwardVerdict {
		return ForwardVerdict{Action: ForwardKeep, Class: class, Status: status, Outcome: outcome, Reason: reason}
	}
	members, err := canonicaljson.DecodeStrict(bytes.TrimSpace(body), forwardResponseShape)
	if err != nil {
		return keep(ClassUnparsable, "", "")
	}
	// 1. Does not parse: one of the two forms, by its members, v, outcome
	// and record_digest's form. Each member is judged by its JSON type
	// first: v is the integer 1, and the others are strings, never null.
	var outcome, reason, digest string
	authenticated := len(members) == 4
	if len(members) != 3 && len(members) != 4 {
		return keep(ClassUnparsable, "", "")
	}
	for name, raw := range members {
		switch name {
		case "v":
			if string(raw) != "1" {
				return keep(ClassUnparsable, "", "")
			}
		case "outcome":
			if !jsonString(raw, &outcome) || !forwardOutcomes[outcome] {
				return keep(ClassUnparsable, "", "")
			}
		case "reason":
			if !jsonString(raw, &reason) {
				return keep(ClassUnparsable, "", "")
			}
		case "record_digest":
			if !jsonString(raw, &digest) || !digestForm.MatchString(digest) {
				return keep(ClassUnparsable, "", "")
			}
		default:
			return keep(ClassUnparsable, "", "")
		}
	}
	// Every member of its form is present: the authenticated form's four,
	// or the unauthenticated form's v, outcome and reason.
	_, hasV := members["v"]
	_, hasOutcome := members["outcome"]
	_, hasReason := members["reason"]
	_, hasDigest := members["record_digest"]
	if !hasV || !hasOutcome || !hasReason || authenticated != hasDigest {
		return keep(ClassUnparsable, "", "")
	}
	// The unauthenticated form is a refusal at checks 1 to 5: refused, with
	// an empty reason, under 400 or 401, or under 503 from a receiver that
	// cannot complete those checks.
	if !authenticated && (outcome != "refused" || reason != "" || (status != 400 && status != 401 && status != 503)) {
		return keep(ClassUnparsable, outcome, reason)
	}
	// 2. Unauthenticated.
	if !authenticated {
		return keep(ClassUnauthenticated, outcome, reason)
	}
	// 3. Another digest.
	if digest != requestDigest {
		return keep(ClassAnotherDigest, outcome, reason)
	}
	// 4. Unpaired.
	reasons, paired := forwardRows[status][outcome]
	if !paired {
		return keep(ClassUnpaired, outcome, reason)
	}
	// 5. Does not parse: a reason its row does not name.
	class, named := reasons[reason]
	if !named {
		return keep(ClassUnparsable, outcome, reason)
	}
	// 6. The row's action.
	verdict := ForwardVerdict{Action: ForwardKeep, Class: class, Status: status, Outcome: outcome, Reason: reason}
	switch class {
	case ClassHeld:
		verdict.Action = ForwardRetire
	case ClassRefused:
		verdict.Action = ForwardReject
	}
	return verdict
}
