// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package operatorsocket

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"
)

// ErrNotAnAnswer is an answer not of the contract's form for its request.
var ErrNotAnAnswer = errors.New("operatorsocket: not an answer the contract gives to this request")

var digestForm = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// codes is the contract's closed list of error codes.
var codes = map[string]bool{
	CodePayloadTooLarge: true, CodeInvalidArguments: true, CodeUnauthenticated: true, CodeStopping: true,
	CodeStoreUnavailable: true, CodeUnknownIncident: true, CodeInternalError: true,
}

// CheckAnswer reads answer, without its LF, as the answer to request, under
// the same strict member rule the server applies to requests: no member
// named twice at any level, names compared exactly, and every object's
// members closed. It returns whether the answer is a success, and a
// refusal's code; an answer not of the contract's form for that request is
// ErrNotAnAnswer. It checks form and correspondence with the request only:
// each member in its own form, a page no longer than its limit, a success
// naming the incident the request named, and an acknowledge success carrying
// an acknowledgement. It never checks an answer against the store or one
// member against another: what the store holds is the gateway's word,
// which no client can verify (gateway-operator-socket/v1 binds the server
// to it, and a client only to authenticating the server).
func CheckAnswer(request, answer []byte) (ok bool, code string, err error) {
	req, err := parseRequest(request)
	if err != nil {
		return false, "", ErrNotAnAnswer
	}
	top, err := canonicaljson.DecodeStrict(answer, nil)
	if err != nil || len(top) != 3 || !isInteger(top["schema_version"], 1) {
		return false, "", ErrNotAnAnswer
	}
	switch string(bytes.TrimSpace(top["ok"])) {
	case "false":
		refusal, err := object(top["error"], "code", "detail")
		if err != nil {
			return false, "", ErrNotAnAnswer
		}
		var detail string
		if decodeString(refusal["code"], &code) != nil || decodeString(refusal["detail"], &detail) != nil ||
			!codes[code] || (req.operation == opIncidents && code == CodeUnknownIncident) {
			return false, "", ErrNotAnAnswer
		}
		return false, code, nil
	case "true":
		if checkResult(req, top["result"]) != nil {
			return false, "", ErrNotAnAnswer
		}
		return true, "", nil
	}
	return false, "", ErrNotAnAnswer
}

func checkResult(req request, raw json.RawMessage) error {
	switch req.operation {
	case opIncidents:
		result, err := object(raw, "incidents", "next")
		if err != nil {
			return err
		}
		var items []json.RawMessage
		if err := array(result["incidents"], &items); err != nil || len(items) > IncidentsPageSize {
			return ErrNotAnAnswer
		}
		for _, item := range items {
			entry, err := entryOf(item)
			if err != nil {
				return err
			}
			// The page holds incidents whose keys come after the request's
			// after (gateway-operator-socket/v1 incidents).
			if req.after != nil && Compare(entry.Key, *req.after) <= 0 {
				return ErrNotAnAnswer
			}
		}
		if isNull(result["next"]) {
			return nil
		}
		// next is the key of the page's last incident, so after the
		// request's after.
		next, err := parseKey(result["next"])
		if err != nil || (req.after != nil && Compare(next, *req.after) <= 0) {
			return ErrNotAnAnswer
		}
		return nil
	case opIncidentMembers:
		result, err := object(raw, "incident", "members", "next")
		if err != nil {
			return err
		}
		entry, err := entryOf(result["incident"])
		if err != nil || entry.Key != req.incident {
			return ErrNotAnAnswer
		}
		var members []json.RawMessage
		if err := array(result["members"], &members); err != nil || len(members) > MembersPageSize {
			return ErrNotAnAnswer
		}
		for _, member := range members {
			var digest string
			if decodeString(member, &digest) != nil || !digestForm.MatchString(digest) {
				return ErrNotAnAnswer
			}
		}
		if isNull(result["next"]) {
			return nil
		}
		// next is the index after the page's last member, so after the
		// request's start.
		if next, err := natural(result["next"]); err != nil || next <= int64(req.start) {
			return ErrNotAnAnswer
		}
		return nil
	case opAcknowledge:
		result, err := object(raw, "incident")
		if err != nil {
			return err
		}
		entry, err := entryOf(result["incident"])
		if err != nil || entry.Key != req.incident || entry.Acknowledgement == nil {
			return ErrNotAnAnswer
		}
		return nil
	}
	return ErrNotAnAnswer
}

var entryMembers = []string{
	"device_id", "anchor_epoch_id", "artifact_type", "refusal_status", "reason",
	"count", "first_refused_at_ms", "last_refused_at_ms", "first_digest", "latest_digest", "acknowledgement",
}

// entryOf reads an incident entry: exactly its members, its key under the
// request's key rules, and the rest in their forms.
func entryOf(raw json.RawMessage) (Entry, error) {
	members, err := object(raw, entryMembers...)
	if err != nil {
		return Entry{}, err
	}
	keyMembers := make(map[string]json.RawMessage, 5)
	for _, name := range entryMembers[:5] {
		keyMembers[name] = members[name]
	}
	key, err := keyOf(keyMembers)
	if err != nil {
		return Entry{}, ErrNotAnAnswer
	}
	entry := Entry{Key: key}
	count, err1 := naturalInt(members["count"])
	first, err2 := natural(members["first_refused_at_ms"])
	last, err3 := natural(members["last_refused_at_ms"])
	// count is at least 1 (gateway-evidence-carriage/v1 site-health
	// incident table): a bound on the member itself.
	if errors.Join(err1, err2, err3) != nil || count < 1 ||
		decodeString(members["first_digest"], &entry.FirstDigest) != nil || !digestForm.MatchString(entry.FirstDigest) ||
		decodeString(members["latest_digest"], &entry.LatestDigest) != nil || !digestForm.MatchString(entry.LatestDigest) {
		return Entry{}, ErrNotAnAnswer
	}
	entry.Count, entry.FirstRefusedAtMS, entry.LastRefusedAtMS = count, first, last
	if isNull(members["acknowledgement"]) {
		return entry, nil
	}
	ack, err := object(members["acknowledgement"], "at_ms", "uid", "count")
	if err != nil {
		return Entry{}, err
	}
	at, err1 := natural(ack["at_ms"])
	uid, err2 := natural(ack["uid"])
	covered, err3 := naturalInt(ack["count"])
	// In this version uid is always 0 (gateway-operator-socket/v1 An
	// incident entry): a value the contract fixes, not one read from a store.
	if errors.Join(err1, err2, err3) != nil || uid != RootUID || covered < 1 {
		return Entry{}, ErrNotAnAnswer
	}
	entry.Acknowledgement = &Acknowledgement{AtMS: at, UID: RootUID, Count: covered}
	return entry, nil
}

// object decodes raw as an object with exactly the members named.
func object(raw json.RawMessage, names ...string) (map[string]json.RawMessage, error) {
	if len(bytes.TrimSpace(raw)) == 0 || bytes.TrimSpace(raw)[0] != '{' {
		return nil, ErrNotAnAnswer
	}
	members, err := canonicaljson.DecodeStrict(raw, nil)
	if err != nil || len(members) != len(names) {
		return nil, ErrNotAnAnswer
	}
	for _, name := range names {
		if _, ok := members[name]; !ok {
			return nil, ErrNotAnAnswer
		}
	}
	return members, nil
}

// array decodes raw as a JSON array, its elements as they arrived.
func array(raw json.RawMessage, out *[]json.RawMessage) error {
	if len(bytes.TrimSpace(raw)) == 0 || bytes.TrimSpace(raw)[0] != '[' {
		return ErrNotAnAnswer
	}
	return json.Unmarshal(raw, out)
}

// natural reads a count, a time or an index: an integer of the contract's
// form, not below zero.
func natural(raw json.RawMessage) (int64, error) {
	n, err := parseInteger(raw)
	if err != nil || n < 0 {
		return 0, ErrNotAnAnswer
	}
	return n, nil
}

// naturalInt is natural for a value held as an int.
func naturalInt(raw json.RawMessage) (int, error) {
	n, err := parseInt(raw)
	if err != nil || n < 0 {
		return 0, ErrNotAnAnswer
	}
	return n, nil
}

func isNull(raw json.RawMessage) bool { return string(bytes.TrimSpace(raw)) == "null" }

func isInteger(raw json.RawMessage, want int64) bool {
	n, err := parseInteger(raw)
	return err == nil && n == want
}
