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
// ErrNotAnAnswer. A success must report the incident the request named, and
// an acknowledge success an acknowledgement. Beyond each member's form it
// checks these consistency rules only: incidents in key order after the
// request's, with next only on a full page and equal to the last; a members
// page of exactly the length count and start give, its digests distinct
// within the page, first_digest at index 0 only and latest_digest at index
// count-1 only, with next present exactly when more remain and then equal to
// start plus the page's length; first_digest equal to latest_digest exactly
// when count is 1; last_refused_at_ms not below first_refused_at_ms; and an
// acknowledgement by uid 0 covering count.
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
		previous := req.after
		for _, item := range items {
			entry, err := entryOf(item)
			if err != nil || (previous != nil && Compare(entry.Key, *previous) <= 0) {
				return ErrNotAnAnswer
			}
			previous = &entry.Key
		}
		if isNull(result["next"]) {
			return nil
		}
		next, err := parseKey(result["next"])
		if err != nil || len(items) != IncidentsPageSize || next != *previous {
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
		if err := array(result["members"], &members); err != nil || len(members) != min(MembersPageSize, max(0, entry.Count-req.start)) {
			return ErrNotAnAnswer
		}
		// Members are the incident's distinct digests in archive order:
		// first_digest is at index 0 only, and latest_digest at index
		// count-1 only.
		seen := make(map[string]bool, len(members))
		for i, member := range members {
			var digest string
			if decodeString(member, &digest) != nil || !digestForm.MatchString(digest) || seen[digest] ||
				(digest == entry.FirstDigest) != (req.start+i == 0) ||
				(digest == entry.LatestDigest) != (req.start+i == entry.Count-1) {
				return ErrNotAnAnswer
			}
			seen[digest] = true
		}
		more := req.start+len(members) < entry.Count
		if isNull(result["next"]) != !more || (more && !isInteger(result["next"], int64(req.start+len(members)))) {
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
	count, err1 := parseInteger(members["count"])
	first, err2 := parseInteger(members["first_refused_at_ms"])
	last, err3 := parseInteger(members["last_refused_at_ms"])
	if errors.Join(err1, err2, err3) != nil || count < 1 || first < 0 || last < first ||
		decodeString(members["first_digest"], &entry.FirstDigest) != nil || !digestForm.MatchString(entry.FirstDigest) ||
		decodeString(members["latest_digest"], &entry.LatestDigest) != nil || !digestForm.MatchString(entry.LatestDigest) ||
		(entry.FirstDigest == entry.LatestDigest) != (count == 1) {
		return Entry{}, ErrNotAnAnswer
	}
	entry.Count, entry.FirstRefusedAtMS, entry.LastRefusedAtMS = int(count), first, last
	if isNull(members["acknowledgement"]) {
		return entry, nil
	}
	ack, err := object(members["acknowledgement"], "at_ms", "uid", "count")
	if err != nil {
		return Entry{}, err
	}
	at, err1 := parseInteger(ack["at_ms"])
	uid, err2 := parseInteger(ack["uid"])
	covered, err3 := parseInteger(ack["count"])
	if errors.Join(err1, err2, err3) != nil || at < 0 || uid != RootUID || covered < 1 || covered != count {
		return Entry{}, ErrNotAnAnswer
	}
	entry.Acknowledgement = &Acknowledgement{AtMS: at, UID: uint32(uid), Count: int(covered)}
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

func isNull(raw json.RawMessage) bool { return string(bytes.TrimSpace(raw)) == "null" }

func isInteger(raw json.RawMessage, want int64) bool {
	n, err := parseInteger(raw)
	return err == nil && n == want
}
