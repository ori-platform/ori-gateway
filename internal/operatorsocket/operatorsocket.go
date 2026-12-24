// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package operatorsocket serves ori-specs gateway-operator-socket/v2: the
// local socket through which root lists the gateway's evidence incidents and
// their members and acknowledges an incident.
//
// Server answers the bytes of one connection, given the peer's credentials,
// on every platform; listen_linux.go carries it over a Unix domain socket on
// Linux, the only platform the contract specifies. The incidents and their
// acknowledgements are the courier's outbound store's (Store): this package
// holds no state.
package operatorsocket

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"

	"github.com/ori-platform/ori-gateway/internal/evidence/refusal"
)

const (
	// MaxRequestBytes bounds a request, not counting its LF, and every answer.
	MaxRequestBytes = 16384
	// IncidentsPageSize and MembersPageSize are the contract's page sizes,
	// fixed so that the largest answer fits MaxRequestBytes.
	IncidentsPageSize = 4
	MembersPageSize   = 128
	// RootUID is the one caller admitted.
	RootUID = 0

	maxInteger = 1<<53 - 1
)

// The closed error codes.
const (
	CodePayloadTooLarge  = "payload_too_large"
	CodeInvalidArguments = "invalid_arguments"
	CodeUnauthenticated  = "unauthenticated"
	CodeStopping         = "stopping"
	CodeStoreUnavailable = "store_unavailable"
	CodeUnknownIncident  = "unknown_incident"
	CodeInternalError    = "internal_error"
)

// Key identifies an incident.
type Key struct {
	DeviceID      string `json:"device_id"`
	AnchorEpochID string `json:"anchor_epoch_id"`
	ArtifactType  string `json:"artifact_type"`
	RefusalStatus int    `json:"refusal_status"`
	Reason        string `json:"reason"`
}

// outboundTypes is gateway-operator-socket/v2's artifact_type domain: the
// closed outbound carriage vocabulary of gateway-evidence-carriage/v2.
var outboundTypes = map[string]bool{
	"anchor_registration": true, "firmware_anchor_registration": true,
	"delivery_envelope": true, "checkpoint": true,
}

// Compare orders keys as the contract orders incidents: by device_id, then
// anchor_epoch_id, then artifact_type, then refusal_status as a number, then
// reason, each string by its UTF-8 bytes.
func Compare(a, b Key) int {
	if c := strings.Compare(a.DeviceID, b.DeviceID); c != 0 {
		return c
	}
	if c := strings.Compare(a.AnchorEpochID, b.AnchorEpochID); c != 0 {
		return c
	}
	if c := strings.Compare(a.ArtifactType, b.ArtifactType); c != 0 {
		return c
	}
	switch {
	case a.RefusalStatus < b.RefusalStatus:
		return -1
	case a.RefusalStatus > b.RefusalStatus:
		return 1
	}
	return strings.Compare(a.Reason, b.Reason)
}

// Acknowledgement is a recorded acknowledgement: the gateway's clock when it
// was recorded, the peer's effective user ID, and the incident's count then.
type Acknowledgement struct {
	AtMS  int64  `json:"at_ms"`
	UID   uint32 `json:"uid"`
	Count int    `json:"count"`
}

// Entry is an incident as an answer reports it.
type Entry struct {
	Key
	Count            int              `json:"count"`
	FirstRefusedAtMS int64            `json:"first_refused_at_ms"`
	LastRefusedAtMS  int64            `json:"last_refused_at_ms"`
	FirstDigest      string           `json:"first_digest"`
	LatestDigest     string           `json:"latest_digest"`
	Acknowledgement  *Acknowledgement `json:"acknowledgement"`
}

// The store's refusals. Any other error from a store is internal_error.
var (
	// ErrStoreUnavailable: the store cannot be read, or an acknowledgement's
	// recording failed, recorded or not.
	ErrStoreUnavailable = errors.New("operatorsocket: store unavailable")
	// ErrUnknownIncident: the key names no incident.
	ErrUnknownIncident = errors.New("operatorsocket: unknown incident")
)

// Store is the courier's outbound store, as the socket reads and writes it.
// Each call reads what it reports under the store's own lock and returns
// with no lock held.
type Store interface {
	// Readable reports whether the store can be read.
	Readable() bool
	// Incidents returns up to limit incidents whose keys come after after
	// (every incident when after is nil), in key order, and whether an
	// incident after the last of them exists.
	Incidents(after *Key, limit int) ([]Entry, bool, error)
	// IncidentMembers returns the incident's entry, up to limit member
	// digests from index start in archive order, and whether it holds more.
	IncidentMembers(key Key, start, limit int) (Entry, []string, bool, error)
	// Acknowledge records an acknowledgement on an unacknowledged incident,
	// once it is durable, and returns the incident's entry; on an
	// acknowledged one it records nothing and returns the entry it holds.
	Acknowledge(key Key, uid uint32, atMS int64) (Entry, error)
}

// Peer is the connection's peer, as the kernel reports it.
type Peer struct {
	// Known is whether the peer's credentials could be read.
	Known bool
	// UID is the peer's effective user ID.
	UID uint32
}

// Server answers requests against a Store.
type Server struct {
	Store Store
	// Now is the gateway's clock.
	Now func() time.Time
	// Admit admits a request to the store, until release is called, unless
	// the gateway has decided to stop: then it admits nothing, and the
	// request is refused stopping. The gateway joins every admitted request
	// before it releases the outbound store, so no acknowledgement is admitted
	// after the decision or outlasts the store. Nil admits every request.
	Admit func() (release func(), admitted bool)
}

// Answer returns the answer, without its LF, to a request: the bytes before
// the first LF when terminated, or every byte received when not. A request
// over MaxRequestBytes is refused before any of it is parsed; one that is not
// terminated is refused invalid_arguments. The checks run in the contract's
// order of refusal: the bound, the request, the caller, the stop, the store,
// the key.
func (s *Server) Answer(request []byte, terminated bool, peer Peer) []byte {
	if len(request) > MaxRequestBytes {
		return refuse(CodePayloadTooLarge, "the request exceeds 16384 bytes")
	}
	if !terminated {
		return refuse(CodeInvalidArguments, "the connection ended before an LF")
	}
	req, err := parseRequest(request)
	if err != nil {
		return refuse(CodeInvalidArguments, err.Error())
	}
	if !peer.Known || peer.UID != RootUID {
		return refuse(CodeUnauthenticated, "only root is admitted")
	}
	if s.Admit != nil {
		release, admitted := s.Admit()
		if !admitted {
			return refuse(CodeStopping, "the gateway is stopping")
		}
		defer release()
	}
	if !s.Store.Readable() {
		return refuse(CodeStoreUnavailable, "the outbound store cannot be read")
	}
	var result any
	switch req.operation {
	case opIncidents:
		entries, more, err := s.Store.Incidents(req.after, IncidentsPageSize)
		if err != nil {
			return storeRefusal(err)
		}
		var next *Key
		if more && len(entries) > 0 {
			next = &entries[len(entries)-1].Key
		}
		result = struct {
			Incidents []Entry `json:"incidents"`
			Next      *Key    `json:"next"`
		}{nonNil(entries), next}
	case opIncidentMembers:
		entry, members, more, err := s.Store.IncidentMembers(req.incident, req.start, MembersPageSize)
		if err != nil {
			return storeRefusal(err)
		}
		var next *int
		if more {
			n := req.start + len(members)
			next = &n
		}
		result = struct {
			Incident Entry    `json:"incident"`
			Members  []string `json:"members"`
			Next     *int     `json:"next"`
		}{entry, nonNil(members), next}
	case opAcknowledge:
		entry, err := s.Store.Acknowledge(req.incident, peer.UID, s.Now().UnixMilli())
		if err != nil {
			return storeRefusal(err)
		}
		result = struct {
			Incident Entry `json:"incident"`
		}{entry}
	}
	answer, err := json.Marshal(struct {
		SchemaVersion int  `json:"schema_version"`
		OK            bool `json:"ok"`
		Result        any  `json:"result"`
	}{1, true, result})
	if err != nil || len(answer) > MaxRequestBytes {
		return refuse(CodeInternalError, "the answer cannot be encoded within the bound")
	}
	return answer
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func storeRefusal(err error) []byte {
	switch {
	case errors.Is(err, ErrUnknownIncident):
		return refuse(CodeUnknownIncident, "no incident has this key")
	case errors.Is(err, ErrStoreUnavailable):
		return refuse(CodeStoreUnavailable, "the outbound store is unavailable")
	}
	return refuse(CodeInternalError, "an unexpected fault")
}

func refuse(code, detail string) []byte {
	answer, _ := json.Marshal(struct {
		SchemaVersion int  `json:"schema_version"`
		OK            bool `json:"ok"`
		Error         struct {
			Code   string `json:"code"`
			Detail string `json:"detail"`
		} `json:"error"`
	}{SchemaVersion: 1, Error: struct {
		Code   string `json:"code"`
		Detail string `json:"detail"`
	}{code, detail}})
	return answer
}

const (
	opIncidents       = "incidents"
	opIncidentMembers = "incident_members"
	opAcknowledge     = "acknowledge"
)

// operationMembers are each operation's members besides operation, closed.
var operationMembers = map[string][]string{
	opIncidents:       {"after"},
	opIncidentMembers: {"incident", "start"},
	opAcknowledge:     {"incident"},
}

type request struct {
	operation string
	after     *Key
	incident  Key
	start     int
}

var errArguments = errors.New("the request is not one the contract accepts")

// parseRequest reads a request from its bytes alone. Every refusal is
// invalid_arguments: text that is not one JSON object or has no UTF-8 form,
// a member named twice at any level, an operation that is absent, not a
// string or unknown, and a member missing, not accepted or outside its form.
func parseRequest(raw []byte) (request, error) {
	members, err := canonicaljson.DecodeStrict(raw, nil)
	if err != nil {
		return request{}, errArguments
	}
	opRaw, ok := members["operation"]
	if !ok {
		return request{}, errArguments
	}
	var req request
	if err := decodeString(opRaw, &req.operation); err != nil {
		return request{}, errArguments
	}
	want, ok := operationMembers[req.operation]
	if !ok || len(members) != len(want)+1 {
		return request{}, errArguments
	}
	for _, name := range want {
		value, ok := members[name]
		if !ok {
			return request{}, errArguments
		}
		switch name {
		case "after":
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				continue
			}
			key, err := parseKey(value)
			if err != nil {
				return request{}, errArguments
			}
			req.after = &key
		case "incident":
			if req.incident, err = parseKey(value); err != nil {
				return request{}, errArguments
			}
		case "start":
			if start, err := parseInteger(value); err != nil || start < 0 {
				return request{}, errArguments
			}
			req.start = StartIndex(string(bytes.TrimSpace(value)))
		}
	}
	return req, nil
}

// CheckRequest refuses a request the server would refuse
// invalid_arguments, by the server's own grammar, so a client can send
// nothing it knows to be malformed.
func CheckRequest(raw []byte) error {
	_, err := parseRequest(raw)
	return err
}

var (
	integerForm = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)
	anchorForm  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// parseKey reads an incident key: exactly its five members, each in its
// form, naming a refusal that archives.
func parseKey(raw json.RawMessage) (Key, error) {
	members, err := canonicaljson.DecodeStrict(raw, nil)
	if err != nil || len(members) != 5 {
		return Key{}, errArguments
	}
	return keyOf(members)
}

// keyOf reads an incident key from exactly its five members.
func keyOf(members map[string]json.RawMessage) (Key, error) {
	var key Key
	var err error
	for name, value := range members {
		switch name {
		case "device_id":
			err = decodeString(value, &key.DeviceID)
			if err == nil && !validDeviceID(key.DeviceID) {
				err = errArguments
			}
		case "anchor_epoch_id":
			err = decodeString(value, &key.AnchorEpochID)
			if err == nil && key.AnchorEpochID != "" && !anchorForm.MatchString(key.AnchorEpochID) {
				err = errArguments
			}
		case "artifact_type":
			err = decodeString(value, &key.ArtifactType)
			if err == nil && !outboundTypes[key.ArtifactType] {
				err = errArguments
			}
		case "refusal_status":
			key.RefusalStatus, err = parseInt(value)
		case "reason":
			err = decodeString(value, &key.Reason)
		default:
			err = errArguments
		}
		if err != nil {
			return Key{}, errArguments
		}
	}
	if !refusal.Archives(key.RefusalStatus, key.Reason) {
		return Key{}, errArguments
	}
	return key, nil
}

// decodeString reads a JSON string. The request's Unicode was checked whole.
func decodeString(raw json.RawMessage, out *string) error {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '"' {
		return errArguments
	}
	return json.Unmarshal(raw, out)
}

// parseInteger reads a JSON integer, no fraction or exponent, of magnitude at
// most 2^53 - 1.
func parseInteger(raw json.RawMessage) (int64, error) {
	text := string(bytes.TrimSpace(raw))
	if !integerForm.MatchString(text) {
		return 0, errArguments
	}
	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil || n > maxInteger || n < -maxInteger {
		return 0, errArguments
	}
	return n, nil
}

// parseInt is parseInteger for a value held as an int, read as one: on a
// platform whose int is narrower than the contract's range, a value it cannot
// hold is refused, never wrapped.
func parseInt(raw json.RawMessage) (int, error) {
	text := string(bytes.TrimSpace(raw))
	if !integerForm.MatchString(text) {
		return 0, errArguments
	}
	n, err := strconv.Atoi(text)
	if err != nil || int64(n) > maxInteger || int64(n) < -maxInteger {
		return 0, errArguments
	}
	return n, nil
}

// StartIndex is a decimal start index already read as a non-negative
// integer, as an int. Every start at or past an incident's count reads an
// empty page, so one past what an int holds reads as the largest it does,
// never refused and never wrapped; it is read straight into an int, with no
// conversion.
func StartIndex(decimal string) int {
	n, err := strconv.Atoi(decimal)
	if err != nil {
		return math.MaxInt
	}
	return n
}

// validDeviceID holds the contract's device_id form: 1 to 128 Unicode scalar
// values, none a control character, a White_Space character, '/', '+' or '#'.
func validDeviceID(id string) bool {
	n := utf8.RuneCountInString(id)
	if n < 1 || n > 128 || !utf8.ValidString(id) {
		return false
	}
	for _, r := range id {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.White_Space, r) || r == '/' || r == '+' || r == '#' {
			return false
		}
	}
	return true
}

// ReadRequest reads one request from a connection: the bytes before the
// first LF, terminated, or, when the connection ends or r fails before any
// LF, every byte received, not terminated. It reads no further than one byte
// past MaxRequestBytes: a request longer than that is over the bound whether
// or not an LF follows, and Answer refuses it before parsing anything.
func ReadRequest(r io.Reader) ([]byte, bool) {
	buf := make([]byte, 0, 512)
	chunk := make([]byte, 4096)
	for len(buf) <= MaxRequestBytes {
		n, err := r.Read(chunk[:min(len(chunk), MaxRequestBytes+1-len(buf))])
		if i := bytes.IndexByte(chunk[:n], '\n'); i >= 0 {
			return append(buf, chunk[:i]...), true
		}
		buf = append(buf, chunk[:n]...)
		if err != nil {
			return buf, false
		}
	}
	return buf, false
}

// SocketName is the socket's file in gateway.state_directory, and
// MaxSocketPathBytes the longest path a Linux socket address holds.
const (
	SocketName         = "operator.sock"
	MaxSocketPathBytes = 107
)

var (
	// ErrUnavailable: the gateway binds no operator socket, and serves no
	// acknowledgement.
	ErrUnavailable = errors.New("operatorsocket: the operator socket is not served")
	// ErrUnverified: a client could not verify the server, and sent nothing.
	ErrUnverified = errors.New("operatorsocket: the gateway is unverified")
)

// ResolveUID returns the user ID a client is told the gateway runs as: a
// decimal number, or the name of a local account, resolved from the host's
// own account file passwd alone, never a network directory. A name passwd
// does not hold is an error, and the client sends nothing.
func ResolveUID(numberOrName, passwd string) (uint32, error) {
	if n, err := strconv.ParseUint(numberOrName, 10, 32); err == nil {
		return uint32(n), nil
	}
	if numberOrName == "" {
		return 0, fmt.Errorf("%w: no gateway account given", ErrUnverified)
	}
	raw, err := os.ReadFile(passwd)
	if err != nil {
		return 0, fmt.Errorf("%w: read %s: %w", ErrUnverified, passwd, err)
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) >= 3 && fields[0] == numberOrName {
			n, err := strconv.ParseUint(fields[2], 10, 32)
			if err != nil {
				return 0, fmt.Errorf("%w: account %q has no numeric uid", ErrUnverified, numberOrName)
			}
			return uint32(n), nil
		}
	}
	return 0, fmt.Errorf("%w: no local account %q", ErrUnverified, numberOrName)
}
