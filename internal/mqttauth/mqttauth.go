// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package mqttauth

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"
	"github.com/ori-platform/ori-gateway/internal/asynclog"
	"github.com/ori-platform/ori-gateway/internal/contracts"
)

const signaturePrefix = "hmac-sha256:"

const (
	// defaultMaxSkew is the skew the gateway receives under; it is fixed, as
	// gateway configuration offers no setting for it.
	defaultMaxSkew = 5 * time.Minute
	// defaultReplayTTL is a lower bound on retention from receipt; a key is
	// kept until its envelope is stale whatever it is (gateway-api/v3
	// Envelope Freshness and Replay).
	defaultReplayTTL = 5 * time.Minute
)

// Config controls HMAC verification for site-local runtime/gateway MQTT messages.
type Config struct {
	// Credentials hold every device's secret; each envelope is verified
	// under the secret of the device its topic names.
	Credentials *Credentials
	MaxSkew     time.Duration
	ReplayTTL   time.Duration
	Now         func() time.Time
	// MaxKeys bounds the keys held for each runtime device; zero is the
	// bound the gateway's own ingress rates derive (keyBound). Only tests
	// set it. A device at its bound drops its own key with the smallest
	// signing time, raising its own floor past it, rather than refusing a
	// new envelope.
	MaxKeys int
	// Logger receives the before_replay_floor warning; nil is slog.Default.
	Logger *slog.Logger
}

// Verifier validates signed MQTT envelopes and rejects short-window replays.
type Verifier struct {
	creds     *Credentials
	maxSkew   time.Duration
	replayTTL time.Duration
	maxKeys   int
	now       func() time.Time

	log *slog.Logger

	mu sync.Mutex
	// replay is the freshness and replay state of each runtime device, which
	// its mapped firmware devices' envelopes fall in too: one device's floor
	// and evictions never touch another's (gateway-api/v3 Envelope Freshness
	// and Replay). The gateway stores neither floors nor keys, so each run
	// starts every floor at its clock.
	replay map[string]*replayState
}

// NewVerifier builds a verifier with bounded in-memory replay protection.
func NewVerifier(cfg Config) (*Verifier, error) {
	if cfg.Credentials == nil {
		return nil, fmt.Errorf("mqtt auth verifier requires device credentials")
	}
	maxSkew := cfg.MaxSkew
	if maxSkew <= 0 {
		maxSkew = defaultMaxSkew
	}
	replayTTL := cfg.ReplayTTL
	if replayTTL <= 0 {
		replayTTL = defaultReplayTTL
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	logger := cfg.Logger
	if logger == nil {
		// A verifier runs on broker callbacks and request workers, so even
		// the default logger is written off their path: a log destination
		// that blocks never holds a message or a stop (GW-6).
		logger, _ = asynclog.New(slog.Default().Handler(), "mqtt auth log lines dropped behind a logger that blocked")
	}
	v := &Verifier{
		creds:     cfg.Credentials,
		maxSkew:   maxSkew,
		replayTTL: replayTTL,
		maxKeys:   max(cfg.MaxKeys, 0),
		now:       now,
		log:       logger,
		replay:    map[string]*replayState{},
	}
	start := now().UnixMilli()
	for _, device := range cfg.Credentials.Devices() {
		v.replay[device] = newReplayState(maxSkew.Milliseconds(), replayTTL.Milliseconds(), false, v.keyBound(device), start)
	}
	return v, nil
}

// Sign returns an HMAC envelope over value after removing any existing auth field.
func Sign(value any, messageType string, deviceID string, requestID string, signedAtMS int64, sharedSecret string) (contracts.HeartbeatAuth, error) {
	secret := strings.TrimSpace(sharedSecret)
	if secret == "" {
		return contracts.HeartbeatAuth{}, fmt.Errorf("mqtt auth shared secret must not be empty")
	}
	if signedAtMS <= 0 {
		return contracts.HeartbeatAuth{}, fmt.Errorf("signed_at_ms must be positive")
	}
	canonical, err := CanonicalJSONWithoutAuth(value)
	if err != nil {
		return contracts.HeartbeatAuth{}, err
	}
	return contracts.HeartbeatAuth{
		Scheme:     contracts.HeartbeatAuthScheme,
		SignedAtMS: signedAtMS,
		Signature:  signaturePrefix + computeSignature(secret, SigningInput(messageType, deviceID, requestID, signedAtMS, canonical)),
	}, nil
}

// VerifyJSON verifies a signed JSON payload and returns the unsigned payload map.
func (v *Verifier) VerifyJSON(payload []byte, messageType string, expectedDeviceID string, expectedRequestID string) (map[string]any, error) {
	return v.verifyJSON(payload, messageType, expectedDeviceID, "request_id", expectedRequestID, nil)
}

// VerifyJSONThenDecide verifies a signed JSON payload, then calls decide with
// the unsigned payload while holding the replay cache. The payload's replay
// key is recorded only when decide reports that the payload answered
// something the receiver holds (applied), so a message that answers nothing
// adds no state (gateway-api/v2 Payload Volume), while a replay of one that
// did is still refused. decide's error is returned either way. decide runs
// under the verifier's lock and must not call this verifier.
func (v *Verifier) VerifyJSONThenDecide(payload []byte, messageType string, expectedDeviceID string, expectedRequestID string, decide func(unsigned map[string]any) (applied bool, err error)) error {
	if decide == nil {
		return fmt.Errorf("mqtt auth decide must not be nil")
	}
	_, err := v.verifyJSON(payload, messageType, expectedDeviceID, "request_id", expectedRequestID, decide)
	return err
}

// VerifyJSONCorrelatedThenDecide is VerifyJSONThenDecide for a family whose
// correlation value, the request_id of its signing input and replay key, is
// carried in correlationMember rather than in request_id: gateway-api/v2's
// lan_proposal carries it in proposal_id. The payload's correlationMember
// must equal correlation.
func (v *Verifier) VerifyJSONCorrelatedThenDecide(payload []byte, messageType string, expectedDeviceID string, correlationMember string, correlation string, decide func(unsigned map[string]any) (applied bool, err error)) error {
	if decide == nil {
		return fmt.Errorf("mqtt auth decide must not be nil")
	}
	if correlationMember == "" || correlation == "" {
		return fmt.Errorf("mqtt auth correlation must not be empty")
	}
	_, err := v.verifyJSON(payload, messageType, expectedDeviceID, correlationMember, correlation, decide)
	return err
}

func (v *Verifier) verifyJSON(payload []byte, messageType string, expectedDeviceID string, correlationMember string, expectedRequestID string, decide func(map[string]any) (bool, error)) (map[string]any, error) {
	if v == nil {
		return nil, fmt.Errorf("mqtt auth verifier is nil")
	}
	if err := canonicaljson.ValidateWireUnicode(payload); err != nil {
		return nil, err
	}
	if err := refuseAmbiguousMembers(payload); err != nil {
		return nil, err
	}
	var envelope map[string]any
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	if err := dec.Decode(&envelope); err != nil {
		return nil, fmt.Errorf("decode mqtt auth payload: %w", err)
	}
	authValue, ok := envelope["auth"]
	if !ok {
		return nil, fmt.Errorf("missing auth envelope")
	}
	if err := refuseInexactAuthMembers(authValue); err != nil {
		return nil, err
	}
	authBytes, err := json.Marshal(authValue)
	if err != nil {
		return nil, fmt.Errorf("encode auth envelope: %w", err)
	}
	var auth contracts.HeartbeatAuth
	if err := json.Unmarshal(authBytes, &auth); err != nil {
		return nil, fmt.Errorf("decode auth envelope: %w", err)
	}
	if auth.Scheme != contracts.HeartbeatAuthScheme {
		return nil, fmt.Errorf("unsupported auth scheme %q", auth.Scheme)
	}
	if auth.SignedAtMS <= 0 {
		return nil, fmt.Errorf("signed_at_ms must be positive")
	}
	if !strings.HasPrefix(auth.Signature, signaturePrefix) {
		return nil, fmt.Errorf("signature must use %s prefix", signaturePrefix)
	}
	// The topic's device names the secret and the replay state; an envelope
	// on no device's topic, or on one the gateway holds no secret for, is
	// verified under nothing (gateway-api/v3 Device credentials).
	if expectedDeviceID == "" {
		return nil, fmt.Errorf("mqtt auth verification names no device")
	}
	secret, ok := v.creds.secretFor(expectedDeviceID, messageType)
	if !ok {
		return nil, fmt.Errorf("mqtt auth holds no secret for device %q", expectedDeviceID)
	}
	if err := validateExpectedFields(envelope, expectedDeviceID, correlationMember, expectedRequestID); err != nil {
		return nil, err
	}

	unsigned := cloneWithoutAuth(envelope)
	canonical, err := canonicaljson.Marshal(unsigned)
	if err != nil {
		return nil, fmt.Errorf("canonicalize mqtt auth payload: %w", err)
	}
	if !signatureMatches(secret, auth.Signature, messageType, expectedDeviceID, expectedRequestID, auth.SignedAtMS, canonical) {
		return nil, fmt.Errorf("mqtt auth signature mismatch")
	}
	if err := v.checkFreshAndRecord(messageType, expectedDeviceID, expectedRequestID, auth, unsigned, decide); err != nil {
		return nil, err
	}
	return unsigned, nil
}

// CanonicalJSONWithoutAuth returns deterministic JSON for value with auth removed.
func CanonicalJSONWithoutAuth(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var payload map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&payload); err != nil {
		return nil, err
	}
	delete(payload, "auth")
	return canonicaljson.Marshal(payload)
}

// SigningInput returns the newline-delimited runtime-compatible signing string.
func SigningInput(messageType string, deviceID string, requestID string, signedAtMS int64, canonicalPayload []byte) string {
	return strings.Join([]string{
		messageType,
		deviceID,
		requestID,
		fmt.Sprintf("%d", signedAtMS),
		string(canonicalPayload),
	}, "\n")
}

// signatureMatches reports whether signature is the device's, under its
// current or, while it holds one, its previous secret. No other device's
// secret is tried.
func signatureMatches(secret DeviceSecret, signature string, messageType string, deviceID string, requestID string, signedAtMS int64, canonical []byte) bool {
	want := signaturePrefix + computeSignature(secret.Current, SigningInput(messageType, deviceID, requestID, signedAtMS, canonical))
	if hmac.Equal([]byte(signature), []byte(want)) {
		return true
	}
	if secret.Previous == "" {
		return false
	}
	wantPrevious := signaturePrefix + computeSignature(secret.Previous, SigningInput(messageType, deviceID, requestID, signedAtMS, canonical))
	return hmac.Equal([]byte(signature), []byte(wantPrevious))
}

func computeSignature(secret string, signingInput string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(signingInput))
	return hex.EncodeToString(mac.Sum(nil))
}

func validateExpectedFields(payload map[string]any, expectedDeviceID string, correlationMember string, expectedRequestID string) error {
	if expectedDeviceID != "" {
		deviceID, ok := payload["device_id"].(string)
		if !ok || deviceID != expectedDeviceID {
			return fmt.Errorf("device_id %q does not match topic device_id %q", deviceID, expectedDeviceID)
		}
	}
	if expectedRequestID != "" {
		requestID, ok := payload[correlationMember].(string)
		if !ok || requestID != expectedRequestID {
			return fmt.Errorf("%s %q does not match expected %q", correlationMember, requestID, expectedRequestID)
		}
	}
	return nil
}

func cloneWithoutAuth(payload map[string]any) map[string]any {
	unsigned := make(map[string]any, len(payload))
	for key, value := range payload {
		if key == "auth" {
			continue
		}
		unsigned[key] = value
	}
	return unsigned
}

// ReplayEntries reports how many replay keys the verifier holds for every
// device, expired ones included until the next verification purges them.
func (v *Verifier) ReplayEntries() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	n := 0
	for _, state := range v.replay {
		n += len(state.keys)
	}
	return n
}

// ReplayState reports the keys held and the floor of the replay state device's
// envelopes fall in, and whether there is one.
func (v *Verifier) ReplayState(device string) (keys int, floorMS int64, ok bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	owner, ok := v.creds.stateOwner(device)
	if !ok {
		return 0, 0, false
	}
	state := v.replay[owner]
	return len(state.keys), state.floor, true
}

func replayKey(messageType string, deviceID string, requestID string, signedAtMS int64, signature string) string {
	parts := []string{messageType, deviceID, requestID, fmt.Sprintf("%d", signedAtMS), signature}
	var b strings.Builder
	for _, part := range parts {
		b.WriteString(fmt.Sprintf("%d:", len(part)))
		b.WriteString(part)
		b.WriteString(";")
	}
	return b.String()
}

// checkFreshAndRecord refuses a stale or replayed payload and records its
// replay key: always without decide, and with decide only when decide applied
// it. decide runs under the replay lock, so two copies of one payload cannot
// both be applied.
func (v *Verifier) checkFreshAndRecord(messageType string, deviceID string, requestID string, auth contracts.HeartbeatAuth, unsigned map[string]any, decide func(map[string]any) (bool, error)) error {
	key := replayKey(messageType, deviceID, requestID, auth.SignedAtMS, auth.Signature)
	// The warning is decided under the replay lock and logged once it is
	// released, so a logger that blocks never holds another verification.
	var warnFloor func()
	defer func() {
		if warnFloor != nil {
			warnFloor()
		}
	}()
	owner, ok := v.creds.owner(deviceID, messageType)
	if !ok {
		return fmt.Errorf("mqtt auth holds no secret for device %q", deviceID)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	state := v.replay[owner]
	t := v.now().UnixMilli()
	state.prune(t)
	if err := state.check(key, auth.SignedAtMS, t); err != nil {
		warnFloor = v.floorAheadWarning(state, err, t)
		return err
	}
	if decide == nil {
		state.record(key, auth.SignedAtMS, t)
		return nil
	}
	// The decision runs under the same lock, so checks 3 and 4 still hold
	// when the key is recorded: no drop or floor raise can come between.
	applied, err := decide(unsigned)
	if applied {
		if recheck := state.recheck(key, auth.SignedAtMS); recheck != nil {
			return recheck
		}
		state.record(key, auth.SignedAtMS, t)
	}
	return err
}

// floorAheadWarning decides, under the replay lock, the warning for a refusal
// below a floor that is ahead of the stale bound, the only local record of a
// restart, a clock step or an eviction that is refusing fresh envelopes. It
// returns nil when there is none, and otherwise the log call to make once the
// lock is released.
func (v *Verifier) floorAheadWarning(state *replayState, err error, t int64) func() {
	if !errors.Is(err, ErrBeforeReplayFloor) || state.floor <= t-state.skew {
		return nil
	}
	floor := state.floor
	return func() {
		v.log.Warn("mqtt auth refused an envelope below the replay floor, which is ahead of the clock's stale bound",
			"floor_ms", floor, "t_ms", t)
	}
}

// refuseAmbiguousMembers applies the Payload Member Rule's refusals that need
// no contract names: invalid Unicode, malformed JSON, nesting past 32, trailing
// data, a member named twice, two names in one object equal under the closed
// fold, and a payload that is not an object. The authenticator covers each
// member as written, while encoding/json keeps the last duplicate and matches
// a struct field without regard to case, so either would let a verified
// message be read as something its signer did not write. The broker applies
// the full rule, with each family's members, before any handler runs.
func refuseAmbiguousMembers(payload []byte) error {
	if err := contracts.AdmitPayloadWithMembers(nil, payload); err != nil {
		return fmt.Errorf("ambiguous mqtt auth payload: %w", err)
	}
	return nil
}

// authMembers are the auth envelope's member names, spelled exactly.
var authMembers = []string{"scheme", "signed_at_ms", "signature"}

// refuseInexactAuthMembers refuses an auth envelope member that differs from
// one of its names only in case: encoding/json would read it as that member.
func refuseInexactAuthMembers(authValue any) error {
	auth, ok := authValue.(map[string]any)
	if !ok {
		return fmt.Errorf("auth envelope must be an object")
	}
	for name := range auth {
		for _, member := range authMembers {
			if name != member && strings.EqualFold(name, member) {
				return fmt.Errorf("auth envelope member %q is misspelled by case", name)
			}
		}
	}
	return nil
}
