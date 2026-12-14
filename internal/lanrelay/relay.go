// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package lanrelay carries gateway-api/v2's LAN Tier C Reply Relay for the
// LAN application surface: it holds the runtime's authenticated proposal
// projections, runs the per-read disclosure exchange that decides which of
// them a presented key may see, and relays an application's reply through a
// durable outbox. It decides no eligibility and judges no reply: the runtime
// alone answers which proposals a key may see, and the gateway never caches
// that answer; a relayed reply is never an approval. Only the reply outbox is
// durable.
package lanrelay

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"slices"
	"sort"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/ori-platform/ori-gateway/internal/asynclog"
	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
)

// The contract's own numbers (gateway-api/v2 LAN Tier C Reply Relay,
// lan-app-api/v1 Session and HTTP surface).
const (
	// MaxListed is the most candidate proposal IDs one disclosure request
	// names; a read with more candidates discloses nothing.
	MaxListed = 100
	// MaxSummaryBytes bounds a projection's summary in UTF-8 bytes.
	MaxSummaryBytes = 256
	// DisclosureWait is the monotonic bound on one disclosure exchange, from
	// publishing its request; nothing received extends it.
	DisclosureWait = 2 * time.Second
	// EpochBytes is the length of the runtime's identity epoch.
	EpochBytes = 16
)

// The gateway's own bounds, fixed in the release: no setting, payload or
// peer changes one.
const (
	// MaxProposals is the most projections held for the device. An upsert
	// naming a new proposal beyond it is dropped and counted; reads already
	// disclose nothing while more than MaxListed are held.
	MaxProposals = 1024
	// MaxDisclosuresInFlight is the most disclosure exchanges outstanding at
	// once; one beyond it discloses nothing and is not queued.
	MaxDisclosuresInFlight = 4
	// DisclosureBurst and DisclosuresPerSecond bound the disclosure requests
	// the gateway publishes to the device.
	DisclosureBurst      = 10
	DisclosuresPerSecond = 2
)

// Disclose's outcomes that disclose nothing, each answered differently on
// the HTTP surface (lan-app-api/v1 Status and refusal body).
var (
	// ErrUnavailable is an exchange the runtime did not complete: no
	// verified matching response within DisclosureWait, or a publish that
	// failed.
	ErrUnavailable = errors.New("lanrelay: runtime disclosure unavailable")
	// ErrBound is a request over one of the gateway's own bounds, in flight
	// or rate; it is not queued and nothing is published.
	ErrBound = errors.New("lanrelay: over the gateway's disclosure bound")
	// ErrFault is a fault of the gateway's own, such as a signing clock that
	// is stopped or unavailable; nothing is published.
	ErrFault = errors.New("lanrelay: the gateway cannot sign a disclosure request")
)

var (
	proposalIDPattern = regexp.MustCompile(`^[A-Z0-9]{8}$`)
	digestPattern     = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// Proposal is one held projection: what the runtime authenticated, unchanged.
type Proposal struct {
	ProposalID              string
	CreatedAtMS             int64
	ExpiresAtMS             int64
	Summary                 string
	AuthoritySnapshotDigest string
}

// Decision is a verified disclosure answer: the allowed subset of the
// requested IDs, sorted, and the runtime's identity epoch, empty when none is
// allowed.
type Decision struct {
	Allowed       []string
	IdentityEpoch string
}

// PublishFunc publishes payload on topic.
type PublishFunc func(ctx context.Context, topic string, qos byte, retained bool, payload []byte) error

// Options configure a Relay. Every LAN envelope is authenticated: the relay
// needs the runtime-gateway secret and the shared signing clock.
type Options struct {
	SiteID   string
	DeviceID string
	// Secret signs and verifies; PreviousSecret only verifies.
	Secret         string
	PreviousSecret string
	Clock          *mqttauth.SigningClock
	Publish        PublishFunc
	// QoS is the LAN topics' QoS.
	QoS byte
	// Now is the clock: its wall reading judges a projection's expiry and
	// envelope freshness, its monotonic reading the disclosure bounds. Nil is
	// time.Now.
	Now func() time.Time
	// Random draws request IDs; nil is crypto/rand.
	Random io.Reader
	Logger *slog.Logger
	// Dropped counts a projection dropped over MaxProposals; nil counts
	// nothing.
	Dropped func(length int)
	// Outbox holds the replies to relay; nil queues none.
	Outbox *Outbox
}

// Relay holds the device's proposal projections and runs disclosure
// exchanges.
type Relay struct {
	opts     Options
	now      func() time.Time
	random   io.Reader
	verifier *mqttauth.Verifier
	log      *slog.Logger

	mu        sync.Mutex
	proposals map[string]Proposal
	pending   map[string]*pendingDisclosure
	tokens    float64
	refilled  time.Time
	inFlight  chan struct{}
	// wait is DisclosureWait; tests shorten it.
	wait time.Duration
	// retryFirst is ReplyRetryFirst; tests shorten it.
	retryFirst time.Duration
}

type pendingDisclosure struct {
	ids    []string
	digest string
	wait   context.Context
	ch     chan Decision
}

// New returns a relay under opts.
func New(opts Options) (*Relay, error) {
	if opts.SiteID == "" || opts.DeviceID == "" || opts.Secret == "" || opts.Clock == nil || opts.Publish == nil {
		return nil, errors.New("lanrelay: the relay needs its site, device, secret, signing clock and publisher")
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	random := opts.Random
	if random == nil {
		random = rand.Reader
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	// The relay logs from broker callbacks and request handlers, so its lines
	// are written off them.
	queued, _ := asynclog.New(logger.Handler(), "lan relay log lines dropped behind a logger that blocked")
	verifier, err := mqttauth.NewVerifier(mqttauth.Config{
		SharedSecret: opts.Secret, PreviousSharedSecret: opts.PreviousSecret, Now: now, Logger: queued,
	})
	if err != nil {
		return nil, fmt.Errorf("lanrelay: %w", err)
	}
	return &Relay{
		opts: opts, now: now, random: random, verifier: verifier, log: queued,
		proposals: make(map[string]Proposal), pending: make(map[string]*pendingDisclosure),
		tokens: DisclosureBurst, refilled: now(), inFlight: make(chan struct{}, MaxDisclosuresInFlight),
		wait: DisclosureWait, retryFirst: ReplyRetryFirst,
	}, nil
}

// HandleProposal judges one message on the device's proposal topic, already
// admitted under the Payload Member Rule. It is verified under its
// proposal_id before any authority-bearing member is read; an unverified,
// expired or mismatched projection, or one whose summary exceeds
// MaxSummaryBytes, changes nothing.
func (r *Relay) HandleProposal(topic string, payload []byte) {
	device, err := contracts.DeviceIDFromLanProposalTopic(topic)
	if err != nil || device != r.opts.DeviceID {
		return
	}
	proposalID, ok := correlation(payload, "proposal_id")
	if !ok {
		r.log.Warn("lan proposal projection dropped: no proposal_id to verify it under", "device_id", device)
		return
	}
	var outcome string
	err = r.verifier.VerifyJSONCorrelatedThenDecide(payload, contracts.LanProposalMessageType, device, "proposal_id", proposalID,
		func(unsigned map[string]any) (bool, error) {
			outcome = r.apply(unsigned, len(payload))
			return outcome == outcomeApplied, nil
		})
	switch {
	case err != nil:
		r.log.Warn("lan proposal projection not verified; dropped", "device_id", device)
	case outcome != outcomeApplied:
		r.log.Warn("lan proposal projection discarded", "device_id", device, "reason", outcome)
	}
}

const (
	outcomeApplied  = "applied"
	outcomeMismatch = "mismatched"
	outcomeExpired  = "expired"
	outcomeFull     = "held_limit"
	outcomeUnknown  = "unknown_proposal"
)

// apply applies a verified projection, under the verifier's lock.
func (r *Relay) apply(m map[string]any, length int) string {
	if !isOne(m["v"]) || m["message_type"] != contracts.LanProposalMessageType || m["site_id"] != r.opts.SiteID {
		return outcomeMismatch
	}
	id, _ := m["proposal_id"].(string)
	if !proposalIDPattern.MatchString(id) {
		return outcomeMismatch
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	switch m["operation"] {
	case "close":
		if _, held := r.proposals[id]; !held {
			return outcomeUnknown
		}
		delete(r.proposals, id)
		return outcomeApplied
	case "upsert":
	default:
		return outcomeMismatch
	}
	created, ok1 := integer(m["created_at_ms"])
	expires, ok2 := integer(m["expires_at_ms"])
	summary, ok3 := m["summary"].(string)
	digest, ok4 := m["authority_snapshot_digest"].(string)
	if !ok1 || !ok2 || !ok3 || !ok4 || created >= expires || !utf8.ValidString(summary) ||
		len(summary) > MaxSummaryBytes || !digestPattern.MatchString(digest) {
		return outcomeMismatch
	}
	if expires <= r.now().UnixMilli() {
		return outcomeExpired
	}
	if _, held := r.proposals[id]; !held {
		r.pruneLocked()
		if len(r.proposals) >= MaxProposals {
			if r.opts.Dropped != nil {
				r.opts.Dropped(length)
			}
			return outcomeFull
		}
	}
	r.proposals[id] = Proposal{ProposalID: id, CreatedAtMS: created, ExpiresAtMS: expires, Summary: summary, AuthoritySnapshotDigest: digest}
	return outcomeApplied
}

// Candidates returns the open projections, sorted by proposal_id: those not
// closed and not expired on the gateway's wall clock.
func (r *Relay) Candidates() []Proposal {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneLocked()
	out := make([]Proposal, 0, len(r.proposals))
	for _, p := range r.proposals {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ProposalID < out[j].ProposalID })
	return out
}

func (r *Relay) pruneLocked() {
	now := r.now().UnixMilli()
	for id, p := range r.proposals {
		if p.ExpiresAtMS <= now {
			delete(r.proposals, id)
		}
	}
}

// disclosureRequest is the request's payload, exactly its members.
type disclosureRequest struct {
	V             int                      `json:"v"`
	MessageType   string                   `json:"message_type"`
	DeviceID      string                   `json:"device_id"`
	SiteID        string                   `json:"site_id"`
	ProposalIDs   []string                 `json:"proposal_ids"`
	AppSPKISHA256 string                   `json:"app_spki_sha256"`
	RequestID     string                   `json:"request_id"`
	Auth          *contracts.HeartbeatAuth `json:"auth,omitempty"`
}

// Disclose asks the runtime which of ids the key whose SPKI digest is
// spkiDigest may see, in one bounded exchange, and returns its verified
// answer. ids are 1 to MaxListed sorted unique proposal IDs. Every other
// outcome discloses nothing: ErrBound over the gateway's own bounds,
// ErrFault for a fault of its own, ctx's error once ctx ends, and otherwise
// ErrUnavailable.
func (r *Relay) Disclose(ctx context.Context, spkiDigest string, ids []string) (Decision, error) {
	if len(ids) == 0 || len(ids) > MaxListed || !sortedUnique(ids) || !digestPattern.MatchString(spkiDigest) {
		return Decision{}, ErrUnavailable
	}
	for _, id := range ids {
		if !proposalIDPattern.MatchString(id) {
			return Decision{}, ErrUnavailable
		}
	}
	// The in-flight and rate bounds are judged first; a request over either
	// is not queued.
	select {
	case r.inFlight <- struct{}{}:
		defer func() { <-r.inFlight }()
	default:
		return Decision{}, ErrBound
	}
	if !r.takeToken() {
		return Decision{}, ErrBound
	}
	raw := make([]byte, 16)
	if _, err := io.ReadFull(r.random, raw); err != nil {
		return Decision{}, ErrFault
	}
	requestID := "disclosure-" + hex.EncodeToString(raw)
	req := disclosureRequest{
		V: 1, MessageType: contracts.LanDisclosureRequestMessageType, DeviceID: r.opts.DeviceID, SiteID: r.opts.SiteID,
		ProposalIDs: slices.Clone(ids), AppSPKISHA256: spkiDigest, RequestID: requestID,
	}
	signedAt, err := r.opts.Clock.Next()
	if err != nil {
		return Decision{}, ErrFault
	}
	auth, err := mqttauth.Sign(req, contracts.LanDisclosureRequestMessageType, req.DeviceID, requestID, signedAt, r.opts.Secret)
	if err != nil {
		return Decision{}, ErrFault
	}
	req.Auth = &auth
	payload, err := json.Marshal(req)
	if err != nil || len(payload) > contracts.PayloadMaxima[contracts.FamilyLanDisclosureRequest] {
		return Decision{}, ErrFault
	}
	topic, err := contracts.LanDisclosureRequestTopic(r.opts.DeviceID)
	if err != nil {
		return Decision{}, ErrFault
	}

	// The bound begins at the publish, which it includes.
	wait, cancel := context.WithTimeout(ctx, r.wait)
	defer cancel()
	ch := make(chan Decision, 1)
	r.mu.Lock()
	r.pending[requestID] = &pendingDisclosure{ids: req.ProposalIDs, digest: spkiDigest, wait: wait, ch: ch}
	r.mu.Unlock()
	defer r.release(requestID)

	if err := r.opts.Publish(wait, topic, r.opts.QoS, false, payload); err != nil {
		if decision, ok := r.settle(requestID, ch); ok {
			return decision, nil
		}
		return Decision{}, r.ended(ctx)
	}
	select {
	case decision := <-ch:
		return decision, nil
	case <-wait.Done():
		if decision, ok := r.settle(requestID, ch); ok {
			return decision, nil
		}
		r.log.Warn("lan disclosure request ended at its bound; nothing disclosed", "device_id", r.opts.DeviceID)
		return Decision{}, r.ended(ctx)
	}
}

// ended is the error of an exchange that disclosed nothing.
func (r *Relay) ended(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return ErrUnavailable
}

func (r *Relay) takeToken() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if elapsed := now.Sub(r.refilled); elapsed > 0 {
		r.tokens = min(float64(DisclosureBurst), r.tokens+elapsed.Seconds()*DisclosuresPerSecond)
		r.refilled = now
	}
	if r.tokens < 1 {
		return false
	}
	r.tokens--
	return true
}

func (r *Relay) release(requestID string) {
	r.mu.Lock()
	delete(r.pending, requestID)
	r.mu.Unlock()
}

// settle releases the request, then takes a decision handed over before
// that. deliver hands over only under r.mu while the request is pending, so
// none is handed over after settle released it, and none handed over is lost.
func (r *Relay) settle(requestID string, ch chan Decision) (Decision, bool) {
	r.release(requestID)
	select {
	case decision := <-ch:
		return decision, true
	default:
		return Decision{}, false
	}
}

// HandleDisclosureResponse judges one message on the device's disclosure
// response topic, already admitted under the Payload Member Rule. Only a
// verified response matching every echoed field of its pending request ends
// the exchange; anything else is dropped, and the request keeps waiting. A
// response with no pending request adds no state.
func (r *Relay) HandleDisclosureResponse(topic string, payload []byte) {
	device, requestID, ok := contracts.LanDisclosureResponseRouting(topic)
	if !ok || device != r.opts.DeviceID {
		return
	}
	r.mu.Lock()
	pending := r.pending[requestID]
	r.mu.Unlock()
	if pending == nil {
		return
	}
	matched := false
	err := r.verifier.VerifyJSONThenDecide(payload, contracts.LanDisclosureResponseMessageType, device, requestID,
		func(unsigned map[string]any) (bool, error) {
			decision, ok := r.match(unsigned, requestID, pending)
			if !ok {
				return false, nil
			}
			matched = true
			return r.deliver(requestID, pending, decision), nil
		})
	switch {
	case err != nil:
		r.log.Warn("lan disclosure response not verified; dropped", "device_id", device)
	case !matched:
		r.log.Warn("lan disclosure response does not match its request; dropped", "device_id", device)
	}
}

// disclosureResponseMembers are a response's members, exactly, auth removed.
var disclosureResponseMembers = []string{
	"allowed_proposal_ids", "app_spki_sha256", "device_id", "identity_epoch", "message_type",
	"proposal_ids", "request_id", "site_id", "v",
}

// match judges a verified response against its request: exactly its members,
// every echoed field equal, the allowed IDs a sorted unique subset of the
// requested ones, and the epoch present exactly when one is allowed.
func (r *Relay) match(m map[string]any, requestID string, p *pendingDisclosure) (Decision, bool) {
	if len(m) != len(disclosureResponseMembers) {
		return Decision{}, false
	}
	for _, name := range disclosureResponseMembers {
		if _, ok := m[name]; !ok {
			return Decision{}, false
		}
	}
	if !isOne(m["v"]) || m["message_type"] != contracts.LanDisclosureResponseMessageType ||
		m["device_id"] != r.opts.DeviceID || m["site_id"] != r.opts.SiteID ||
		m["request_id"] != requestID || m["app_spki_sha256"] != p.digest {
		return Decision{}, false
	}
	echoed, ok := stringList(m["proposal_ids"])
	if !ok || !slices.Equal(echoed, p.ids) {
		return Decision{}, false
	}
	allowed, ok := stringList(m["allowed_proposal_ids"])
	if !ok || !sortedUnique(allowed) {
		return Decision{}, false
	}
	for _, id := range allowed {
		if _, found := slices.BinarySearch(p.ids, id); !found {
			return Decision{}, false
		}
	}
	if len(allowed) == 0 {
		if m["identity_epoch"] != nil {
			return Decision{}, false
		}
		return Decision{Allowed: []string{}}, true
	}
	epoch, ok := m["identity_epoch"].(string)
	if !ok || !canonicalBase64(epoch, EpochBytes) {
		return Decision{}, false
	}
	return Decision{Allowed: allowed, IdentityEpoch: epoch}, true
}

// deliver hands decision to the pending request it answers, if that request
// is still pending and its wait has not ended, and reports whether it did.
// The handover ends the request's pending state under r.mu, so a second
// response, even one read after the first decision is taken, finds nothing
// pending and records no replay key.
func (r *Relay) deliver(requestID string, p *pendingDisclosure, decision Decision) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pending[requestID] != p || p.wait.Err() != nil {
		return false
	}
	if deadline, ok := p.wait.Deadline(); ok && !time.Now().Before(deadline) {
		return false
	}
	select {
	case p.ch <- decision:
		delete(r.pending, requestID)
		return true
	default:
		return false
	}
}

// correlation reads a payload's string member name, before verification,
// for the signing input only.
func correlation(payload []byte, name string) (string, bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(payload, &m) != nil {
		return "", false
	}
	var value string
	if raw, ok := m[name]; !ok || !bytes.HasPrefix(bytes.TrimSpace(raw), []byte(`"`)) || json.Unmarshal(raw, &value) != nil || value == "" {
		return "", false
	}
	return value, true
}

// isOne reports a JSON integer 1, written as 1.
func isOne(v any) bool {
	n, ok := v.(json.Number)
	return ok && n.String() == "1"
}

// integer reads a JSON integer written without fraction or exponent.
func integer(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	if err != nil || n.String() != fmt.Sprint(i) {
		return 0, false
	}
	return i, true
}

func stringList(v any) ([]string, bool) {
	items, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := item.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

func sortedUnique(ids []string) bool {
	for i := 1; i < len(ids); i++ {
		if ids[i-1] >= ids[i] {
			return false
		}
	}
	return true
}

func canonicalBase64(text string, n int) bool {
	raw, err := base64.StdEncoding.Strict().DecodeString(text)
	return err == nil && len(raw) == n && base64.StdEncoding.EncodeToString(raw) == text
}
