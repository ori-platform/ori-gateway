// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanapp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"

	"github.com/ori-platform/ori-gateway/internal/canonb64"
	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/lanpair"
	"github.com/ori-platform/ori-gateway/internal/runtimeclient"
	"github.com/ori-platform/ori-gateway/internal/site"
	"github.com/ori-platform/ori-gateway/internal/transportsec"
)

// The paths this version serves.
const (
	PathProposalChallenge = "/lan/v1/proposal-challenge"
	PathProposalSession   = "/lan/v1/proposal-session"
	PathProductSession    = "/lan/v1/product-session"
	PathSiteHealth        = "/lan/v1/site/health"
	PathPosture           = "/lan/v1/posture"
	PathReadings          = "/lan/v1/readings"
	PathProposals         = "/lan/v1/proposals"
	PathNotices           = "/lan/v1/notices"
)

// The local session proofs' signing domains: the endpoint that receives a
// proof selects its domain, and neither tries the other's (lan-app-api/v2
// *Opening*).
const (
	sessionProofDomain = "ori.lan.proposal-session.v1"
	productProofDomain = "ori.lan.product-session.v1"
)

// spkiDigestPattern is a SPKI digest as lan-app-api/v1 writes one.
var spkiDigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// ListenFunc opens the surface's listener at an address.
type ListenFunc = func(address string) (net.Listener, error)

// Options configure a Server.
type Options struct {
	// ListenAddr is lan_app.listen_addr.
	ListenAddr string
	// SiteID and DeviceID are lan_app.site_id and lan_app.device_id.
	SiteID   string
	DeviceID string
	// Identity is the server identity LoadIdentity returned.
	Identity Identity
	// Admit admits one request under the run's stop decision, returning its
	// release, or false once the run has decided to stop. Nil admits every
	// request.
	Admit func() (release func(), ok bool)
	// Now is the monotonic clock; nil is time.Now.
	Now func() time.Time
	// Random fills challenges and session identifiers; nil is crypto/rand.
	Random io.Reader
	// Listen opens the listener; nil is a TCP listen. Tests only.
	Listen ListenFunc
	// DeviceIDs is gateway.device_ids: the devices a readings query may
	// name.
	DeviceIDs []string
	// SiteHealth returns each configured device's site-health entry, or
	// false while the gateway cannot tell retained_critical from unknown;
	// nil reads false.
	SiteHealth func() ([]site.DeviceHealth, bool)
	// Posture returns every configured device's posture record view; nil, or
	// a view that lacks one, answers the posture read with a bare 503.
	Posture func() map[string]site.PostureRecord
	// Readings runs one sensor's sensor_history export, page by page; nil
	// fails every traversal.
	Readings func(ctx context.Context, req runtimeclient.SensorHistoryWindow, visit runtimeclient.PageVisitor) error
	// Proposals holds the runtime's proposal projections and runs the
	// disclosure exchange. Required.
	Proposals ProposalSource
	// Replies queues a reply's relay durably. Required.
	Replies ReplyRelay
	// GatewayID is lan_app.gateway_id, the identity a grant must name.
	GatewayID string
	// PairingGrantKey is lan_app.pairing_grant_key; nil verifies no grant,
	// so every well-formed pairing is refused signature_invalid.
	PairingGrantKey *config.LanAppAnchor
	// Clock is the gateway's qualified time; nil never qualifies, so every
	// pairing that reaches the clock is refused no_trusted_time.
	Clock TrustedClock
	// Notices is the app-notice store the notices read pages; nil answers
	// every notices read that reaches it with a bare 503.
	Notices NoticeStore
	// Pairing is the durable store of wrong codes, redemptions, each client
	// key's redemption and the latest stored site_binding answer, which
	// every revocation check reads; nil is an unavailable store, so pairing
	// and product-session reopening answer a bare 503 and every grant reads
	// revoked.
	Pairing *lanpair.Store
}

// Counts are the surface's refusal counters, for the gateway's own health.
type Counts struct {
	ConnectionsRefused uint64
	RequestsRefused    uint64
}

// Server serves the surface.
type Server struct {
	opts       Options
	now        func() time.Time
	random     io.Reader
	challenges *challenges
	sessions   *sessions
	challengeL *sourceLimiter
	pairL      *sourceLimiter
	readings   chan struct{}
	devices    map[string]bool
	// replyMu makes a reply's lookup, commit and record one step; proposalL
	// is held under it.
	replyMu   sync.Mutex
	proposalL *proposalLimiter
	connRef   atomic.Uint64
	reqRef    atomic.Uint64
	handler   http.Handler
}

// New returns a server under opts. It opens nothing until Run.
func New(opts Options) (*Server, error) {
	if opts.ListenAddr == "" || opts.SiteID == "" || opts.DeviceID == "" || len(opts.Identity.CertificateDER) == 0 {
		return nil, errors.New("lan_app: the server needs its listen address, site, device and identity")
	}
	if opts.Proposals == nil || opts.Replies == nil {
		return nil, errors.New("lan_app: the server needs its proposal source and reply relay")
	}
	s := &Server{
		opts: opts, now: opts.Now, random: opts.Random, challenges: newChallenges(), sessions: newSessions(),
		readings: make(chan struct{}, MaxReadingsInFlight), devices: make(map[string]bool, len(opts.DeviceIDs)),
		proposalL: newProposalLimiter(),
	}
	for _, deviceID := range opts.DeviceIDs {
		s.devices[deviceID] = true
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.random == nil {
		s.random = rand.Reader
	}
	s.challengeL = newSourceLimiter(SourceChallengeBurst*MaxSources, SourceChallengesPerSecond*MaxSources, SourceChallengeBurst, SourceChallengesPerSecond, s.now)
	s.pairL = newSourceLimiter(PairBurst, PairsPerSecond, SourcePairBurst, SourcePairsPerSecond, s.now)
	s.handler = s.admit(http.HandlerFunc(s.dispatch))
	return s, nil
}

// Counts returns the refusal counters.
func (s *Server) Counts() Counts {
	return Counts{ConnectionsRefused: s.connRef.Load(), RequestsRefused: s.reqRef.Load()}
}

// Handler is the surface's HTTP handler, for tests over a listener of their
// own.
func (s *Server) Handler() http.Handler { return s.handler }

// Run listens on ListenAddr under the gateway.lan_app class until ctx ends.
func (s *Server) Run(ctx context.Context) error {
	listen := s.opts.Listen
	if listen == nil {
		listen = func(address string) (net.Listener, error) {
			var lc net.ListenConfig
			return lc.Listen(ctx, "tcp", address)
		}
	}
	inner, err := listen(s.opts.ListenAddr)
	if err != nil {
		return errors.New("lan_app: the listener cannot be opened")
	}
	bounded := newBoundedListener(inner, s.now, func() { s.connRef.Add(1) })
	listener, err := transportsec.LanAppListener(bounded, s.opts.Identity.CertificateDER, s.opts.Identity.Key)
	if err != nil {
		inner.Close()
		return err
	}
	server := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: HandshakeTimeout,
		ReadTimeout:       RequestTimeout,
		WriteTimeout:      RequestTimeout,
		IdleTimeout:       IdleTimeout,
		MaxHeaderBytes:    MaxHeaderBytes,
		// OPTIONS * reaches dispatch, which answers a bare 404, instead of
		// the standard library's own answer.
		DisableGeneralOptionsHandler: true,
		// The standard library's log of a refused handshake can carry the
		// peer's address; nothing of the surface is logged through it.
		ErrorLog: discardLogger,
		// Requests run under the run's context, so the decision to stop
		// cancels a traversal in flight at once, and it is answered as a stop.
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	select {
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			server.Close()
		}
		<-done
		return nil
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return errors.New("lan_app: the listener stopped")
	}
}

// admit applies what every request is held to: the run's stop decision, a
// client certificate under the class, Cache-Control: no-store, and the closed
// surface's methods.
func (s *Server) admit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if s.opts.Admit != nil {
			release, ok := s.opts.Admit()
			if !ok {
				s.reqRef.Add(1)
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			defer release()
		}
		next.ServeHTTP(w, r)
	})
}

// peer returns the SHA-256 of the request's client SPKI, and the key.
func peer(r *http.Request) ([sha256.Size]byte, ed25519.PublicKey, bool) {
	spki, ok := transportsec.LanAppPeerSPKI(r)
	if !ok {
		return [sha256.Size]byte{}, nil, false
	}
	return sha256.Sum256(spki), ed25519.PublicKey(spki[len(spki)-ed25519.PublicKeySize:]), true
}

func (s *Server) randomBytes(n int) ([]byte, error) {
	out := make([]byte, n)
	_, err := io.ReadFull(s.random, out)
	return out, err
}

// dispatch routes a request by its request target's path exactly as sent.
// Nothing is cleaned, decoded or redirected first (http.ServeMux would
// redirect a path such as /lan//v1/proposal-challenge), so every other
// target, those of the closed surface this version does not serve and
// OPTIONS * included, is a bare 404.
func (s *Server) dispatch(w http.ResponseWriter, r *http.Request) {
	path, _, _ := strings.Cut(r.RequestURI, "?")
	switch path {
	case PathPair:
		s.pair(w, r)
	case PathProposalChallenge:
		s.proposalChallenge(w, r)
	case PathProposalSession:
		s.proposalSession(w, r)
	case PathProductSession:
		s.productSession(w, r)
	case PathSiteHealth:
		s.siteHealth(w, r)
	case PathPosture:
		s.posture(w, r)
	case PathReadings:
		s.readingsRead(w, r)
	case PathProposals:
		s.proposalsRead(w, r)
	case PathNotices:
		s.noticesRead(w, r)
	default:
		if id, ok := replyPathID(path); ok {
			s.proposalReply(w, r, id)
			return
		}
		s.reqRef.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}
}

// proposalChallenge serves GET /lan/v1/proposal-challenge: a one-use
// challenge bound to the client key, site and device.
func (s *Server) proposalChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.refuseMethod(w, http.MethodGet)
		return
	}
	digest, _, ok := peer(r)
	if !ok {
		s.refuse(w, ReasonUnauthenticated)
		return
	}
	source, ok := sourceOf(r.RemoteAddr)
	if !ok || !s.challengeL.allow(source) {
		s.refuseBound(w)
		return
	}
	raw, err := s.randomBytes(16)
	if err != nil {
		s.refuseUnavailable(w)
		return
	}
	value := base64.StdEncoding.EncodeToString(raw)
	if !s.challenges.issue(value, digest, s.now()) {
		s.refuseUnavailable(w)
		return
	}
	writeJSON(w, map[string]any{
		"v": 1, "site_id": s.opts.SiteID, "device_id": s.opts.DeviceID,
		"challenge": value, "expires_in_ms": ChallengeLifetime.Milliseconds(),
	})
}

// sessionProofMembers are the proof's members, exactly.
var sessionProofMembers = []string{"v", "site_id", "device_id", "challenge", "app_spki_sha256"}

// proposalSession serves POST /lan/v1/proposal-session under the contract's
// check order: shape, key proof, binding, live, unused.
func (s *Server) proposalSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.refuseMethod(w, http.MethodPost)
		return
	}
	digest, key, ok := peer(r)
	if !ok {
		s.refuse(w, ReasonUnauthenticated)
		return
	}
	body, ok := readBody(r, MaxSessionBody)
	if !ok {
		s.refuse(w, ReasonMalformed)
		return
	}
	now := s.now()
	if reason := s.judgeSession(body, digest, key, now, sessionProofDomain); reason != "" {
		s.refuse(w, reason)
		return
	}
	id, err := s.randomBytes(32)
	if err != nil {
		s.refuseUnavailable(w)
		return
	}
	if !s.sessions.open(id, SessionProposal, s.opts.SiteID, digest, now) {
		s.refuseBound(w)
		return
	}
	writeJSON(w, map[string]any{
		"session_id":    base64.StdEncoding.EncodeToString(id),
		"expires_in_ms": SessionLifetime.Milliseconds(),
	})
}

// judgeSession applies checks 1 to 5 of a local session's table in order to
// a body presented under the client key whose SPKI digest is digest, with the
// signature verified under domain, and returns the first refusal, or none.
// The checks are the same for a proposal and a product session.
func (s *Server) judgeSession(body []byte, digest [sha256.Size]byte, key ed25519.PublicKey, now time.Time, domain string) string {
	// The challenge is used up first, whenever the body names one that can
	// be read, so a presentation refused at any check, the shape and the key
	// proof included, still uses up the challenge issued to its key.
	var found presented
	if challenge, ok := namedChallenge(body); ok {
		found = s.challenges.use(challenge, digest, now)
	}
	proof, signature, ok := parseSessionBody(body)
	if !ok {
		return ReasonMalformed
	}
	// Check 2: the proof names this certificate's key and is signed by it.
	signedInput := append([]byte(domain+"\x00"), proof.canonical...)
	if proof.appSPKISHA256 != "sha256:"+hex.EncodeToString(digest[:]) || !ed25519.Verify(key, signedInput, signature) {
		return ReasonUnauthenticated
	}
	bindingOK := proof.siteID == s.opts.SiteID && proof.deviceID == s.opts.DeviceID
	return found.verdict(bindingOK, now)
}

// namedChallenge returns the challenge a body names, when it can be read
// with one meaning: the body and its proof obey gateway-api/v2's strict
// member rule, and the proof's challenge is a JSON string. The rest of the
// shape is not judged here.
func namedChallenge(body []byte) (string, bool) {
	outer, err := canonicaljson.DecodeStrict(body, &canonicaljson.Shape{Members: []string{"proof", "signature"}})
	if err != nil || outer["proof"] == nil {
		return "", false
	}
	proof, err := canonicaljson.DecodeStrict(outer["proof"], &canonicaljson.Shape{Members: sessionProofMembers})
	if err != nil || !isJSONString(proof["challenge"]) {
		return "", false
	}
	var challenge string
	if json.Unmarshal(proof["challenge"], &challenge) != nil {
		return "", false
	}
	return challenge, true
}

// sessionProof is a proof whose shape has passed.
type sessionProof struct {
	siteID, deviceID, challenge, appSPKISHA256 string
	canonical                                  []byte
}

// parseSessionBody applies check 1, session_shape: the body is exactly proof
// and signature; proof is exactly the five members in their forms, under
// gateway-api/v2's strict member rule; signature is canonical padded Base64
// of 64 bytes; challenge is canonical padded Base64 of 16 bytes.
func parseSessionBody(body []byte) (sessionProof, []byte, bool) {
	var out sessionProof
	outer, err := canonicaljson.DecodeStrict(body, &canonicaljson.Shape{Members: []string{"proof", "signature"}, Required: []string{"proof", "signature"}})
	if err != nil || len(outer) != 2 {
		return out, nil, false
	}
	var signatureText string
	if json.Unmarshal(outer["signature"], &signatureText) != nil || !isJSONString(outer["signature"]) {
		return out, nil, false
	}
	signature, ok := canonicalBase64(signatureText, ed25519.SignatureSize)
	if !ok {
		return out, nil, false
	}
	members, err := canonicaljson.DecodeStrict(outer["proof"], &canonicaljson.Shape{Members: sessionProofMembers, Required: sessionProofMembers})
	if err != nil || len(members) != len(sessionProofMembers) {
		return out, nil, false
	}
	if strings.TrimSpace(string(members["v"])) != "1" {
		return out, nil, false
	}
	fields := map[string]*string{"site_id": &out.siteID, "device_id": &out.deviceID, "challenge": &out.challenge, "app_spki_sha256": &out.appSPKISHA256}
	for name, dest := range fields {
		if !isJSONString(members[name]) || json.Unmarshal(members[name], dest) != nil || *dest == "" {
			return out, nil, false
		}
	}
	if _, ok := canonicalBase64(out.challenge, 16); !ok || !spkiDigestPattern.MatchString(out.appSPKISHA256) {
		return out, nil, false
	}
	canonical, err := canonicaljson.MarshalWire(outer["proof"])
	if err != nil {
		return out, nil, false
	}
	out.canonical = canonical
	return out, signature, true
}

func isJSONString(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) >= 2 && trimmed[0] == '"'
}

// canonicalBase64 decodes canonical padded RFC 4648 Base64 of exactly n bytes.
func canonicalBase64(text string, n int) ([]byte, bool) {
	raw, ok := canonb64.Std(text)
	if !ok || len(raw) != n {
		return nil, false
	}
	return raw, true
}

// readBody reads at most limit bytes of the body; a longer body fails.
func readBody(r *http.Request, limit int64) ([]byte, bool) {
	if r.ContentLength > limit {
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, false
	}
	return raw, true
}

func writeJSON(w http.ResponseWriter, body map[string]any) {
	raw, ok := encodeJSON(body)
	if !ok {
		// A fault of the gateway's own is a bare 503.
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	writeEncoded(w, raw)
}

// encodeJSON encodes an answer's body.
func encodeJSON(body map[string]any) ([]byte, bool) {
	raw, err := json.Marshal(body)
	return raw, err == nil
}

// writeEncoded writes an encoded answer with HTTP 200 and flushes it to the
// connection, reporting whether the whole answer was written without error.
func writeEncoded(w http.ResponseWriter, raw []byte) bool {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.WriteHeader(http.StatusOK)
	if n, err := w.Write(raw); err != nil || n != len(raw) {
		return false
	}
	return http.NewResponseController(w).Flush() == nil
}
