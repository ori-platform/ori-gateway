// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanapp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"
)

// selfSigned returns a self-signed certificate DER for key.
func selfSigned(t testing.TB, public, private any) []byte {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lan"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func testIdentity(t testing.TB) Identity {
	t.Helper()
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	der := selfSigned(t, public, private)
	certificate, _ := x509.ParseCertificate(der)
	sum := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	return Identity{CertificateDER: der, Key: private, SPKISHA256: "sha256:" + hex.EncodeToString(sum[:])}
}

// newServer is New with a proposal source and a reply relay filled in where
// opts names none, as the gateway always supplies both.
func newServer(opts Options) (*Server, error) {
	if opts.Proposals == nil {
		opts.Proposals = &fakeProposals{}
	}
	if opts.Replies == nil {
		opts.Replies = &fakeReplies{}
	}
	return New(opts)
}

func TestNewRequiresAProposalSourceAndAReplyRelay(t *testing.T) {
	base := Options{ListenAddr: "127.0.0.1:0", SiteID: "site-a", DeviceID: "edge-01", Identity: testIdentity(t)}
	for name, opts := range map[string]Options{
		"neither":      base,
		"no relay":     {ListenAddr: base.ListenAddr, SiteID: base.SiteID, DeviceID: base.DeviceID, Identity: base.Identity, Proposals: &fakeProposals{}},
		"no proposals": {ListenAddr: base.ListenAddr, SiteID: base.SiteID, DeviceID: base.DeviceID, Identity: base.Identity, Replies: &fakeReplies{}},
	} {
		if _, err := New(opts); err == nil {
			t.Fatalf("%s: New built a server", name)
		}
	}
}

// running is a server listening on a loopback port.
type running struct {
	server *Server
	addr   string
	stop   func()
	decide func() // the stop decision alone, without joining the run
	pin    string
}

func startServer(t *testing.T, opts Options) running {
	t.Helper()
	if opts.SiteID == "" {
		opts.SiteID, opts.DeviceID = "site-a", "edge-01"
	}
	opts.ListenAddr = "127.0.0.1:0"
	if len(opts.Identity.CertificateDER) == 0 {
		opts.Identity = testIdentity(t)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	opts.Listen = func(string) (net.Listener, error) { return ln, nil }
	s, err := newServer(opts)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("Run: %v", err)
			}
		})
	}
	t.Cleanup(stop)
	return running{server: s, addr: ln.Addr().String(), stop: stop, decide: cancel, pin: opts.Identity.SPKISHA256}
}

// appClient is a LAN application: an Ed25519 key and its self-signed client
// certificate, pinning the gateway's SPKI as lan-app-api/v1 requires.
type appClient struct {
	key    ed25519.PrivateKey
	spki   []byte
	client *http.Client
}

func newApp(t *testing.T, r running, tweak func(*tls.Config)) appClient {
	t.Helper()
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	der := selfSigned(t, public, private)
	certificate, _ := x509.ParseCertificate(der)
	config := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}},
		InsecureSkipVerify: true, // the pin below is the verification
		VerifyConnection: func(cs tls.ConnectionState) error {
			sum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if "sha256:"+hex.EncodeToString(sum[:]) != r.pin {
				return errors.New("gateway pin mismatch")
			}
			return nil
		},
	}
	if tweak != nil {
		tweak(config)
	}
	return appClient{
		key: private, spki: certificate.RawSubjectPublicKeyInfo,
		client: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: config}},
	}
}

func (a appClient) digest() string {
	sum := sha256.Sum256(a.spki)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (a appClient) do(t *testing.T, r running, method, path string, body []byte) (int, http.Header, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, "https://"+r.addr+path, bytes.NewReader(body))
	resp, err := a.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("body %q: %v", raw, err)
		}
	}
	return resp.StatusCode, resp.Header, out
}

// prove signs a proposal-session proof for challenge.
func (a appClient) prove(t *testing.T, site, device, challenge string) []byte {
	t.Helper()
	return a.proveUnder(t, sessionProofDomain, site, device, challenge)
}

// proveUnder signs a local session proof for challenge under domain.
func (a appClient) proveUnder(t *testing.T, domain, site, device, challenge string) []byte {
	t.Helper()
	proof := map[string]any{"v": json.Number("1"), "site_id": site, "device_id": device, "challenge": challenge, "app_spki_sha256": a.digest()}
	canonical, err := canonicaljson.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(a.key, append([]byte(domain+"\x00"), canonical...))
	body, _ := json.Marshal(map[string]any{"proof": json.RawMessage(canonical), "signature": base64.StdEncoding.EncodeToString(signature)})
	return body
}

func TestProposalSessionOverTLS(t *testing.T) {
	r := startServer(t, Options{})
	app := newApp(t, r, nil)

	status, header, body := app.do(t, r, http.MethodGet, PathProposalChallenge, nil)
	if status != http.StatusOK || header.Get("Cache-Control") != "no-store" {
		t.Fatalf("challenge: %d %v", status, header)
	}
	if len(body) != 5 || body["v"] != 1.0 || body["site_id"] != "site-a" || body["device_id"] != "edge-01" || body["expires_in_ms"] != 30000.0 {
		t.Fatalf("challenge body: %v", body)
	}
	challenge := body["challenge"].(string)
	if _, ok := canonicalBase64(challenge, 16); !ok {
		t.Fatalf("challenge %q", challenge)
	}

	status, header, body = app.do(t, r, http.MethodPost, PathProposalSession, app.prove(t, "site-a", "edge-01", challenge))
	if status != http.StatusOK || header.Get("Cache-Control") != "no-store" || len(body) != 2 || body["expires_in_ms"] != 1800000.0 {
		t.Fatalf("session: %d %v", status, body)
	}
	if _, ok := canonicalBase64(body["session_id"].(string), 32); !ok {
		t.Fatalf("session_id %v", body["session_id"])
	}
	if r.server.sessions.live(time.Now()) != 1 {
		t.Fatal("no session stored")
	}

	// The same challenge again: used up.
	status, _, body = app.do(t, r, http.MethodPost, PathProposalSession, app.prove(t, "site-a", "edge-01", challenge))
	if status != http.StatusConflict || body["refusal"] != ReasonNonceReused || len(body) != 2 {
		t.Fatalf("replay: %d %v", status, body)
	}
}

// TestChallengeIsBoundToItsKey holds that a challenge issued under one client
// key does not open a session under another, and that the other key's
// presentation does not use it up for its owner.
func TestChallengeIsBoundToItsKey(t *testing.T) {
	r := startServer(t, Options{})
	owner, other := newApp(t, r, nil), newApp(t, r, nil)
	_, _, body := owner.do(t, r, http.MethodGet, PathProposalChallenge, nil)
	challenge := body["challenge"].(string)
	status, _, body := other.do(t, r, http.MethodPost, PathProposalSession, other.prove(t, "site-a", "edge-01", challenge))
	if status != http.StatusForbidden || body["refusal"] != ReasonBindingMismatch {
		t.Fatalf("other key: %d %v", status, body)
	}
	status, _, _ = owner.do(t, r, http.MethodPost, PathProposalSession, owner.prove(t, "site-a", "edge-01", challenge))
	if status != http.StatusOK {
		t.Fatalf("owner after another key's attempt: %d", status)
	}
}

func TestProposalSessionRefusalsOverTLS(t *testing.T) {
	r := startServer(t, Options{})
	app := newApp(t, r, nil)
	fresh := func() string {
		_, _, body := app.do(t, r, http.MethodGet, PathProposalChallenge, nil)
		return body["challenge"].(string)
	}
	// Spaced so the per-source challenge bound is not what is tested here.
	r.server.challengeL = newSourceLimiter(1000, 1000, 1000, 1000, time.Now)
	for _, tc := range []struct {
		name   string
		body   func() []byte
		status int
		reason string
	}{
		{"wrong site", func() []byte { return app.prove(t, "site-b", "edge-01", fresh()) }, http.StatusForbidden, ReasonBindingMismatch},
		{"wrong device", func() []byte { return app.prove(t, "site-a", "edge-02", fresh()) }, http.StatusForbidden, ReasonBindingMismatch},
		{"never issued, key holds another", func() []byte { fresh(); return app.prove(t, "site-a", "edge-01", "AAAAAAAAAAAAAAAAAAAAAA==") }, http.StatusForbidden, ReasonBindingMismatch},
		{"malformed", func() []byte { return []byte(`{"proof":{}}`) }, http.StatusBadRequest, ReasonMalformed},
		{"over the body bound", func() []byte { return bytes.Repeat([]byte(" "), MaxSessionBody+1) }, http.StatusBadRequest, ReasonMalformed},
		{"signed by another key", func() []byte {
			other := newApp(t, r, nil)
			body := other.prove(t, "site-a", "edge-01", fresh())
			return bytes.Replace(body, []byte(other.digest()), []byte(app.digest()), 1)
		}, http.StatusUnauthorized, ReasonUnauthenticated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, _, body := app.do(t, r, http.MethodPost, PathProposalSession, tc.body())
			if status != tc.status || body["refusal"] != tc.reason || len(body) != 2 || body["v"] != 1.0 {
				t.Fatalf("got %d %v", status, body)
			}
		})
	}
	if r.server.sessions.live(time.Now()) != 0 {
		t.Fatal("a refused presentation opened a session")
	}
}

func TestUnknownPathsAndMethods(t *testing.T) {
	r := startServer(t, Options{})
	app := newApp(t, r, nil)
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{http.MethodPost, PathProposalChallenge, http.StatusMethodNotAllowed},
		{http.MethodGet, PathProposalSession, http.StatusMethodNotAllowed},
		{http.MethodGet, PathProductSession, http.StatusMethodNotAllowed},
		{http.MethodGet, PathPair, http.StatusMethodNotAllowed},
		{http.MethodPost, PathPosture, http.StatusMethodNotAllowed},
		{http.MethodGet, PathPosture + "/", http.StatusNotFound},
		{http.MethodPost, PathProposals, http.StatusMethodNotAllowed},
		{http.MethodPost, PathNotices, http.StatusMethodNotAllowed},
		{http.MethodGet, "/lan/v1/proposals/AB12CD34/replies", http.StatusMethodNotAllowed},
		{http.MethodPost, "/lan/v1/proposals/AB12CD34/replies/x", http.StatusNotFound},
		{http.MethodPost, "/lan/v1/proposals/AB12CD34/reply", http.StatusNotFound},
		{http.MethodGet, "/health", http.StatusNotFound},
	} {
		status, header, _ := app.do(t, r, tc.method, tc.path, nil)
		if status != tc.status || header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s %s: %d", tc.method, tc.path, status)
		}
	}
}

// wire is one TLS connection of the app's on which requests are written
// exactly as given and each first response is read off the wire.
type wire struct {
	conn   *tls.Conn
	reader *bufio.Reader
}

func (a appClient) wire(t *testing.T, r running) wire {
	t.Helper()
	conn, err := tls.Dial("tcp", r.addr, a.client.Transport.(*http.Transport).TLSClientConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	return wire{conn: conn, reader: bufio.NewReader(conn)}
}

// send writes request as given and returns the response read off the wire,
// its body read whole.
func (w wire) send(t *testing.T, request string) (*http.Response, []byte) {
	t.Helper()
	if _, err := io.WriteString(w.conn, request); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(w.reader, nil)
	if err != nil {
		t.Fatalf("%q: %v", request, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, body
}

// TestNonCanonicalPathsAreBare404 holds that a request target is matched as
// sent: one the standard library's mux would clean and redirect, or a
// variant of a served path, is a bare 404 as the first response, and
// OPTIONS * is too.
func TestNonCanonicalPathsAreBare404(t *testing.T) {
	r := startServer(t, Options{})
	app := newApp(t, r, nil)
	w := app.wire(t, r)
	for _, target := range []string{
		"/lan//v1/proposal-challenge",
		"//lan/v1/proposal-challenge",
		"/lan/v1/./proposal-challenge",
		"/lan/v1/x/../proposal-challenge",
		"/lan/v1/proposal-challenge/",
		"/lan/v1/proposal%2Dchallenge",
		"/LAN/v1/proposal-challenge",
		"https://gateway/lan/v1/proposal-challenge",
		"*",
	} {
		method := http.MethodGet
		if target == "*" {
			method = http.MethodOptions
		}
		resp, body := w.send(t, method+" "+target+" HTTP/1.1\r\nHost: gateway\r\n\r\n")
		if resp.StatusCode != http.StatusNotFound || len(body) != 0 {
			t.Errorf("%s %s: %d with %d body bytes, want a bare 404", method, target, resp.StatusCode, len(body))
		}
	}
	// The served path, as sent, is still served.
	resp, _ := w.send(t, "GET "+PathProposalChallenge+"?x=1 HTTP/1.1\r\nHost: gateway\r\n\r\n")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the served path: %d", resp.StatusCode)
	}
}

// TestTheClassRefusesWhatItDoesNotAdmit holds the gateway.lan_app class: TLS
// 1.3 only, a client certificate required, and that certificate's key Ed25519.
func TestTheClassRefusesWhatItDoesNotAdmit(t *testing.T) {
	r := startServer(t, Options{})
	try := func(tweak func(*tls.Config)) error {
		app := newApp(t, r, tweak)
		resp, err := app.client.Get("https://" + r.addr + PathProposalChallenge)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := try(nil); err != nil {
		t.Fatalf("a conforming client: %v", err)
	}
	if err := try(func(c *tls.Config) { c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12 }); err == nil {
		t.Error("TLS 1.2 was admitted")
	}
	if err := try(func(c *tls.Config) { c.Certificates = nil }); err == nil {
		t.Error("a client without a certificate was admitted")
	}
	if err := try(func(c *tls.Config) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		c.Certificates = []tls.Certificate{{Certificate: [][]byte{selfSigned(t, &key.PublicKey, key)}, PrivateKey: key}}
	}); err == nil {
		t.Error("an ECDSA client certificate was admitted")
	}
	if err := try(func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP521} }); err == nil {
		t.Error("a group outside the table was admitted")
	}
}

func TestTheClassOffersTheTableGroupsInOrder(t *testing.T) {
	r := startServer(t, Options{})
	for _, tc := range []struct {
		offer []tls.CurveID
		want  tls.CurveID
	}{
		{[]tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}, tls.X25519MLKEM768},
		{[]tls.CurveID{tls.CurveP256, tls.X25519}, tls.X25519},
		{[]tls.CurveID{tls.CurveP256}, tls.CurveP256},
	} {
		var got tls.CurveID
		app := newApp(t, r, func(c *tls.Config) {
			c.CurvePreferences = tc.offer
			verify := c.VerifyConnection
			c.VerifyConnection = func(cs tls.ConnectionState) error { got = cs.CurveID; return verify(cs) }
		})
		resp, err := app.client.Get("https://" + r.addr + PathProposalChallenge)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if got != tc.want {
			t.Errorf("offer %v: negotiated %v, want %v", tc.offer, got, tc.want)
		}
	}
}

func TestChallengeBoundPerSource(t *testing.T) {
	r := startServer(t, Options{})
	app := newApp(t, r, nil)
	for i := range SourceChallengeBurst {
		if status, _, _ := app.do(t, r, http.MethodGet, PathProposalChallenge, nil); status != http.StatusOK {
			t.Fatalf("challenge %d: %d", i, status)
		}
	}
	if status, _, _ := app.do(t, r, http.MethodGet, PathProposalChallenge, nil); status != http.StatusTooManyRequests {
		t.Fatalf("over the bound: %d", status)
	}
	if len(r.server.challenges.order) != SourceChallengeBurst {
		t.Fatalf("a refused request kept a record: %d", len(r.server.challenges.order))
	}
}

// TestConnectionsAreBoundedBeforeTheHandshake refuses connections beyond the
// per-source bound at accept: they close without a handshake.
func TestConnectionsAreBoundedBeforeTheHandshake(t *testing.T) {
	r := startServer(t, Options{})
	var conns []net.Conn
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	refusedBefore := r.server.Counts().ConnectionsRefused
	for range SourceConnectionBurst + 2 {
		c, err := net.Dial("tcp", r.addr)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	deadline := time.Now().Add(2 * time.Second)
	for r.server.Counts().ConnectionsRefused-refusedBefore < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := r.server.Counts().ConnectionsRefused - refusedBefore; got != 2 {
		t.Fatalf("refused %d connections, want 2", got)
	}
}

func TestStopDecisionRefusesRequests(t *testing.T) {
	var refusing bool
	var mu sync.Mutex
	r := startServer(t, Options{Admit: func() (func(), bool) {
		mu.Lock()
		defer mu.Unlock()
		return func() {}, !refusing
	}})
	app := newApp(t, r, nil)
	if status, _, _ := app.do(t, r, http.MethodGet, PathProposalChallenge, nil); status != http.StatusOK {
		t.Fatal(status)
	}
	mu.Lock()
	refusing = true
	mu.Unlock()
	if status, _, _ := app.do(t, r, http.MethodGet, PathProposalChallenge, nil); status != http.StatusServiceUnavailable {
		t.Fatalf("after the stop decision: %d", status)
	}
}

func TestRunEndsWithItsContextAndFreesThePort(t *testing.T) {
	r := startServer(t, Options{})
	r.stop()
	if c, err := net.DialTimeout("tcp", r.addr, time.Second); err == nil {
		c.Close()
		t.Fatal("the listener is still open after Run returned")
	}
}

func TestSessionsAreBoundedAndExpire(t *testing.T) {
	now := time.Unix(1_787_000_000, 0)
	s := newSessions()
	var key [sha256.Size]byte
	for i := range MaxSessions {
		if !s.open([]byte{byte(i), byte(i >> 8)}, SessionProposal, "site-a", key, now) {
			t.Fatalf("session %d refused", i)
		}
	}
	if s.open([]byte("one more"), SessionProposal, "site-a", key, now) {
		t.Fatal("a session beyond the bound was opened")
	}
	if _, reason, _ := s.authenticate([]byte{0, 0}, key, now.Add(SessionLifetime-time.Millisecond)); reason != "" {
		t.Fatalf("a live session: %s", reason)
	}
	if _, reason, _ := s.authenticate([]byte{0, 0}, key, now.Add(SessionLifetime)); reason != ReasonSessionExpired {
		t.Fatalf("at its deadline: %q", reason)
	}
	var other [sha256.Size]byte
	other[0] = 1
	if _, reason, _ := s.authenticate([]byte{1, 0}, other, now); reason != ReasonUnauthenticated {
		t.Fatalf("another key: %q", reason)
	}
	if _, reason, _ := s.authenticate([]byte("never"), key, now); reason != ReasonSessionExpired {
		t.Fatalf("an unknown session: %q", reason)
	}
	if !s.open([]byte("after expiry"), SessionProposal, "site-a", key, now.Add(SessionLifetime)) {
		t.Fatal("expired sessions still hold the bound")
	}
}

func TestChallengeRecordsAreBounded(t *testing.T) {
	now := time.Unix(1_787_000_000, 0)
	c := newChallenges()
	var key [sha256.Size]byte
	for i := range MaxChallenges + 10 {
		c.issue(base64.StdEncoding.EncodeToString([]byte{byte(i), byte(i >> 8), byte(i >> 16)}), key, now)
	}
	if len(c.order) != MaxChallenges || len(c.byValue) != MaxChallenges || c.perKey[key] != MaxChallenges {
		t.Fatalf("held %d %d %d", len(c.order), len(c.byValue), c.perKey[key])
	}
	c.issue("late", key, now.Add(ChallengeRetention+time.Second))
	if len(c.order) != 1 {
		t.Fatalf("records past retention held: %d", len(c.order))
	}
}

func TestSourceLimiterHoldsBoundedSources(t *testing.T) {
	clock := time.Unix(0, 0)
	l := newSourceLimiter(1<<20, 1<<20, 1, 0.001, func() time.Time { return clock })
	for i := range MaxSources {
		if !l.allow(netipAddr(i)) {
			t.Fatalf("source %d", i)
		}
	}
	if l.allow(netipAddr(MaxSources)) {
		t.Fatal("a new source was admitted with every bucket spent")
	}
	if len(l.sources) != MaxSources {
		t.Fatalf("held %d sources", len(l.sources))
	}
	clock = clock.Add(time.Hour)
	if !l.allow(netipAddr(MaxSources)) {
		t.Fatal("full buckets were not forgotten")
	}
}

func netipAddr(i int) netip.Addr {
	return netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
}
