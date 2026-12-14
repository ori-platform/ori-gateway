// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"

	"github.com/ori-platform/ori-gateway/internal/broker"
	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
)

const lanTestSecret = "runtime-gateway-envelope-secret-for-the-lan-relay"

// lanTestApp is a LAN application's TLS client, its Ed25519 key in its
// self-signed certificate.
type lanTestApp struct {
	key    ed25519.PrivateKey
	digest string
	client *http.Client
	base   string
}

func newLanTestApp(t *testing.T, addr string) lanTestApp {
	t.Helper()
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "app"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	certificate, _ := x509.ParseCertificate(der)
	sum := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	return lanTestApp{
		key: private, digest: "sha256:" + hex.EncodeToString(sum[:]), base: "https://" + addr,
		client: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}},
			// The test trusts the listener it opened; pinning is the
			// surface's own tests' concern.
			InsecureSkipVerify: true, //nolint:gosec // test client
		}}},
	}
}

func (a lanTestApp) call(t *testing.T, method, path, bearer string, body []byte) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, a.base+path, bytes.NewReader(body))
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := a.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
	}
	return resp.StatusCode, out
}

// proposalSession opens a local proposal session and returns its bearer.
func (a lanTestApp) proposalSession(t *testing.T) string {
	t.Helper()
	_, challenge := a.call(t, http.MethodGet, "/lan/v1/proposal-challenge", "", nil)
	proof := map[string]any{"v": json.Number("1"), "site_id": "site-a", "device_id": "dev-01", "challenge": challenge["challenge"], "app_spki_sha256": a.digest}
	canonical, err := canonicaljson.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(a.key, append([]byte("ori.lan.proposal-session.v1\x00"), canonical...))
	body, _ := json.Marshal(map[string]any{"proof": json.RawMessage(canonical), "signature": base64.StdEncoding.EncodeToString(signature)})
	status, session := a.call(t, http.MethodPost, "/lan/v1/proposal-session", "", body)
	if status != http.StatusOK {
		t.Fatalf("proposal session: %d %v", status, session)
	}
	return session["session_id"].(string)
}

func lanSigned(t *testing.T, body map[string]any, messageType, correlation string) []byte {
	t.Helper()
	auth, err := mqttauth.Sign(body, messageType, "dev-01", correlation, time.Now().UnixMilli(), lanTestSecret)
	if err != nil {
		t.Fatal(err)
	}
	body["auth"] = auth
	raw, _ := json.Marshal(body)
	return raw
}

// TestLanProposalsEndToEnd holds the wiring of the proposal path through the
// gateway's run: a signed projection on the device's proposal topic is held;
// a proposals read publishes a signed disclosure request for the presented
// key; the runtime's signed answer on the response topic lists the proposal
// with its epoch; and with no answer the read discloses nothing.
func TestLanProposalsEndToEnd(t *testing.T) {
	t.Setenv("GATEWAY_ENVELOPE", lanTestSecret)
	cfg := validConfig()
	cfg.Gateway.DeviceIDs = []string{"dev-01"}
	cfg.Gateway.Auth = config.GatewayAuthConfig{Enabled: true, SharedSecretEnv: "GATEWAY_ENVELOPE"}
	certFile, keyFile := lanAppFiles(t)
	cfg.LanApp = lanAppConfig(certFile, keyFile)
	cfg.LanApp.DeviceID = "dev-01"
	fb := newFakeBroker()
	deps := baseDeps(t, cfg, fb, &fakeProvider{healthy: true}, newFakeHeartbeat())
	// Envelopes are signed on the real clock, and judged fresh against it.
	deps.now = time.Now
	listener := make(chan net.Listener, 1)
	deps.listenLanApp = func(string) (net.Listener, error) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err == nil {
			listener <- ln
		}
		return ln, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, "gateway.yaml", deps) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("runGateway returned %v", err)
		}
	}()
	var ln net.Listener
	select {
	case ln = <-listener:
	case <-time.After(eventBound):
		t.Fatal("the surface did not start")
	}
	var onProposal, onResponse broker.MessageHandler
	for deadline := time.Now().Add(eventBound); (onProposal == nil || onResponse == nil) && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		onProposal, onResponse = fb.handlerFor("ori/dev-01/lan/proposal"), fb.handlerFor("ori/dev-01/lan/disclosure/response/+")
	}
	if onProposal == nil || onResponse == nil {
		t.Fatal("the LAN topics were not subscribed")
	}
	if fb.subscribeQoSByTopic["ori/dev-01/lan/proposal"] != 1 || fb.subscribeQoSByTopic["ori/dev-01/lan/disclosure/response/+"] != 1 {
		t.Fatal("a LAN topic is not subscribed at QoS 1")
	}

	expires := time.Now().Add(time.Minute).UnixMilli()
	onProposal("ori/dev-01/lan/proposal", lanSigned(t, map[string]any{
		"v": 1, "message_type": "lan_proposal", "device_id": "dev-01", "site_id": "site-a", "proposal_id": "AB12CD34",
		"operation": "upsert", "created_at_ms": expires - 30_000, "expires_at_ms": expires, "summary": "Open protected circuit",
		"authority_snapshot_digest": "sha256:" + hex.EncodeToString(make([]byte, 32)),
	}, "lan_proposal", "AB12CD34"))

	app := newLanTestApp(t, ln.Addr().String())
	bearer := app.proposalSession(t)

	// The runtime: answer each disclosure request the gateway publishes,
	// verifying it first. Its verifier's replay floor is its creation.
	verifier, err := mqttauth.NewVerifier(mqttauth.Config{SharedSecret: lanTestSecret})
	if err != nil {
		t.Fatal(err)
	}
	answering := make(chan bool, 1)
	answering <- true
	stopRuntime := make(chan struct{})
	defer close(stopRuntime)
	go func() {
		seen := 0
		for {
			select {
			case <-stopRuntime:
				return
			case <-time.After(5 * time.Millisecond):
			}
			fb.mu.Lock()
			published := append([]publishedMessage(nil), fb.published...)
			fb.mu.Unlock()
			for _, msg := range published[seen:] {
				if msg.topic != "ori/dev-01/lan/disclosure/request" {
					continue
				}
				var req map[string]any
				_ = json.Unmarshal(msg.payload, &req)
				id, _ := req["request_id"].(string)
				if _, err := verifier.VerifyJSON(msg.payload, "lan_disclosure_request", "dev-01", id); err != nil || msg.qos != 1 || msg.retain {
					t.Errorf("the disclosure request does not verify: %v (qos %d, retained %v)", err, msg.qos, msg.retain)
				}
				if req["app_spki_sha256"] != app.digest {
					t.Errorf("the request names %v, want the presented key", req["app_spki_sha256"])
				}
				select {
				case <-answering:
					answering <- true
				default:
					continue
				}
				onResponse("ori/dev-01/lan/disclosure/response/"+id, lanSigned(t, map[string]any{
					"v": 1, "message_type": "lan_disclosure_response", "device_id": "dev-01", "site_id": "site-a",
					"proposal_ids": req["proposal_ids"], "app_spki_sha256": req["app_spki_sha256"], "request_id": id,
					"allowed_proposal_ids": []string{"AB12CD34"}, "identity_epoch": "AAECAwQFBgcICQoLDA0ODw==",
				}, "lan_disclosure_response", id))
			}
			seen = len(published)
		}
	}()

	status, body := app.call(t, http.MethodGet, "/lan/v1/proposals", bearer, nil)
	proposals, _ := body["proposals"].([]any)
	if status != http.StatusOK || len(proposals) != 1 {
		t.Fatalf("proposals: %d %v", status, body)
	}
	listed := proposals[0].(map[string]any)
	if listed["proposal_id"] != "AB12CD34" || listed["identity_epoch"] != "AAECAwQFBgcICQoLDA0ODw==" || listed["summary"] != "Open protected circuit" {
		t.Fatalf("listed %v", listed)
	}

	// With no runtime answer, the read discloses nothing.
	<-answering
	status, body = app.call(t, http.MethodGet, "/lan/v1/proposals", bearer, nil)
	if status != http.StatusServiceUnavailable || body["refusal"] != "runtime_disclosure_unavailable" {
		t.Fatalf("an unanswered read: %d %v", status, body)
	}
}

// TestLanProposalsWithoutAuthSubscribeNothing holds that with gateway.auth
// off no LAN topic is subscribed, and the read discloses nothing.
func TestLanProposalsWithoutAuthSubscribeNothing(t *testing.T) {
	cfg := validConfig()
	certFile, keyFile := lanAppFiles(t)
	cfg.LanApp = lanAppConfig(certFile, keyFile)
	cfg.LanApp.DeviceID = "dev-01"
	// Tier C enrichment subscribes after the LAN topics would be, so its
	// subscription marks the whole set made.
	cfg.Reporting = config.ReportingConfig{
		Provider:        config.ReportingProviderGemini,
		Gemini:          config.ReportingGeminiConfig{APIKeyEnv: "GEMINI_API_KEY", Model: "gemini-2.5-flash"},
		TierCEnrichment: config.TierCEnrichmentConfig{Enabled: true},
	}
	fb := newFakeBroker()
	deps := baseDeps(t, cfg, fb, &fakeProvider{healthy: true}, newFakeHeartbeat())
	// Envelopes are signed on the real clock, and judged fresh against it.
	deps.now = time.Now
	listener := make(chan net.Listener, 1)
	deps.listenLanApp = func(string) (net.Listener, error) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err == nil {
			listener <- ln
		}
		return ln, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, "gateway.yaml", deps) }()
	defer func() { cancel(); <-done }()
	var ln net.Listener
	select {
	case ln = <-listener:
	case <-time.After(eventBound):
		t.Fatal("the surface did not start")
	}
	for deadline := time.Now().Add(eventBound); fb.handlerFor("ori/dev-01/tier_c/enrichment/request") == nil; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the subscriptions were not all made")
		}
	}
	app := newLanTestApp(t, ln.Addr().String())
	status, body := app.call(t, http.MethodGet, "/lan/v1/proposals", app.proposalSession(t), nil)
	if status != http.StatusServiceUnavailable || body["refusal"] != "runtime_disclosure_unavailable" {
		t.Fatalf("%d %v", status, body)
	}
	fb.mu.Lock()
	defer fb.mu.Unlock()
	for _, topic := range fb.subscribeTopics {
		if topic == "ori/dev-01/lan/proposal" || topic == "ori/dev-01/lan/disclosure/response/+" {
			t.Fatalf("subscribed %s with gateway.auth off", topic)
		}
	}
}
