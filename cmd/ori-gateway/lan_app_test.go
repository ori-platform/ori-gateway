// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/broker"
	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/gatewaystate"
	"github.com/ori-platform/ori-gateway/internal/lanrelay"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
	"github.com/ori-platform/ori-gateway/internal/runtimeclient"
	"github.com/ori-platform/ori-gateway/internal/site"
)

// lanAppFiles writes an Ed25519 server certificate and key, the key with the
// permissions gateway-config/v3 lan_app requires.
func lanAppFiles(t *testing.T) (certFile, keyFile string) {
	t.Helper()
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "gateway"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(private)
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func lanAppConfig(certFile, keyFile string) config.LanAppConfig {
	return config.LanAppConfig{
		Enabled: true, ListenAddr: "127.0.0.1:0", SiteID: "site-a", GatewayID: "gateway-a",
		DeviceID: "device-1", CertificateFile: certFile, PrivateKeyFile: keyFile,
	}
}

func TestLanAppServesUnderTheRunAndStopsWithIt(t *testing.T) {
	cfg := validConfig()
	certFile, keyFile := lanAppFiles(t)
	cfg.LanApp = lanAppConfig(certFile, keyFile)
	fb := newFakeBroker()
	deps := baseDeps(t, cfg, fb, &fakeProvider{healthy: true}, newFakeHeartbeat())
	opened := make(chan net.Listener, 1)
	deps.listenLanApp = func(address string) (net.Listener, error) {
		if address != cfg.LanApp.ListenAddr {
			t.Errorf("listened on %q", address)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err == nil {
			opened <- ln
		}
		return ln, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, "gateway.yaml", deps) }()
	var ln net.Listener
	select {
	case ln = <-opened:
	case <-time.After(eventBound):
		t.Fatal("the LAN application surface did not start")
	}
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("the surface is not listening: %v", err)
	}
	conn.Close()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runGateway returned %v", err)
		}
	case <-time.After(eventBound):
		t.Fatal("gateway did not stop")
	}
	if conn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second); err == nil {
		conn.Close()
		t.Fatal("the surface still listens after the run ended")
	}
}

// TestLanAppIdentityRefusalStopsTheStartBeforeTheBroker holds the start
// rules: an identity gateway-config/v3 lan_app refuses ends the start before
// the broker is constructed, and the refusal names no path.
func TestLanAppIdentityRefusalStopsTheStartBeforeTheBroker(t *testing.T) {
	cfg := validConfig()
	certFile, keyFile := lanAppFiles(t)
	if err := os.Chmod(keyFile, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg.LanApp = lanAppConfig(certFile, keyFile)
	fb := newFakeBroker()
	deps := baseDeps(t, cfg, fb, &fakeProvider{healthy: true}, newFakeHeartbeat())
	brokerCalled := false
	deps.newBroker = func(broker.Options) (brokerClient, error) {
		brokerCalled = true
		return fb, nil
	}
	deps.listenLanApp = func(string) (net.Listener, error) {
		t.Fatal("a refused identity opened the listener")
		return nil, nil
	}
	err := runGateway(context.Background(), "gateway.yaml", deps)
	if err == nil || !strings.Contains(err.Error(), "lan application surface") || strings.Contains(err.Error(), keyFile) {
		t.Fatalf("unexpected error: %v", err)
	}
	if brokerCalled {
		t.Fatal("the broker was constructed after the LAN identity was refused")
	}
}

// TestDisabledLanAppTouchesNothing holds the off switch: with lan_app
// disabled, none of its files is read and no listener is opened, whatever its
// other keys hold.
func TestDisabledLanAppTouchesNothing(t *testing.T) {
	cfg := validConfig()
	cfg.LanApp = lanAppConfig("/nonexistent/cert.pem", "/nonexistent/key.pem")
	cfg.LanApp.Enabled = false
	fb := newFakeBroker()
	deps := baseDeps(t, cfg, fb, &fakeProvider{healthy: true}, newFakeHeartbeat())
	deps.listenLanApp = func(string) (net.Listener, error) {
		t.Error("a disabled surface opened a listener")
		return nil, os.ErrInvalid
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, "gateway.yaml", deps) }()
	select {
	case <-fb.subscribed:
	case <-time.After(eventBound):
		t.Fatal("gateway did not connect")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("runGateway returned %v", err)
	}
}

// unreadableRetained is a retained-critical store that cannot be read.
type unreadableRetained struct{}

func (unreadableRetained) Read() ([]byte, error) { return nil, os.ErrPermission }
func (unreadableRetained) Write([]byte) error    { return os.ErrPermission }

// TestLanSiteHealthIsUnavailableWithTheRetainedStore holds the bare 503's
// condition: while the retained-critical store cannot be read, the gateway
// cannot tell retained_critical from unknown, and site health is not
// answered.
func TestLanSiteHealthIsUnavailableWithTheRetainedStore(t *testing.T) {
	registry := site.NewRegistry()
	retained, err := site.NewRetainedCritical(site.RetainedCriticalOptions{
		Registry: registry, Store: unreadableRetained{}, Devices: []string{"dev-01"},
		Logger: slog.New(slog.DiscardHandler), Now: time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !retained.Unavailable() {
		t.Fatal("an unreadable store reads available")
	}
	if entries, ok := lanSiteHealth(registry, retained, []string{"dev-01"})(); ok || entries != nil {
		t.Fatalf("answered %v while the store is unavailable", entries)
	}
}

// TestLanAppAloneFetchesHealthOnHeartbeat holds the wiring: with only the LAN
// surface enabled, a heartbeat fetches the device's health export, and its
// projection is what site health answers current.
func TestLanAppAloneFetchesHealthOnHeartbeat(t *testing.T) {
	cfg := validConfig()
	certFile, keyFile := lanAppFiles(t)
	cfg.LanApp = lanAppConfig(certFile, keyFile)
	fb := newFakeBroker()
	registry := site.NewRegistry()
	deps := baseDeps(t, cfg, fb, &fakeProvider{healthy: true}, newFakeHeartbeat())
	deps.newSiteRegistry = func() *site.Registry { return registry }
	deps.listenLanApp = func(string) (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }
	projection := json.RawMessage(`{"critical":false,"device_id":"dev-01","projection":"runtime-health/v4/remote","status":"ok"}`)
	deps.newRuntimeClient = func(brokerClient, ...runtimeclient.MQTTClientOption) (runtimeclient.Client, error) {
		return &blockingHealthClient{snapshot: runtimeclient.HealthSnapshot{
			DeviceID: "dev-01", Status: runtimeclient.HealthStatusOK, Projection: projection,
		}}, nil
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
	select {
	case <-fb.subscribed:
	case <-time.After(eventBound):
		t.Fatal("gateway did not subscribe")
	}
	var handler broker.MessageHandler
	for deadline := time.Now().Add(eventBound); handler == nil && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		handler = fb.handlerFor("ori/dev-01/runtime/heartbeat")
	}
	if handler == nil {
		t.Fatal("missing heartbeat handler")
	}
	payload, _ := json.Marshal(contracts.RuntimeNodeHeartbeat{
		DeviceID: "dev-01", Status: site.NodeStatusHealthy, LastSeenMS: 1_700_000_000_000, ActiveTriggers: []string{},
	})
	handler("ori/dev-01/runtime/heartbeat", payload)
	for deadline := time.Now().Add(eventBound); ; time.Sleep(10 * time.Millisecond) {
		got := registry.DeviceHealth([]string{"dev-01"})
		if got[0].State == site.DeviceStateCurrent && string(got[0].Projection) == string(projection) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("site health %+v after a heartbeat", got)
		}
	}
}

// TestAFailedHealthFetchForgetsTheProjection holds currency to the last
// reading: a health export that fails leaves no projection answered current.
func TestAFailedHealthFetchForgetsTheProjection(t *testing.T) {
	registry := site.NewRegistry()
	registry.Upsert(site.NodeHeartbeat{DeviceID: "dev-01", Status: site.NodeStatusHealthy, LastSeenMS: 1})
	logger := slog.New(slog.DiscardHandler)
	client := &runtimeclient.FakeClient{HealthSnapshot: runtimeclient.HealthSnapshot{
		DeviceID: "dev-01", Status: runtimeclient.HealthStatusOK,
		Projection: json.RawMessage(`{"critical":false,"device_id":"dev-01","projection":"runtime-health/v4/remote","status":"ok"}`),
	}}
	fetchAndUpsertPosture(context.Background(), client, registry, "dev-01", logger)
	if got := registry.DeviceHealth([]string{"dev-01"}); got[0].State != site.DeviceStateCurrent {
		t.Fatalf("%+v", got[0])
	}
	client.HealthErr = os.ErrDeadlineExceeded
	fetchAndUpsertPosture(context.Background(), client, registry, "dev-01", logger)
	if got := registry.DeviceHealth([]string{"dev-01"}); got[0].State != site.DeviceStateUnknown {
		t.Fatalf("a failed fetch left %+v", got[0])
	}
}

// unwritableRetained reads empty and refuses every write.
type unwritableRetained struct{}

func (unwritableRetained) Read() ([]byte, error) { return nil, nil }
func (unwritableRetained) Write([]byte) error    { return os.ErrPermission }

// TestLanSiteHealthIsAnsweredWhileTheStoreIsOnlyUnwritten holds the 503 to its
// condition: a store that failed a write leaves the registry whole, so the
// gateway can still tell retained_critical from unknown and answers.
func TestLanSiteHealthIsAnsweredWhileTheStoreIsOnlyUnwritten(t *testing.T) {
	registry := site.NewRegistry()
	retained, err := site.NewRetainedCritical(site.RetainedCriticalOptions{
		Registry: registry, Store: unwritableRetained{}, Devices: []string{"dev-01"},
		Logger: slog.New(slog.DiscardHandler), Now: time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- retained.Run(ctx) }()
	defer func() { cancel(); <-done }()
	registry.Upsert(site.NodeHeartbeat{DeviceID: "dev-01", Status: site.NodeStatusCritical, LastSeenMS: 1})
	for deadline := time.Now().Add(eventBound); !retained.Unavailable(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the failed write never left the store unavailable")
		}
	}
	entries, ok := lanSiteHealth(registry, retained, []string{"dev-01"})()
	if !ok || len(entries) != 1 || entries[0].State != site.DeviceStateRetainedCritical {
		t.Fatalf("answered %v %v while the store was only unwritten", entries, ok)
	}
}

// TestLanReplyOutboxIsPublishedAtStart holds the outbox's wiring: with the
// LAN surface and gateway.auth on, the outbox opens in the state directory,
// and a relay an earlier run committed but never saw acknowledged is
// published at start, signed as lan_customer_reply, then leaves the outbox.
func TestLanReplyOutboxIsPublishedAtStart(t *testing.T) {
	t.Setenv("GATEWAY_ENVELOPE", "runtime-gateway-envelope-secret")
	cfg := validConfig()
	cfg.Gateway.Auth = config.GatewayAuthConfig{Enabled: true, SharedSecretEnv: "GATEWAY_ENVELOPE"}
	cfg.Gateway.StateDirectory = filepath.Join(t.TempDir(), "gateway-state")
	certFile, keyFile := lanAppFiles(t)
	cfg.LanApp = lanAppConfig(certFile, keyFile)
	cfg.LanApp.DeviceID = "dev-01"

	// The earlier run: its outbox holds one relay.
	owner, err := gatewaystate.Acquire(cfg.Gateway.StateDirectory)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := owner.LanReplyOutboxDirectory()
	if err != nil {
		t.Fatal(err)
	}
	outbox, err := lanrelay.OpenOutbox(dir)
	if err != nil {
		t.Fatal(err)
	}
	spki := append([]byte{0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00}, make([]byte, 32)...)
	body := []byte(`{"v":2,"site_id":"site-a","device_id":"dev-01","identity_epoch":"AAECAwQFBgcICQoLDA0ODw==","proposal_id":"AB12CD34",` +
		`"authority_snapshot_digest":"sha256:0574c9b61f88caef251ffa6a8ee7a408ab40c34f343b5eb27b18c0c8b45715d1","reply":"no",` +
		`"client_nonce":"EBESExQVFhcYGRobHB0eHw==","app_signatures":["ed25519:AA=="]}`)
	unsigned, err := lanrelay.UnsignedReply(body, spki)
	if err != nil {
		t.Fatal(err)
	}
	if err := outbox.Commit(unsigned); err != nil {
		t.Fatal(err)
	}
	<-outbox.Stop()
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}

	fb := newFakeBroker()
	deps := baseDeps(t, cfg, fb, &fakeProvider{healthy: true}, newFakeHeartbeat())
	deps.listenLanApp = func(string) (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, "gateway.yaml", deps) }()
	t.Cleanup(func() { cancel(); <-done })

	var relay []byte
	waitUntil(t, "the earlier run's relay is published", func() bool {
		fb.mu.Lock()
		defer fb.mu.Unlock()
		for _, p := range fb.published {
			if p.topic == "ori/dev-01/lan/reply" {
				if p.qos != broker.QoSLan || p.retain {
					t.Errorf("relay published at QoS %d, retained %v", p.qos, p.retain)
				}
				relay = p.payload
				return true
			}
		}
		return false
	})
	verifier, err := mqttauth.NewVerifier(mqttauth.Config{SharedSecret: "runtime-gateway-envelope-secret", Now: deps.now})
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.VerifyJSONCorrelatedThenDecide(relay, contracts.LanCustomerReplyMessageType, "dev-01", "proposal_id", "AB12CD34",
		func(map[string]any) (bool, error) { return true, nil }); err != nil {
		t.Fatalf("the relay does not verify as the runtime verifies it: %v", err)
	}
	waitUntil(t, "the relay leaves the outbox", func() bool {
		entries, _ := os.ReadDir(dir)
		return len(entries) == 0
	})
}

// TestLanReplyOutboxNeedsAuth: with gateway.auth off, no reply can be
// relayed, and the outbox directory is never created.
func TestLanReplyOutboxNeedsAuth(t *testing.T) {
	cfg := validConfig()
	cfg.Gateway.StateDirectory = filepath.Join(t.TempDir(), "gateway-state")
	certFile, keyFile := lanAppFiles(t)
	cfg.LanApp = lanAppConfig(certFile, keyFile)
	cfg.LanApp.DeviceID = "dev-01"
	fb := newFakeBroker()
	deps := baseDeps(t, cfg, fb, &fakeProvider{healthy: true}, newFakeHeartbeat())
	deps.listenLanApp = func(string) (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, "gateway.yaml", deps) }()
	select {
	case <-fb.subscribed:
	case <-time.After(eventBound):
		t.Fatal("gateway did not connect")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cfg.Gateway.StateDirectory, "lan-reply-outbox")); !os.IsNotExist(err) {
		t.Fatalf("the outbox directory exists with auth off: %v", err)
	}
}
