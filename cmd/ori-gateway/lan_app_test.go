// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/broker"
	"github.com/ori-platform/ori-gateway/internal/config"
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
