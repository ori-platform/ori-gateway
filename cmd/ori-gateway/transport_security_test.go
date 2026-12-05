// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	mqttsrv "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/listeners"

	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/mochitest"
	"github.com/ori-platform/ori-gateway/internal/transportsec"
	"github.com/ori-platform/ori-gateway/internal/transportsec/transportsectest"
)

// releaseGroups is gateway-config/v2 Transport security's initial policy,
// written out here independently of the package that holds it.
var releaseGroups = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}

// TestTheBrokerConnectionMakesTheReleaseOffer runs the offer-mode probes
// through the configuration the startup rules resolve for gateway.broker,
// under its configured CA bundle, dialled as the MQTT client dials it.
func TestTheBrokerConnectionMakesTheReleaseOffer(t *testing.T) {
	ca := transportsectest.NewCA(t, "broker CA")
	cfg := config.Config{Gateway: config.GatewayConfig{
		BrokerURL: "mqtts://127.0.0.1:8883",
		Broker:    config.BrokerEndpoint{Scheme: "mqtts", Host: "127.0.0.1", Port: 8883},
	}}
	cfg.Gateway.TLS.CACertFile = privateBundle(t, ca.PEM)
	conn, err := resolveBrokerConnection(cfg, os.Getuid(), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	if conn.tls == nil || !slices.Equal(conn.tls.CurvePreferences, releaseGroups) || conn.tls.MinVersion != tls.VersionTLS12 || conn.tls.ServerName != "127.0.0.1" || conn.tls.RootCAs == nil {
		t.Fatalf("the resolved broker TLS configuration is %+v", conn.tls)
	}
	transportsectest.RunOfferProbes(t, ca, releaseGroups, func(t testing.TB, addr string) (tls.ConnectionState, error) {
		c, err := transportsec.Dial(&net.Dialer{Timeout: 5 * time.Second}, addr, conn.tls)
		if err != nil {
			return tls.ConnectionState{}, err
		}
		defer c.Close()
		return c.(*tls.Conn).ConnectionState(), nil
	})
}

// TestTheGatewayOffersTheReleasePolicyToItsBroker drives the real entry
// point and MQTT client against a TLS broker its own CA certifies: the
// ClientHello offers exactly the release's groups, hybrid first, and the
// session that carries the CONNECT negotiated the hybrid.
func TestTheGatewayOffersTheReleasePolicyToItsBroker(t *testing.T) {
	ca := transportsectest.NewCA(t, "broker CA")
	serverConfig, rec := transportsectest.ServerConfig(ca.Leaf(t), transportsectest.HybridAndClassical)
	var mu sync.Mutex
	var negotiated []tls.CurveID
	serverConfig.VerifyConnection = func(state tls.ConnectionState) error {
		mu.Lock()
		negotiated = append(negotiated, state.CurveID)
		mu.Unlock()
		return nil
	}
	addr := loopbackAddr(t)
	srv := mqttsrv.New(&mqttsrv.Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	hook := &connectHook{}
	if err := srv.AddHook(hook, nil); err != nil {
		t.Fatal(err)
	}
	tcp := listeners.NewTCP(listeners.Config{ID: "tls", Address: addr, TLSConfig: serverConfig})
	if err := srv.AddListener(tcp); err != nil {
		t.Fatal(err)
	}
	if err := srv.Serve(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mochitest.Close(t, srv, tcp) })

	t.Setenv("ORI_BROKER_PW", canaryPassword)
	path := filepath.Join(t.TempDir(), "gateway.yaml")
	if err := os.WriteFile(path, []byte(withStateDirectory(t, brokerDocument("mqtts://"+addr, privateBundle(t, ca.PEM)))), 0o600); err != nil {
		t.Fatal(err)
	}
	deps := baseDeps(t, config.Config{}, newFakeBroker(), &fakeProvider{healthy: true}, newFakeHeartbeat())
	deps.loadConfig = config.Load
	deps.authorityTrustOwner = os.Getuid()
	deps.newBroker = defaultDependencies().newBroker
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, path, deps) }()
	deadline := time.Now().Add(eventBound)
	for len(hook.seen()) == 0 {
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("no CONNECT reached the broker; run: %v", <-done)
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("run: %v", err)
	}
	hellos := rec.Hellos()
	if len(hellos) == 0 {
		t.Fatal("the broker saw no ClientHello")
	}
	for i, groups := range hellos {
		if !slices.Equal(groups, releaseGroups) {
			t.Fatalf("ClientHello %d offered %v, want exactly %v", i+1, groups, releaseGroups)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(negotiated) == 0 || negotiated[0] != tls.X25519MLKEM768 {
		t.Fatalf("negotiated %v, want X25519MLKEM768", negotiated)
	}
}
