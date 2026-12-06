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
	"strings"
	"sync"
	"testing"
	"time"

	mqttsrv "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/listeners"
	"github.com/mochi-mqtt/server/v2/packets"

	"github.com/ori-platform/ori-gateway/internal/broker"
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
// session that carries the CONNECT negotiated the hybrid. The broker then
// drops the session and refuses the next handshake: the client's reconnects
// make the same offer until one is accepted.
func TestTheGatewayOffersTheReleasePolicyToItsBroker(t *testing.T) {
	ca := transportsectest.NewCA(t, "broker CA")
	profile := transportsectest.HybridAndClassical
	profile.FailAt = []int{2}
	serverConfig, rec := transportsectest.ServerConfig(ca.Leaf(t), profile)
	addr := loopbackAddr(t)
	srv := mqttsrv.New(&mqttsrv.Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	hook := &connectHook{}
	if err := srv.AddHook(hook, nil); err != nil {
		t.Fatal(err)
	}
	subscribed := &subscribeHook{}
	if err := srv.AddHook(subscribed, nil); err != nil {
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
	waitConnects := func(n int) {
		deadline := time.Now().Add(eventBound)
		for len(hook.seen()) < n {
			if time.Now().After(deadline) {
				cancel()
				t.Fatalf("%d CONNECTs reached the broker, want %d; run: %v", len(hook.seen()), n, <-done)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	waitConnects(1)
	// Subscribing is the last startup stage; a session dropped while it runs
	// ends the start, so the drop waits until subscriptions have settled.
	subscribed.waitQuiet(t, 300*time.Millisecond, eventBound)
	for _, client := range srv.Clients.GetAll() {
		client.Stop(errors.New("probe: the broker drops the session"))
	}
	waitConnects(2)
	cancel()
	if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("run: %v", err)
	}
	hellos := rec.Hellos()
	if len(hellos) < 3 {
		t.Fatalf("the broker saw %d ClientHellos, want the first, the refused retry and the accepted one", len(hellos))
	}
	for i, groups := range hellos {
		if !slices.Equal(groups, releaseGroups) {
			t.Fatalf("ClientHello %d offered %v, want exactly %v", i+1, groups, releaseGroups)
		}
	}
	negotiated := rec.Selected(2)
	if len(negotiated) < 2 || negotiated[0] != tls.X25519MLKEM768 || negotiated[len(negotiated)-1] != tls.X25519MLKEM768 {
		t.Fatalf("negotiated %v, want X25519MLKEM768 on each accepted session", negotiated)
	}
}

// TestAGODEBUGThatCanChangeThePolicyStopsTheStart: a GODEBUG naming a tls,
// fips140 or x509 setting stops the gateway once its configuration loads,
// before the state directory, any MQTT client or anything later; the exit
// names the key, never its value. A GODEBUG naming none starts.
func TestAGODEBUGThatCanChangeThePolicyStopsTheStart(t *testing.T) {
	ca := transportsectest.NewCA(t, "broker CA")
	t.Setenv("ORI_BROKER_PW", canaryPassword)
	for _, tc := range []struct {
		godebug string
		refused string
	}{
		{"tlsmlkem=canary-godebug", "tlsmlkem"},
		{"fips140=canary-godebug", "fips140"},
		{"http2client=0,x509usefallbackroots=canary-godebug", "x509usefallbackroots"},
		{"foo=http2debug=1,bar=canary-godebug", "http2debug"},
		{"netdns=go+2,bar=canary-godebug", "netdns"},
		{"netdns=go", ""},
		{"http2client=0", ""},
		{"", ""},
		{"tlsmlkem,junk", ""},
	} {
		t.Run(tc.godebug, func(t *testing.T) {
			t.Setenv("GODEBUG", tc.godebug)
			state := filepath.Join(t.TempDir(), "state")
			document := strings.ReplaceAll(brokerDocument("mqtts://127.0.0.1:1", privateBundle(t, ca.PEM)), "STATE", state)
			built := false
			run := runCLIOnConfig(t, document, func(deps *appDependencies) {
				deps.authorityTrustOwner = os.Getuid()
				deps.newBroker = func(broker.Options) (brokerClient, error) {
					built = true
					return nil, errors.New("probe: no broker")
				}
			})
			if run.code != 1 {
				t.Fatalf("exit status %d, want 1; output:\n%s", run.code, run.output)
			}
			if tc.refused == "" {
				if !built {
					t.Fatalf("a GODEBUG naming no TLS setting stopped the start; output:\n%s", run.output)
				}
				return
			}
			if !strings.Contains(run.output, "ori-gateway: GODEBUG") || !strings.Contains(run.output, tc.refused) || strings.Contains(run.output, "canary-godebug") {
				t.Fatalf("the refusal does not name %s alone; output:\n%s", tc.refused, run.output)
			}
			if built {
				t.Fatal("an MQTT client was built after the GODEBUG refusal")
			}
			if _, err := os.Stat(state); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the state directory was touched after the GODEBUG refusal: %v", err)
			}
		})
	}
}

// subscribeHook records when the broker last completed a subscription.
type subscribeHook struct {
	mqttsrv.HookBase
	mu   sync.Mutex
	n    int
	last time.Time
}

func (h *subscribeHook) ID() string { return "subscribe-recorder" }

func (h *subscribeHook) Provides(b byte) bool { return b == mqttsrv.OnSubscribed }

func (h *subscribeHook) OnSubscribed(*mqttsrv.Client, packets.Packet, []byte) {
	h.mu.Lock()
	h.n++
	h.last = time.Now()
	h.mu.Unlock()
}

// waitQuiet waits until there has been a subscription and none for quiet.
func (h *subscribeHook) waitQuiet(t *testing.T, quiet, bound time.Duration) {
	t.Helper()
	deadline := time.Now().Add(bound)
	for {
		h.mu.Lock()
		n, last := h.n, h.last
		h.mu.Unlock()
		if n > 0 && time.Since(last) >= quiet {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("subscriptions did not settle: %d seen", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
