// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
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
)

// Canary credentials: none of these may appear in any output.
const (
	canaryPassword = "canary-pw-5be2c0d7"
	canaryUser     = "canaryuser"
	canaryUserinfo = "canaryuser:canarypass"
	canaryPath     = "canarypath"
)

var canaries = []string{canaryPassword, canaryUserinfo, "canarypass", canaryUser, canaryPath}

// connectHook records every CONNECT the embedded broker authenticates.
type connectHook struct {
	mqttsrv.HookBase
	mu       sync.Mutex
	connects []packets.ConnectParams
}

func (h *connectHook) ID() string { return "connect-hook" }
func (h *connectHook) Provides(b byte) bool {
	return b == mqttsrv.OnConnectAuthenticate || b == mqttsrv.OnACLCheck
}
func (h *connectHook) OnConnectAuthenticate(_ *mqttsrv.Client, pk packets.Packet) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.connects = append(h.connects, pk.Connect)
	return true
}
func (h *connectHook) OnACLCheck(*mqttsrv.Client, string, bool) bool { return true }
func (h *connectHook) seen() []packets.ConnectParams {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]packets.ConnectParams(nil), h.connects...)
}

// startTLSBroker starts an embedded broker on loopback that presents leaf.
func startTLSBroker(t *testing.T, leaf tls.Certificate) (*connectHook, string) {
	t.Helper()
	addr := loopbackAddr(t)
	srv := mqttsrv.New(&mqttsrv.Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	hook := &connectHook{}
	if err := srv.AddHook(hook, nil); err != nil {
		t.Fatal(err)
	}
	tcp := listeners.NewTCP(listeners.Config{ID: "tls", Address: addr, TLSConfig: &tls.Config{Certificates: []tls.Certificate{leaf}}})
	if err := srv.AddListener(tcp); err != nil {
		t.Fatal(err)
	}
	if err := srv.Serve(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mochitest.Close(t, srv, tcp) })
	return hook, addr
}

// cliRun is one run of the gateway's real entry point on a config file, with
// every output it writes.
type cliRun struct {
	code   int
	output string
}

func runCLIOnConfig(t *testing.T, document string, prepare func(*appDependencies)) cliRun {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gateway.yaml")
	document = withStateDirectory(t, document)
	if err := os.WriteFile(path, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs syncBuffer
	var stdout, stderr syncBuffer
	if os.Getenv("ORI_TEST_GATEWAY_SECRET_SITE_A_EDGE_01") == "" {
		t.Setenv("ORI_TEST_GATEWAY_SECRET_SITE_A_EDGE_01", deviceSecretValue(defaultTestGatewaySecret, "site-a-edge-01"))
	}
	deps := baseDeps(t, config.Config{}, newFakeBroker(), &fakeProvider{healthy: true}, newFakeHeartbeat())
	deps.loadConfig = config.Load
	deps.logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	if prepare != nil {
		prepare(&deps)
	}
	code := runCLIWith([]string{"-config", path}, &stdout, &stderr, func() appDependencies { return deps })
	return cliRun{code: code, output: stdout.String() + stderr.String() + logs.String()}
}

func assertNoCanary(t *testing.T, output string, also ...string) {
	t.Helper()
	for _, canary := range append(append([]string(nil), canaries...), also...) {
		if strings.Contains(output, canary) {
			t.Errorf("output carries %q:\n%s", canary, output)
		}
	}
}

// TestSuppliedBrokerURLNeverReachesOutput: whatever stage refuses the
// configuration, neither the supplied broker_url nor any part of its userinfo
// appears in the gateway's output, the exit line included.
func TestSuppliedBrokerURLNeverReachesOutput(t *testing.T) {
	url := "mqtts://" + canaryUserinfo + "@broker.site.example:8883"
	tail := "  device_ids: [site-a-edge-01]\n  auth: {devices: {site-a-edge-01: {secret_env: ORI_TEST_GATEWAY_SECRET_SITE_A_EDGE_01}}}\n  state_directory: STATE\nprovider:\n  name: echo\n"
	for _, tc := range []struct{ name, document string }{
		{"userinfo alone", "gateway:\n  broker_url: " + url + "\n" + tail},
		{"userinfo with a duplicate key", "gateway:\n  broker_url: " + url + "\n  broker_url: " + url + "\n" + tail},
		{"userinfo with an unknown key", "gateway:\n  broker_url: " + url + "\n  broker_password: " + canaryPassword + "\n" + tail},
		{"userinfo with a wrong type", "gateway:\n  broker_url: " + url + "\n  broker_username: 5\n  broker_password_env: ORI_BROKER_PW\n" + tail},
		{"userinfo in a list", "gateway:\n  broker_url: [\"" + url + "\"]\n" + tail},
		{"userinfo before a syntax error", "gateway:\n  broker_url: " + url + "\n  device_ids: [site-a-edge-01\n"},
		{"userinfo with a duplicate key in another section", "gateway:\n  broker_url: " + url + "\n" + tail + "  name: echo\n"},
		{"userinfo aliased into an integer key", "gateway:\n  broker_url: &u \"" + url + "\"\n  heartbeat_interval_s: *u\n" + tail},
		{"userinfo aliased into a list key", "gateway:\n  broker_url: &u \"" + url + "\"\n  device_ids: *u\nprovider:\n  name: echo\n"},
		{"userinfo as the whole gateway section", "gateway: \"" + url + "\"\nprovider:\n  name: echo\n"},
		{"userinfo aliased into another section's integer", "gateway:\n  broker_url: &u \"" + url + "\"\n" + tail + "  timeout_ms: *u\n"},
		{"userinfo under an explicit tag", "gateway:\n  broker_url: !!int \"" + url + "\"\n" + tail},
		{"userinfo tagged in another section", "gateway:\n  broker_url: tcp://localhost:1883\n" + tail + "other: !!int \"" + url + "\"\n"},
		{"userinfo aliased into a sequence key", "gateway:\n  broker_url: &u \"" + url + "\"\n" + tail + "z: {? [*u] : 1}\n"},
		{"userinfo aliased as a repeated key", "gateway:\n  broker_url: &u \"" + url + "\"\n" + tail + "z: {*u : 1, *u : 2}\n"},
		{"userinfo as a repeated gateway key", "gateway:\n  \"" + url + "\": 1\n  \"" + url + "\": 2\n" + tail},
		{"userinfo as a key on a refused integer's path", "junk: {\"" + url + "\": &v notint}\ngateway:\n  broker_url: tcp://localhost:1883\n  heartbeat_interval_s: *v\n" + tail},
		{"a path after the port", "gateway:\n  broker_url: mqtts://broker.site.example:8883/" + canaryPath + "\n" + tail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := runCLIOnConfig(t, tc.document, nil)
			if run.code != 1 {
				t.Fatalf("exit status = %d, want 1; output:\n%s", run.code, run.output)
			}
			if strings.Contains(run.output, "state_directory is required") {
				t.Fatalf("refused for the missing state directory, not the stage under test:\n%s", run.output)
			}
			// A decoder quotes the first seven bytes of a value it cannot
			// decode, so even the scheme's prefix must not appear.
			assertNoCanary(t, run.output, url, url[:7])
		})
	}
}

const brokerTail = "  device_ids: [site-a-edge-01]\n  auth: {devices: {site-a-edge-01: {secret_env: ORI_TEST_GATEWAY_SECRET_SITE_A_EDGE_01}}}\n  state_directory: STATE\nprovider:\n  name: echo\n"

func brokerDocument(url, caFile string) string {
	doc := "gateway:\n  broker_url: " + url + "\n  broker_username: ori-gateway\n  broker_password_env: ORI_BROKER_PW\n"
	if caFile != "" {
		doc += "  tls:\n    ca_certfile: " + caFile + "\n"
	}
	return doc + brokerTail
}

// TestBrokerStartupRulesRefuseBeforeAnyConnection: a password that is unset,
// empty, over the MQTT limit or shared with another secret, and a bundle that
// cannot be trusted, each stop the gateway before any MQTT client is built,
// and no refusal carries the password.
func TestBrokerStartupRulesRefuseBeforeAnyConnection(t *testing.T) {
	caPEM, _ := authorityCA(t)
	for _, tc := range []struct {
		name     string
		password *string
		other    map[string]string
		bundle   []byte
		want     string
	}{
		{name: "the password variable unset", want: "not set or is empty"},
		{name: "the password variable empty", password: new(""), want: "not set or is empty"},
		{name: "the password over 65535 bytes", password: new(canaryPassword + strings.Repeat("x", 65536-len(canaryPassword))), want: "exceeds 65535 bytes"},
		{name: "the password shared with the device secret's", password: new(canaryPassword), other: map[string]string{"ORI_TEST_GATEWAY_SECRET_SITE_A_EDGE_01": canaryPassword}, want: "gateway.auth.devices.site-a-edge-01.secret_env"},
		{name: "the password shared once padding is removed", password: new(" " + canaryPassword + "\t"), other: map[string]string{"ORI_SMS_WEBHOOK_TOKEN": canaryPassword}, want: "webhook_bridge.runtime_token_env"},
		{name: "the password shared with a trimmed secret", password: new(canaryPassword), other: map[string]string{"ORI_SMS_WEBHOOK_HMAC_SECRET": "  " + canaryPassword + " "}, want: "webhook_bridge.hmac_secret_env"},
		{name: "a bundle that is not a CA bundle", password: new(canaryPassword), bundle: []byte("not a certificate"), want: "not a PEM certificate"},
		{name: "a bundle holding a private key", password: new(canaryPassword), bundle: append(append([]byte(nil), caPEM...), []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")...), want: "only CA certificates"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.password != nil {
				t.Setenv("ORI_BROKER_PW", *tc.password)
			} else {
				unsetEnv(t, "ORI_BROKER_PW")
			}
			for name, value := range tc.other {
				t.Setenv(name, value)
			}
			bundle := ""
			if tc.bundle != nil {
				bundle = privateBundle(t, tc.bundle)
			}
			built := false
			run := runCLIOnConfig(t, brokerDocument("mqtts://127.0.0.1:1", bundle), func(deps *appDependencies) {
				deps.authorityTrustOwner = os.Getuid()
				deps.newBroker = func(broker.Options) (brokerClient, error) {
					built = true
					return newFakeBroker(), nil
				}
			})
			if run.code != 1 || !strings.Contains(run.output, tc.want) {
				t.Fatalf("exit status %d, want 1 naming %q; output:\n%s", run.code, tc.want, run.output)
			}
			if built {
				t.Fatal("an MQTT client was built after a startup rule refused the start")
			}
			assertNoCanary(t, run.output)
		})
	}
}

func unsetEnv(t *testing.T, name string) {
	t.Helper()
	t.Setenv(name, "")
	if err := os.Unsetenv(name); err != nil {
		t.Fatal(err)
	}
}

// TestTheGatewayConnectsOnlyUnderTheConfiguredBundle drives the real entry
// point and the real MQTT client against a TLS broker its own CA certifies,
// which no platform store holds. Under that CA's bundle the CONNECT carries
// the configured user name and the password byte for byte. Under another
// CA's bundle, or with no bundle, the gateway does not start and the broker
// receives no CONNECT. No output carries the password.
func TestTheGatewayConnectsOnlyUnderTheConfiguredBundle(t *testing.T) {
	caPEM, leaf := authorityCA(t)
	otherPEM, _ := authorityCA(t)
	password := " " + canaryPassword + " "
	t.Setenv("ORI_BROKER_PW", password)

	t.Run("another CA's bundle", func(t *testing.T) {
		hook, addr := startTLSBroker(t, leaf)
		run := runCLIOnConfig(t, brokerDocument("mqtts://"+addr, privateBundle(t, otherPEM)), func(deps *appDependencies) {
			deps.authorityTrustOwner = os.Getuid()
			deps.newBroker = defaultDependencies().newBroker
		})
		if run.code != 1 {
			t.Fatalf("exit status = %d, want 1; output:\n%s", run.code, run.output)
		}
		if seen := hook.seen(); len(seen) != 0 {
			t.Fatalf("a broker that failed verification received %d CONNECTs", len(seen))
		}
		assertNoCanary(t, run.output)
	})
	t.Run("the platform store", func(t *testing.T) {
		hook, addr := startTLSBroker(t, leaf)
		run := runCLIOnConfig(t, brokerDocument("mqtts://"+addr, ""), func(deps *appDependencies) {
			deps.newBroker = defaultDependencies().newBroker
		})
		if run.code != 1 {
			t.Fatalf("exit status = %d, want 1; output:\n%s", run.code, run.output)
		}
		if seen := hook.seen(); len(seen) != 0 {
			t.Fatalf("a broker no trusted CA certifies received %d CONNECTs", len(seen))
		}
		assertNoCanary(t, run.output)
	})
	t.Run("the broker's own CA", func(t *testing.T) {
		hook, addr := startTLSBroker(t, leaf)
		path := filepath.Join(t.TempDir(), "gateway.yaml")
		if err := os.WriteFile(path, []byte(withStateDirectory(t, brokerDocument("mqtts://"+addr, privateBundle(t, caPEM)))), 0o600); err != nil {
			t.Fatal(err)
		}
		var logs syncBuffer
		deps := baseDeps(t, config.Config{}, newFakeBroker(), &fakeProvider{healthy: true}, newFakeHeartbeat())
		deps.loadConfig = config.Load
		deps.authorityTrustOwner = os.Getuid()
		deps.newBroker = defaultDependencies().newBroker
		deps.logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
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
		// The stop may land while startup is still subscribing, which ends
		// the run with that step's cancellation; any other error fails.
		cancel()
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("run: %v", err)
		}
		connect := hook.seen()[0]
		if string(connect.Username) != "ori-gateway" || !bytes.Equal(connect.Password, []byte(password)) {
			t.Fatalf("CONNECT credentials = %q/%q, want the configured user name and password as set", connect.Username, connect.Password)
		}
		assertNoCanary(t, logs.String())
	})
}

// TestBrokerConnectionReachesEveryClient: the main client and the evidence
// courier's client open the same endpoint under the same credentials and
// trust, with distinct client identifiers, and TLS 1.2 or later verified for
// the endpoint's host.
func TestBrokerConnectionReachesEveryClient(t *testing.T) {
	caPEM, _ := authorityCA(t)
	cfg := authorityTrustConfig(t, privateBundle(t, caPEM))
	t.Setenv("EVIDENCE_ENDPOINT", "https://127.0.0.1:1/v1/evidence/artifacts")
	t.Setenv("ORI_BROKER_PW", canaryPassword)
	cfg.Gateway.BrokerURL = "mqtts://broker.site.example:8883"
	cfg.Gateway.Broker = config.BrokerEndpoint{Scheme: "mqtts", Host: "broker.site.example", Port: 8883}
	cfg.Gateway.BrokerUsername = "ori-gateway"
	cfg.Gateway.BrokerPasswordEnv = "ORI_BROKER_PW"
	cfg.Gateway.TLS.CACertFile = privateBundle(t, caPEM)
	var mu sync.Mutex
	var got []broker.Options
	deps := baseDeps(t, cfg, newFakeBroker(), &fakeProvider{healthy: true}, newFakeHeartbeat())
	deps.authorityTrustOwner = os.Getuid()
	deps.newBroker = func(opts broker.Options) (brokerClient, error) {
		mu.Lock()
		got = append(got, opts)
		mu.Unlock()
		return newFakeBroker(), nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, "gateway.yaml", deps) }()
	deadline := time.Now().Add(eventBound)
	for {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n == 2 {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("%d MQTT clients built, want 2; run: %v", n, <-done)
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	// Trust is the bundle's certificate and nothing else, no platform store,
	// built here independently of the loader.
	block, _ := pem.Decode(caPEM)
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	bundleOnly := x509.NewCertPool()
	bundleOnly.AddCert(caCert)
	if got[0].ClientID == got[1].ClientID {
		t.Fatal("the two connections share a client identifier")
	}
	for _, opts := range got {
		if opts.BrokerURL != cfg.Gateway.BrokerURL || opts.Username != "ori-gateway" || string(opts.Password) != canaryPassword {
			t.Fatalf("client %s: endpoint or credentials differ from the configured connection", opts.ClientID)
		}
		if opts.TLS == nil || opts.TLS.MinVersion != tls.VersionTLS12 || opts.TLS.ServerName != "broker.site.example" || !opts.TLS.RootCAs.Equal(bundleOnly) || opts.TLS.InsecureSkipVerify {
			t.Fatalf("client %s: TLS = %+v, want verified TLS 1.2+ for the endpoint host under the bundle alone", opts.ClientID, opts.TLS)
		}
	}
}

// TestPlaintextLoopbackCarriesNoTLS: a tcp endpoint on loopback has no TLS
// configuration, and anonymous credentials stay absent.
func TestPlaintextLoopbackCarriesNoTLS(t *testing.T) {
	conn, err := resolveBrokerConnection(config.Config{Gateway: config.GatewayConfig{
		BrokerURL: "tcp://localhost:1883", Broker: config.BrokerEndpoint{Scheme: "tcp", Host: "localhost", Port: 1883, Loopback: true},
	}}, 0, func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	if conn.tls != nil || conn.username != "" || conn.password != nil {
		t.Fatalf("plaintext anonymous loopback connection = %+v", conn)
	}
}

// TestSharedSecretComparesTheBytesEachConsumerUses: a secret whose consumer
// keys from the bytes as set (custody) is not shared with a password that
// differs from it only by padding, while a trimmed consumer's is.
func TestSharedSecretComparesTheBytesEachConsumerUses(t *testing.T) {
	env := map[string]string{"CUSTODY": " s3cret", "TOKEN": "s3cret "}
	getenv := func(name string) (string, bool) { v, ok := env[name]; return v, ok }
	custody := []config.SecretKey{{Key: "gateway.custody.secret_env", Env: "CUSTODY"}}
	if key, shared := sharedBrokerSecret([]byte("s3cret"), custody, getenv); shared {
		t.Fatalf("shared with %s, whose consumer uses the padded bytes", key)
	}
	if _, shared := sharedBrokerSecret([]byte(" s3cret"), custody, getenv); !shared {
		t.Fatal("not shared with custody holding the same bytes")
	}
	token := []config.SecretKey{{Key: "webhook_bridge.runtime_token_env", Env: "TOKEN"}}
	if _, shared := sharedBrokerSecret([]byte("s3cret"), token, getenv); !shared {
		t.Fatal("not shared with a token its consumer trims to the same bytes")
	}
}

// withStateDirectory gives a test configuration its own state directory, which
// every configuration requires, in place of the STATE placeholder.
func withStateDirectory(t *testing.T, document string) string {
	t.Helper()
	return strings.ReplaceAll(document, "STATE", filepath.Join(t.TempDir(), "state"))
}
