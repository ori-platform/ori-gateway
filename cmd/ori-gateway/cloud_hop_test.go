// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"github.com/ori-platform/ori-gateway/internal/lanapp"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/cloudhop"
	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/reporting"
	"github.com/ori-platform/ori-gateway/internal/runtimeclient"
)

// fakeCloudHop records the options it was built with and every report
// submitted to it.
type fakeCloudHop struct {
	mu      sync.Mutex
	opts    cloudhop.Options
	reports [][]byte
	started chan struct{}
	once    sync.Once
}

func (f *fakeCloudHop) Run(ctx context.Context) error {
	f.once.Do(func() { close(f.started) })
	<-ctx.Done()
	return nil
}

func (f *fakeCloudHop) SubmitWeeklyReport(payload []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reports = append(f.reports, payload)
}

// TimeAssertion answers no time assertion, so pairing never qualifies time.
func (f *fakeCloudHop) TimeAssertion(context.Context, string) ([]byte, error) {
	return nil, cloudhop.ErrNoTimeAssertion
}

func cloudHopConfig() config.Config {
	cfg := validConfig()
	cfg.CloudHop = config.CloudHopConfig{
		Enabled: true, EndpointEnv: "TEST_HOP_ENDPOINT", ClientIDEnv: "TEST_HOP_CLIENT", SecretEnv: "TEST_HOP_SECRET",
		SiteHealth: true, WeeklyReport: true, TierCDecisions: true,
	}
	cfg.Reporting = config.ReportingConfig{
		Provider: config.ReportingProviderGemini,
		Gemini:   config.ReportingGeminiConfig{APIKeyEnv: "GEMINI_API_KEY", Model: "gemini-2.5-flash"},
		WeeklyReport: config.WeeklyReportConfig{
			Enabled: true, Day: "monday", Time: "08:00", Timezone: "Africa/Lagos",
			DeviceID: "dev-01", SensorIDs: []string{"current-main"},
		},
	}
	return cfg
}

func setHopEnv(t *testing.T) {
	t.Helper()
	t.Setenv("GEMINI_API_KEY", "gemini-key")
	t.Setenv("TEST_HOP_ENDPOINT", "https://cloud.example")
	t.Setenv("TEST_HOP_CLIENT", "gateway-site-a")
	t.Setenv("TEST_HOP_SECRET", "hop-secret-0123456789abcdef0123456789abcdef")
}

// runRefusedStart runs a start the test expects refused, bounded so that a
// start which is not refused stops at eventBound and returns nil.
func runRefusedStart(t *testing.T, deps appDependencies) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), eventBound)
	defer cancel()
	return runGateway(ctx, "gateway.yaml", deps)
}

// startUntilSubscribed runs the gateway until it subscribes, then stops it.
func startUntilSubscribed(t *testing.T, deps appDependencies, fb *fakeBroker, during func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, "gateway.yaml", deps) }()
	select {
	case <-fb.subscribed:
	case err := <-done:
		cancel()
		t.Fatalf("runGateway returned before subscribing: %v", err)
	case <-time.After(eventBound):
		cancel()
		t.Fatal("gateway did not subscribe")
	}
	if during != nil {
		during()
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("runGateway returned error: %v", err)
	}
}

// TestCloudHopDisabledBuildsNothing: with cloud_hop disabled the hop is never
// built, and nothing that only it needs, the runtime export client among
// them, is either (GW-7). baseDeps fails a test that builds it.
func TestCloudHopDisabledBuildsNothing(t *testing.T) {
	setHopEnv(t)
	cfg := validConfig()
	cfg.CloudHop = config.CloudHopConfig{EndpointEnv: "TEST_HOP_ENDPOINT", SecretEnv: "TEST_HOP_SECRET"}
	fb := newFakeBroker()
	deps := baseDeps(t, cfg, fb, &fakeProvider{healthy: true}, newFakeHeartbeat())
	deps.newRuntimeClient = func(brokerClient, ...runtimeclient.MQTTClientOption) (runtimeclient.Client, error) {
		t.Error("a runtime export client was built with nothing to use it")
		return &runtimeclient.FakeClient{}, nil
	}
	startUntilSubscribed(t, deps, fb, nil)
}

// TestCloudHopEnabledWiresEachKind: enabled, the hop is built from its
// variables' values, runs under the supervisor, receives each weekly report
// as the file channel's bytes, builds the site-health projection with the
// loopback server off, and reads Tier C items from the runtime export client.
func TestCloudHopEnabledWiresEachKind(t *testing.T) {
	setHopEnv(t)
	cfg := cloudHopConfig()
	fb := newFakeBroker()
	deps := baseDeps(t, cfg, fb, &fakeProvider{healthy: true}, newFakeHeartbeat())
	exports := &runtimeclient.FakeClient{TierCDecisionItemRows: []map[string]any{{"proposal_id": "p-1"}}}
	deps.newRuntimeClient = func(brokerClient, ...runtimeclient.MQTTClientOption) (runtimeclient.Client, error) {
		return exports, nil
	}
	hop := &fakeCloudHop{started: make(chan struct{})}
	deps.newCloudHop = func(opts cloudhop.Options) (cloudHopSender, error) {
		hop.opts = opts
		return hop, nil
	}
	var deliverers []reporting.Deliverer
	deps.newWeeklyReportRunner = func(_ *reporting.WeeklyReportGenerator, _ reporting.WeeklyReportRequest, _ reporting.Schedule, opts reporting.RunnerOptions) (weeklyReportRunner, error) {
		deliverers = opts.Deliverers
		return newFakeWeeklyReportRunner(), nil
	}
	startUntilSubscribed(t, deps, fb, func() {
		select {
		case <-hop.started:
		case <-time.After(eventBound):
			t.Fatal("the cloud hop did not start")
		}
		body, err := hop.opts.SiteHealth()
		if err != nil {
			t.Fatal(err)
		}
		var projection map[string]any
		if err := json.Unmarshal(body, &projection); err != nil || projection["nodes"] == nil {
			t.Fatalf("site health %q: %v", body, err)
		}
		var items []map[string]any
		err = hop.opts.TierC(context.Background(), "dev-01", 5, func(page []map[string]any, _ bool) bool { items = append(items, page...); return true })
		if err != nil || len(items) != 1 || items[0]["proposal_id"] != "p-1" {
			t.Fatalf("Tier C items %v: %v", items, err)
		}
		if got := exports.LastTierCDecisionLogRequest(); got.DeviceID != "dev-01" || got.SinceMS != 5 || got.UntilMS != 0 {
			t.Fatalf("Tier C request %+v", got)
		}
	})
	o := hop.opts
	if o.Endpoint != "https://cloud.example" || o.ClientID != "gateway-site-a" || o.Secret != "hop-secret-0123456789abcdef0123456789abcdef" ||
		!o.WeeklyReport || len(o.Devices) != 1 || o.Devices[0] != "dev-01" {
		t.Fatalf("options %+v", o)
	}
	if o.Binding != nil {
		t.Fatalf("a site binding with lan_app disabled: %+v", o.Binding)
	}
	if len(deliverers) != 2 {
		t.Fatalf("deliverers %v, want the log and the hop", deliverers)
	}
	artifact := reporting.WeeklyReportArtifact{DeviceID: "dev-01", SiteName: "Site A", WindowEndMS: 1}
	if err := deliverers[1].Deliver(context.Background(), artifact); err != nil {
		t.Fatal(err)
	}
	want, _ := reporting.MarshalWeeklyReportPayload(artifact)
	if len(hop.reports) != 1 || string(hop.reports[0]) != string(want) {
		t.Fatalf("submitted %q, want %q", hop.reports, want)
	}
}

// TestCloudHopWithLanAppSendsTheBinding: with lan_app also enabled the hop
// reports lan_app's gateway, server key and device, and hands each stored
// answer's revocations to the gateway's set.
func TestCloudHopWithLanAppSendsTheBinding(t *testing.T) {
	setHopEnv(t)
	cfg := cloudHopConfig()
	certFile, keyFile := lanAppFiles(t)
	cfg.LanApp = lanAppConfig(certFile, keyFile)
	fb := newFakeBroker()
	deps := baseDeps(t, cfg, fb, &fakeProvider{healthy: true}, newFakeHeartbeat())
	deps.newRuntimeClient = func(brokerClient, ...runtimeclient.MQTTClientOption) (runtimeclient.Client, error) {
		return &runtimeclient.FakeClient{}, nil
	}
	deps.listenLanApp = func(string) (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }
	hop := &fakeCloudHop{started: make(chan struct{})}
	deps.newCloudHop = func(opts cloudhop.Options) (cloudHopSender, error) {
		hop.opts = opts
		return hop, nil
	}
	startUntilSubscribed(t, deps, fb, nil)
	identity, err := lanapp.LoadIdentity(cfg.LanApp)
	if err != nil {
		t.Fatal(err)
	}
	b := hop.opts.Binding
	if b == nil || b.GatewayID != "gateway-a" || b.DeviceID != "device-1" || b.GatewaySPKISHA256 != identity.SPKISHA256 || b.OnRevocations == nil {
		t.Fatalf("binding %+v", b)
	}
}

// TestCloudHopSecretSharedWithAnotherCredentialStopsTheStart: a hop secret
// equal to another credential's value, or empty, refuses the start before
// the hop is built, naming neither value.
func TestCloudHopSecretSharedWithAnotherCredentialStopsTheStart(t *testing.T) {
	for name, set := range map[string]func(t *testing.T){
		"evidence": func(t *testing.T) { t.Setenv("TEST_EVIDENCE_SECRET", " hop-secret-0123456789abcdef0123456789abcdef ") },
		"endpoint": func(t *testing.T) { t.Setenv("TEST_HOP_ENDPOINT", "hop-secret-0123456789abcdef0123456789abcdef") },
		"empty":    func(t *testing.T) { t.Setenv("TEST_HOP_SECRET", "") },
		"gw shared": func(t *testing.T) {
			t.Setenv(config.DefaultGatewayAuthSecretEnv, "hop-secret-0123456789abcdef0123456789abcdef")
		},
	} {
		t.Run(name, func(t *testing.T) {
			setHopEnv(t)
			set(t)
			cfg := cloudHopConfig()
			cfg.CloudHop.OtherSecretEnvs = []string{"TEST_EVIDENCE_SECRET", config.DefaultGatewayAuthSecretEnv}
			deps := baseDeps(t, cfg, newFakeBroker(), &fakeProvider{healthy: true}, newFakeHeartbeat())
			deps.newCloudHop = func(cloudhop.Options) (cloudHopSender, error) {
				t.Error("the hop was built with a refused secret")
				return nil, nil
			}
			err := runRefusedStart(t, deps)
			if err == nil || !strings.Contains(err.Error(), "cloud_hop.secret_env") || strings.Contains(err.Error(), "hop-secret") {
				t.Fatalf("runGateway = %v", err)
			}
		})
	}
}

// TestCloudHopComparesOnlyStringNames: through Load and runGateway, a
// numeric evidence.secret_env names nothing for rule 5 (gateway-config/v3
// cloud_hop), so a variable spelled as its digits is never compared with the
// hop secret; written as a string, the same name is compared and refuses the
// start.
func TestCloudHopComparesOnlyStringNames(t *testing.T) {
	const document = `gateway:
  broker_url: tcp://localhost:1883
  device_ids: [dev-01]
  state_directory: STATE
provider:
  name: echo
evidence:
  enabled: false
  secret_env: SECRET
cloud_hop:
  enabled: true
  endpoint_env: TEST_HOP_ENDPOINT
  client_id_env: TEST_HOP_CLIENT
  secret_env: TEST_HOP_SECRET
  weekly_report: false
  tier_c_decisions: false
  node_state: false
`
	start := func(t *testing.T, secretEnv string) (appDependencies, *fakeBroker, *fakeCloudHop) {
		t.Helper()
		setHopEnv(t)
		t.Setenv("613", "hop-secret-0123456789abcdef0123456789abcdef")
		path := filepath.Join(t.TempDir(), "gateway.yaml")
		doc := withStateDirectory(t, strings.Replace(document, "SECRET", secretEnv, 1))
		if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		fb := newFakeBroker()
		deps := baseDeps(t, config.Config{}, fb, &fakeProvider{healthy: true}, newFakeHeartbeat())
		deps.loadConfig = func(string) (config.Config, error) { return config.Load(path) }
		hop := &fakeCloudHop{started: make(chan struct{})}
		deps.newCloudHop = func(opts cloudhop.Options) (cloudHopSender, error) {
			hop.opts = opts
			return hop, nil
		}
		return deps, fb, hop
	}
	t.Run("number", func(t *testing.T) {
		deps, fb, hop := start(t, "613")
		startUntilSubscribed(t, deps, fb, func() {
			select {
			case <-hop.started:
			case <-time.After(eventBound):
				t.Fatal("the cloud hop did not start")
			}
		})
	})
	t.Run("string", func(t *testing.T) {
		deps, _, _ := start(t, `"613"`)
		err := runRefusedStart(t, deps)
		if err == nil || !strings.Contains(err.Error(), "cloud_hop.secret_env") || strings.Contains(err.Error(), "hop-secret") {
			t.Fatalf("runGateway = %v", err)
		}
	})
}

// TestCloudHopEndpointOutsideTheContractStopsTheStart: the real sender
// refuses an endpoint that is not an HTTPS origin, naming no value.
func TestCloudHopEndpointOutsideTheContractStopsTheStart(t *testing.T) {
	setHopEnv(t)
	t.Setenv("TEST_HOP_ENDPOINT", "https://cloud.example/v1")
	cfg := cloudHopConfig()
	deps := baseDeps(t, cfg, newFakeBroker(), &fakeProvider{healthy: true}, newFakeHeartbeat())
	deps.newCloudHop = defaultDependencies().newCloudHop
	err := runRefusedStart(t, deps)
	if err == nil || !strings.Contains(err.Error(), "HTTPS origin") || strings.Contains(err.Error(), "cloud.example") {
		t.Fatalf("runGateway = %v", err)
	}
}

// lockedBuffer is a log destination safe for the gateway's log goroutines.
type lockedBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestCloudHopNodeStateIsStatedNotSent: this release receives no node-state
// records, so with node_state enabled the start says so and the hop is
// still built for the other kinds.
func TestCloudHopNodeStateIsStatedNotSent(t *testing.T) {
	setHopEnv(t)
	cfg := cloudHopConfig()
	cfg.CloudHop.NodeState = true
	fb := newFakeBroker()
	deps := baseDeps(t, cfg, fb, &fakeProvider{healthy: true}, newFakeHeartbeat())
	logs := &lockedBuffer{}
	deps.logger = slog.New(slog.NewTextHandler(logs, nil))
	deps.newRuntimeClient = func(brokerClient, ...runtimeclient.MQTTClientOption) (runtimeclient.Client, error) {
		return &runtimeclient.FakeClient{}, nil
	}
	hop := &fakeCloudHop{started: make(chan struct{})}
	deps.newCloudHop = func(opts cloudhop.Options) (cloudHopSender, error) {
		hop.opts = opts
		return hop, nil
	}
	startUntilSubscribed(t, deps, fb, func() {
		select {
		case <-hop.started:
		case <-time.After(eventBound):
			t.Fatal("the cloud hop did not start")
		}
	})
	if !strings.Contains(logs.String(), "the node_state kind is enabled but this release does not receive node-state records; none is sent") {
		t.Fatalf("no statement that node_state is not sent in %q", logs.String())
	}
	if hop.opts.SiteHealth == nil || hop.opts.TierC == nil || !hop.opts.WeeklyReport {
		t.Fatalf("the other kinds were not wired: %+v", hop.opts)
	}
}

// TestAnInertCloudHopKeepsTheGatewayRunning: through config.Load and the real
// sender, an enabled hop with no kind it sends (node_state alone, or
// weekly_report with reporting disabled) runs until the gateway stops, and
// never stops it.
func TestAnInertCloudHopKeepsTheGatewayRunning(t *testing.T) {
	const document = `gateway:
  broker_url: tcp://localhost:1883
  device_ids: [dev-01]
  state_directory: STATE
provider:
  name: echo
cloud_hop:
  enabled: true
  endpoint_env: TEST_HOP_ENDPOINT
  client_id_env: TEST_HOP_CLIENT
  secret_env: TEST_HOP_SECRET
  site_health: false
  tier_c_decisions: false
  weekly_report: WEEKLY
  node_state: NODE
`
	for _, tc := range []struct{ name, weekly, node string }{
		{"node_state alone", "false", "true"},
		{"weekly_report with reporting disabled", "true", "false"},
		{"both, with reporting disabled", "true", "true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setHopEnv(t)
			path := filepath.Join(t.TempDir(), "gateway.yaml")
			doc := strings.NewReplacer("WEEKLY", tc.weekly, "NODE", tc.node).Replace(document)
			if err := os.WriteFile(path, []byte(withStateDirectory(t, doc)), 0o600); err != nil {
				t.Fatal(err)
			}
			fb := newFakeBroker()
			deps := baseDeps(t, config.Config{}, fb, &fakeProvider{healthy: true}, newFakeHeartbeat())
			deps.loadConfig = func(string) (config.Config, error) { return config.Load(path) }
			deps.newCloudHop = defaultDependencies().newCloudHop
			// The hop starts after the subscriptions; give it time to return
			// if it would.
			startUntilSubscribed(t, deps, fb, func() { time.Sleep(300 * time.Millisecond) })
		})
	}
}
