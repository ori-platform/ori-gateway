// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"github.com/ori-platform/ori-gateway/internal/lanapp"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/broker"
	"github.com/ori-platform/ori-gateway/internal/cloudhop"
	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
	"github.com/ori-platform/ori-gateway/internal/posture"
	"github.com/ori-platform/ori-gateway/internal/runtimeclient"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// fakeCloudHop records the options it was built with and every report
// submitted to it.
type fakeCloudHop struct {
	mu         sync.Mutex
	opts       cloudhop.Options
	nodeStates []submittedNodeState
	relayed    []submittedNodeState
	started    chan struct{}
	once       sync.Once
}

func (f *fakeCloudHop) Run(ctx context.Context) error {
	f.once.Do(func() { close(f.started) })
	<-ctx.Done()
	return nil
}

type submittedNodeState struct {
	device string
	record string
}

func (f *fakeCloudHop) SubmitRelayBatch(device string, batch []byte) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.relayed = append(f.relayed, submittedNodeState{device, string(batch)})
	return true
}

func (f *fakeCloudHop) SubmitNodeState(device string, record []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nodeStates = append(f.nodeStates, submittedNodeState{device, string(record)})
}

func (f *fakeCloudHop) submittedNodeStates() []submittedNodeState {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]submittedNodeState(nil), f.nodeStates...)
}

// TimeAssertion answers no time assertion, so pairing never qualifies time.
func (f *fakeCloudHop) TimeAssertion(context.Context, string) ([]byte, error) {
	return nil, cloudhop.ErrNoTimeAssertion
}

func cloudHopConfig() config.Config {
	cfg := validConfig()
	cfg.CloudHop = config.CloudHopConfig{
		Enabled: true, EndpointEnv: "TEST_HOP_ENDPOINT", ClientIDEnv: "TEST_HOP_CLIENT", SecretEnv: "TEST_HOP_SECRET",
		SiteHealth: true, TierCDecisions: true,
	}
	return cfg
}

func setHopEnv(t *testing.T) {
	t.Helper()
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

// TestATierCOnlyHopReadsThroughTheRuntimeExportClient: a hop that sends
// tier_c_decisions alone, with site health and the LAN surface off, still
// builds the runtime export client its Tier C rows are read through.
func TestATierCOnlyHopReadsThroughTheRuntimeExportClient(t *testing.T) {
	setHopEnv(t)
	cfg := cloudHopConfig()
	cfg.CloudHop.SiteHealth = false
	fb := newFakeBroker()
	deps := baseDeps(t, cfg, fb, &fakeProvider{healthy: true}, newFakeHeartbeat())
	exports := &runtimeclient.FakeClient{TierCDecisionItemRows: []map[string]any{{"proposal_id": "p-1"}}}
	built := false
	deps.newRuntimeClient = func(brokerClient, ...runtimeclient.MQTTClientOption) (runtimeclient.Client, error) {
		built = true
		return exports, nil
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
		var items []map[string]any
		err := hop.opts.TierC(context.Background(), "dev-01", 5, func(page []map[string]any, _ bool) bool { items = append(items, page...); return true })
		if err != nil || len(items) != 1 {
			t.Fatalf("Tier C items %v: %v", items, err)
		}
	})
	if !built || hop.opts.SiteHealth != nil {
		t.Fatalf("runtime client built %t, site health %v", built, hop.opts.SiteHealth != nil)
	}
}

// TestCloudHopEnabledWiresEachKind: enabled, the hop is built from its
// variables' values, runs under the supervisor, builds the site-health
// projection with the loopback server off, and reads Tier C items from the runtime export client.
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
		len(o.Devices) != 1 || o.Devices[0] != "dev-01" {
		t.Fatalf("options %+v", o)
	}
	if o.Binding != nil {
		t.Fatalf("a site binding with lan_app disabled: %+v", o.Binding)
	}
}

// TestCloudHopWithLanAppSendsTheBinding: with lan_app also enabled the hop
// reports lan_app's gateway, server key and device, and hands each stored
// answer's revocations to the pairing store.
func TestCloudHopWithLanAppSendsTheBinding(t *testing.T) {
	setHopEnv(t)
	cfg := cloudHopConfig()
	certFile, keyFile := lanAppFiles(t)
	cfg.LanApp = lanAppConfig(certFile, keyFile)
	cfg.Gateway.StateDirectory = filepath.Join(t.TempDir(), "gateway-state")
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
	// A stored answer, handed on while the gateway runs, reaches the
	// pairing store in the state directory before it applies
	// (lan-app-api/v2 *Revocation across restart*).
	var held []byte
	var heldErr error
	startUntilSubscribed(t, deps, fb, func() {
		hop.opts.Binding.OnRevocations([]cloudhop.Revocation{{CustomerID: "customer-a", IssuedBeforeMS: 1000}}, true)
		held, heldErr = os.ReadFile(filepath.Join(cfg.Gateway.StateDirectory, ".ori-lan-pairing-v2"))
	})
	identity, err := lanapp.LoadIdentity(cfg.LanApp)
	if err != nil {
		t.Fatal(err)
	}
	b := hop.opts.Binding
	if b == nil || b.GatewayID != "gateway-a" || b.DeviceID != "device-1" || b.GatewaySPKISHA256 != identity.SPKISHA256 || b.OnRevocations == nil {
		t.Fatalf("binding %+v", b)
	}
	if heldErr != nil || !strings.Contains(string(held), `"answer":{"revocations_complete":true,"revocations":{"customer-a":1000}}`) {
		t.Fatalf("the pairing store after a stored answer: %q %v", held, heldErr)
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
			t.Setenv(deviceSecretEnv("dev-01"), "hop-secret-0123456789abcdef0123456789abcdef")
		},
	} {
		t.Run(name, func(t *testing.T) {
			setHopEnv(t)
			set(t)
			cfg := cloudHopConfig()
			cfg.CloudHop.OtherSecretEnvs = []string{"TEST_EVIDENCE_SECRET", deviceSecretEnv("dev-01")}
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
  auth: {devices: {dev-01: {secret_env: ORI_TEST_GATEWAY_SECRET_DEV_01}}}
  state_directory: STATE
provider:
  name: echo
evidence:
  enabled: false
  secret_env: HOPSECRETENV
cloud_hop:
  enabled: true
  endpoint_env: TEST_HOP_ENDPOINT
  client_id_env: TEST_HOP_CLIENT
  secret_env: TEST_HOP_SECRET
  tier_c_decisions: false
  node_state: false
`
	start := func(t *testing.T, secretEnv string) (appDependencies, *fakeBroker, *fakeCloudHop) {
		t.Helper()
		setHopEnv(t)
		t.Setenv("613", "hop-secret-0123456789abcdef0123456789abcdef")
		path := filepath.Join(t.TempDir(), "gateway.yaml")
		doc := withStateDirectory(t, strings.Replace(document, "HOPSECRETENV", secretEnv, 1))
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

// TestCloudHopNodeStateRecordsAreReceivedAndSubmitted: with node_state
// enabled, each configured device's node-state topic is subscribed at QoS 1,
// a record that passes node-state/v1 Receiving reaches the hop as its exact
// bytes, and a replay of it does not.
func TestCloudHopNodeStateRecordsAreReceivedAndSubmitted(t *testing.T) {
	raw, err := specvectors.Read("node-state/vectors/node-state-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Records []struct {
			Name        string            `json:"name"`
			Record      string            `json:"record"`
			TopicDevice string            `json:"topic_device"`
			PinnedKeys  map[string]string `json:"pinned_keys"`
		} `json:"records"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	valid := corpus.Records[0]
	if valid.Name != "valid" {
		t.Fatalf("the corpus's first record is %q, not valid", valid.Name)
	}
	key, rule := posture.ParsePin(valid.PinnedKeys[valid.TopicDevice])
	if rule != "" {
		t.Fatal(rule)
	}
	setHopEnv(t)
	cfg := cloudHopConfig()
	cfg.CloudHop.NodeState = true
	cfg.Gateway.DeviceIDs = []string{valid.TopicDevice}
	cfg.Gateway.StateDirectory = filepath.Join(t.TempDir(), "gateway-state")
	cfg.Posture = config.PostureConfig{RuntimeKeys: map[string]posture.Key{valid.TopicDevice: key}}
	fb := newFakeBroker()
	deps := baseDeps(t, cfg, fb, &fakeProvider{healthy: true}, newFakeHeartbeat())
	deps.newRuntimeClient = func(brokerClient, ...runtimeclient.MQTTClientOption) (runtimeclient.Client, error) {
		return &runtimeclient.FakeClient{}, nil
	}
	hop := &fakeCloudHop{started: make(chan struct{})}
	deps.newCloudHop = func(opts cloudhop.Options) (cloudHopSender, error) {
		hop.opts = opts
		return hop, nil
	}
	topic := "ori/" + valid.TopicDevice + "/runtime/node-state"
	startUntilSubscribed(t, deps, fb, func() {
		deadline := time.Now().Add(eventBound)
		for fb.handlerFor(topic) == nil {
			if time.Now().After(deadline) {
				t.Fatal("the node-state topic was never subscribed")
			}
			time.Sleep(10 * time.Millisecond)
		}
		fb.mu.Lock()
		qos := fb.subscribeQoSByTopic[topic]
		fb.mu.Unlock()
		if qos != broker.QoSNodeState || !hop.opts.NodeState {
			t.Fatalf("subscribed at QoS %d with NodeState %v", qos, hop.opts.NodeState)
		}
		fb.handlerFor(topic)(topic, []byte(valid.Record))
		fb.handlerFor(topic)(topic, []byte(valid.Record))
		got := hop.submittedNodeStates()
		if len(got) != 1 || got[0].device != valid.TopicDevice || got[0].record != valid.Record {
			t.Fatalf("submitted %d records, want the record's exact bytes once", len(got))
		}
	})
}

// TestCloudHopWithoutNodeStateSubscribesNoNodeStateTopic: a gateway that
// does not send the node_state kind receives no node-state record.
func TestCloudHopWithoutNodeStateSubscribesNoNodeStateTopic(t *testing.T) {
	setHopEnv(t)
	cfg := cloudHopConfig()
	cfg.CloudHop.NodeState = false
	fb := newFakeBroker()
	deps := baseDeps(t, cfg, fb, &fakeProvider{healthy: true}, newFakeHeartbeat())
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
	fb.mu.Lock()
	defer fb.mu.Unlock()
	for _, topic := range fb.subscribeTopics {
		if strings.HasSuffix(topic, "/runtime/node-state") {
			t.Fatalf("subscribed %s with node_state disabled", topic)
		}
	}
}

// TestAnInertCloudHopKeepsTheGatewayRunning: through config.Load and the real
// sender, an enabled hop with no kind it sends (node_state alone, with no
// record accepted) runs until the gateway stops, and never stops it.
func TestAnInertCloudHopKeepsTheGatewayRunning(t *testing.T) {
	const document = `gateway:
  broker_url: tcp://localhost:1883
  device_ids: [dev-01]
  auth: {devices: {dev-01: {secret_env: ORI_TEST_GATEWAY_SECRET_DEV_01}}}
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
  node_state: true
`
	setHopEnv(t)
	path := filepath.Join(t.TempDir(), "gateway.yaml")
	if err := os.WriteFile(path, []byte(withStateDirectory(t, document)), 0o600); err != nil {
		t.Fatal(err)
	}
	fb := newFakeBroker()
	deps := baseDeps(t, config.Config{}, fb, &fakeProvider{healthy: true}, newFakeHeartbeat())
	deps.loadConfig = func(string) (config.Config, error) { return config.Load(path) }
	deps.newCloudHop = defaultDependencies().newCloudHop
	// The hop starts after the subscriptions; give it time to return if it
	// would.
	startUntilSubscribed(t, deps, fb, func() { time.Sleep(300 * time.Millisecond) })
}

// TestCloudHopRelaysEachDevicesBatchesAndCarriesTheAnswer: with the hop
// enabled, each configured device's relay batch topic is subscribed at QoS
// 1; a signed batch reaches the hop as its decoded bytes, and a stored
// answer the hop hands on is published on that device's acceptance topic
// as an envelope signed under that device's secret, carrying its exact
// bytes.
func TestCloudHopRelaysEachDevicesBatchesAndCarriesTheAnswer(t *testing.T) {
	setHopEnv(t)
	cfg := cloudHopConfig()
	cfg.CloudHop.SiteHealth, cfg.CloudHop.TierCDecisions = false, false
	cfg.Gateway.DeviceIDs = []string{"dev-01", "dev-02"}
	fb := newFakeBroker()
	deps := baseDeps(t, cfg, fb, &fakeProvider{healthy: true}, newFakeHeartbeat())
	hop := &fakeCloudHop{started: make(chan struct{})}
	deps.newCloudHop = func(opts cloudhop.Options) (cloudHopSender, error) {
		hop.opts = opts
		return hop, nil
	}
	batch := `{"device_id":"dev-02","records":[],"v":1}`
	topic := "ori/dev-02/relay/batch"
	startUntilSubscribed(t, deps, fb, func() {
		deadline := time.Now().Add(eventBound)
		for fb.handlerFor(topic) == nil || fb.handlerFor("ori/dev-01/relay/batch") == nil {
			if time.Now().After(deadline) {
				t.Fatal("the relay batch topics were never subscribed")
			}
			time.Sleep(10 * time.Millisecond)
		}
		fb.mu.Lock()
		qos := fb.subscribeQoSByTopic[topic]
		fb.mu.Unlock()
		if qos != broker.QoSRelay || len(hop.opts.RelayDevices) != 2 || hop.opts.RelayAnswer == nil {
			t.Fatalf("subscribed at QoS %d with relay devices %v", qos, hop.opts.RelayDevices)
		}
		payload := map[string]any{"batch_b64": base64.StdEncoding.EncodeToString([]byte(batch)), "device_id": "dev-02"}
		auth, err := mqttauth.Sign(payload, contracts.RelayBatchMessageType, "dev-02", "", defaultTestNow.UnixMilli(), deviceSecretValue(defaultTestGatewaySecret, "dev-02"))
		if err != nil {
			t.Fatal(err)
		}
		payload["auth"] = auth
		fb.handlerFor(topic)(topic, mustJSON(t, payload))
		hop.mu.Lock()
		relayed := append([]submittedNodeState(nil), hop.relayed...)
		hop.mu.Unlock()
		if len(relayed) != 1 || relayed[0].device != "dev-02" || relayed[0].record != batch {
			t.Fatalf("relayed %v, want the batch's exact bytes once", relayed)
		}
		answer := []byte(`{"acceptance_b64":"","v":1}`)
		hop.opts.RelayAnswer(context.Background(), "dev-02", answer)
		fb.mu.Lock()
		var out []publishedMessage
		for _, m := range fb.published {
			if m.topic == "ori/dev-02/relay/acceptance" {
				out = append(out, m)
			}
		}
		fb.mu.Unlock()
		if len(out) != 1 || out[0].qos != broker.QoSRelay || out[0].retain {
			t.Fatalf("published %+v", out)
		}
		var got map[string]any
		if err := json.Unmarshal(out[0].payload, &got); err != nil {
			t.Fatal(err)
		}
		wantAuth, err := mqttauth.Sign(map[string]any{"answer_b64": got["answer_b64"], "device_id": "dev-02"},
			contracts.RelayAcceptanceMessageType, "dev-02", "", int64(got["auth"].(map[string]any)["signed_at_ms"].(float64)),
			deviceSecretValue(defaultTestGatewaySecret, "dev-02"))
		if err != nil || got["auth"].(map[string]any)["signature"] != wantAuth.Signature {
			t.Fatalf("the acceptance is not signed under dev-02's secret: %v", err)
		}
		decoded, _ := base64.StdEncoding.DecodeString(got["answer_b64"].(string))
		if string(decoded) != string(answer) {
			t.Fatalf("answer_b64 decodes to %q", decoded)
		}
	})
}

// TestCloudHopDisabledSubscribesNoRelayTopic: with the hop off, no relay
// batch topic is subscribed (GW-7).
func TestCloudHopDisabledSubscribesNoRelayTopic(t *testing.T) {
	fb := newFakeBroker()
	deps := baseDeps(t, validConfig(), fb, &fakeProvider{healthy: true}, newFakeHeartbeat())
	startUntilSubscribed(t, deps, fb, nil)
	fb.mu.Lock()
	defer fb.mu.Unlock()
	for _, topic := range fb.subscribeTopics {
		if strings.Contains(topic, "/relay/") {
			t.Fatalf("subscribed %s with the hop disabled", topic)
		}
	}
}
