// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/broker"
	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/enrichment"
	"github.com/ori-platform/ori-gateway/internal/evidence/courier"
	"github.com/ori-platform/ori-gateway/internal/fleet"
	"github.com/ori-platform/ori-gateway/internal/heartbeat"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
	"github.com/ori-platform/ori-gateway/internal/provider"
	"github.com/ori-platform/ori-gateway/internal/reporting"
	"github.com/ori-platform/ori-gateway/internal/runtimeclient"
	"github.com/ori-platform/ori-gateway/internal/sim"
	"github.com/ori-platform/ori-gateway/internal/site"
	"github.com/ori-platform/ori-gateway/internal/webhookbridge"
)

type fakeBroker struct {
	mu sync.Mutex

	connectErr          error
	subscribeErr        error
	subscribeErrByTopic map[string]error
	disconnectErr       error
	publishErr          error

	connected    bool
	disconnected bool

	subscribeTopic      string
	subscribeQoS        byte
	handler             broker.MessageHandler
	subscribeTopics     []string
	subscribeQoSByTopic map[string]byte
	handlers            map[string]broker.MessageHandler

	published []publishedMessage

	subscribedOnce   sync.Once
	disconnectedOnce sync.Once
	subscribed       chan struct{}
	disconnectedCh   chan struct{}
}

type publishedMessage struct {
	topic   string
	qos     byte
	retain  bool
	payload []byte
}

type subscribeEventBroker struct {
	*fakeBroker
	onSubscribe func()
}

func (b *subscribeEventBroker) Subscribe(ctx context.Context, topic string, qos byte, handler broker.MessageHandler) error {
	if b.onSubscribe != nil {
		b.onSubscribe()
	}
	return b.fakeBroker.Subscribe(ctx, topic, qos, handler)
}

func newFakeBroker() *fakeBroker {
	return &fakeBroker{
		subscribeQoSByTopic: map[string]byte{},
		handlers:            map[string]broker.MessageHandler{},
		subscribed:          make(chan struct{}),
		disconnectedCh:      make(chan struct{}),
	}
}

func (b *fakeBroker) Connect(context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.connectErr != nil {
		return b.connectErr
	}
	b.connected = true
	return nil
}

func (b *fakeBroker) Disconnect(context.Context) error {
	b.mu.Lock()
	b.disconnected = true
	err := b.disconnectErr
	b.mu.Unlock()
	b.disconnectedOnce.Do(func() { close(b.disconnectedCh) })
	return err
}

func (b *fakeBroker) Subscribe(ctx context.Context, topic string, qos byte, handler broker.MessageHandler) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.subscribeErr != nil {
		return b.subscribeErr
	}
	if err := b.subscribeErrByTopic[topic]; err != nil {
		return err
	}
	// The real client's rule: a topic with no payload maximum is never
	// subscribed, so a subscription added without one fails every app test.
	if err := broker.CheckSubscription(topic); err != nil {
		return err
	}
	// As the real client does: the subscription's admission runs for each
	// message before its handler, which owns what the admission reserved.
	if admit := broker.AdmitFrom(ctx); admit != nil {
		inner := handler
		handler = func(topic string, payload []byte) {
			if _, ok := admit(topic); ok {
				inner(topic, payload)
			}
		}
	}
	b.subscribeTopic = topic
	b.subscribeQoS = qos
	b.handler = handler
	b.subscribeTopics = append(b.subscribeTopics, topic)
	b.subscribeQoSByTopic[topic] = qos
	b.handlers[topic] = handler
	b.subscribedOnce.Do(func() { close(b.subscribed) })
	return nil
}

func (b *fakeBroker) Publish(_ context.Context, topic string, qos byte, retain bool, payload []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.publishErr != nil {
		return b.publishErr
	}
	b.published = append(b.published, publishedMessage{
		topic:   topic,
		qos:     qos,
		retain:  retain,
		payload: append([]byte(nil), payload...),
	})
	return nil
}

func (b *fakeBroker) currentHandler() broker.MessageHandler {
	return b.handlerFor(contracts.GatewayReasoningRequestTopicFilter)
}

func (b *fakeBroker) handlerFor(topic string) broker.MessageHandler {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.handlers[topic]
}

func (b *fakeBroker) publishedResponse(t *testing.T) contracts.ReasoningResponse {
	t.Helper()
	deadline := time.Now().Add(eventBound)
	for time.Now().Before(deadline) {
		var payload []byte
		b.mu.Lock()
		for _, msg := range b.published {
			if msg.topic == "ori/site-a/reasoning/response" {
				payload = append([]byte(nil), msg.payload...)
				break
			}
		}
		b.mu.Unlock()
		if payload != nil {
			var resp contracts.ReasoningResponse
			if err := json.Unmarshal(payload, &resp); err != nil {
				t.Fatal(err)
			}
			return resp
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for reasoning response")
	return contracts.ReasoningResponse{}
}

type fakeProvider struct {
	mu       sync.Mutex
	healthy  bool
	requests []contracts.ReasoningRequest
}

func (p *fakeProvider) Name() string { return "fake-provider" }

func (p *fakeProvider) Healthy(context.Context) bool { return p.healthy }

func (p *fakeProvider) Reason(_ context.Context, req contracts.ReasoningRequest) (contracts.ReasoningResponse, error) {
	p.mu.Lock()
	p.requests = append(p.requests, req)
	p.mu.Unlock()
	return contracts.ReasoningResponse{
		RequestID:  req.RequestID,
		Text:       "reasoned",
		Model:      "fake-provider",
		TokensUsed: 1,
		LatencyMS:  2,
		Confidence: 0.8,
		ActionTier: req.ActionTierHint,
	}, nil
}

type fakeTierCEnrichmentProvider struct {
	mu       sync.Mutex
	requests []contracts.TierCEnrichmentRequest
	response contracts.TierCEnrichmentResponse
	err      error
}

func (p *fakeTierCEnrichmentProvider) EnrichTierC(_ context.Context, req contracts.TierCEnrichmentRequest) (contracts.TierCEnrichmentResponse, error) {
	p.mu.Lock()
	p.requests = append(p.requests, req)
	p.mu.Unlock()
	if p.err != nil {
		return contracts.TierCEnrichmentResponse{}, p.err
	}
	if p.response.Explanation != "" || p.response.Error != nil {
		return p.response, nil
	}
	return contracts.TierCEnrichmentResponse{
		Explanation:                "This action needs operator approval.",
		EstimatedImpact:            "Could reduce peak load.",
		RecommendedOperatorContext: "Confirm whether occupants are still present.",
		Provider:                   "fake-reporting",
		Model:                      "fake-model",
	}, nil
}

type fakeReportingProvider struct {
	mu     sync.Mutex
	inputs []reporting.WeeklyReportInput
}

func (p *fakeReportingProvider) GenerateWeeklyReport(_ context.Context, input reporting.WeeklyReportInput) (reporting.ProviderReport, error) {
	p.mu.Lock()
	p.inputs = append(p.inputs, input)
	p.mu.Unlock()
	return reporting.ProviderReport{Text: "report", Provider: "fake", Model: "fake-model"}, nil
}

type fakeWeeklyReportRunner struct {
	started chan struct{}
	once    sync.Once
	err     error
}

func newFakeWeeklyReportRunner() *fakeWeeklyReportRunner {
	return &fakeWeeklyReportRunner{started: make(chan struct{})}
}

func (r *fakeWeeklyReportRunner) Run(ctx context.Context) error {
	r.once.Do(func() { close(r.started) })
	if r.err != nil {
		return r.err
	}
	<-ctx.Done()
	return ctx.Err()
}

type fakeHeartbeat struct {
	started              chan struct{}
	once                 sync.Once
	err                  error
	returnNil            bool
	returnNilAfterCancel bool
	// stopped makes Publishing report that heartbeats have stopped.
	stopped atomic.Bool
}

func (h *fakeHeartbeat) Publishing() bool { return !h.stopped.Load() }

type fakeWebhookBridge struct {
	started   chan struct{}
	once      sync.Once
	err       error
	returnNil bool
}

func newFakeHeartbeat() *fakeHeartbeat {
	return &fakeHeartbeat{started: make(chan struct{})}
}

func newFakeWebhookBridge() *fakeWebhookBridge {
	return &fakeWebhookBridge{started: make(chan struct{})}
}

func (h *fakeHeartbeat) Run(ctx context.Context) error {
	h.once.Do(func() { close(h.started) })
	if h.err != nil {
		return h.err
	}
	if h.returnNil {
		return nil
	}
	<-ctx.Done()
	if h.returnNilAfterCancel {
		return nil
	}
	return ctx.Err()
}

func (b *fakeWebhookBridge) Run(ctx context.Context) error {
	b.once.Do(func() { close(b.started) })
	if b.err != nil {
		return b.err
	}
	if b.returnNil {
		return nil
	}
	<-ctx.Done()
	return ctx.Err()
}

func validConfig() config.Config {
	return config.Config{
		Gateway: config.GatewayConfig{
			BrokerURL:          "tcp://localhost:1883",
			DeviceIDs:          []string{"dev-01"},
			HeartbeatIntervalS: 30,
		},
		Provider: config.ProviderConfig{
			Name:      config.ProviderEcho,
			TimeoutMS: 1000,
		},
		SIM:        config.SIMConfig{Enabled: false},
		Fleet:      config.FleetConfig{Enabled: false},
		SiteHealth: config.SiteHealthConfig{Enabled: false},
	}
}

func validRequestPayload(t *testing.T) []byte {
	t.Helper()
	payload, err := json.Marshal(contracts.ReasoningRequest{
		RequestID:      "req-1",
		DeviceID:       "site-a",
		SensorType:     "current_clamp",
		TriggerName:    "overcurrent",
		Prompt:         "Explain anomaly.",
		ActionTierHint: contracts.ActionTierC,
		TimeoutMS:      1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func baseDeps(t *testing.T, cfg config.Config, fb *fakeBroker, fp *fakeProvider, hb *fakeHeartbeat) appDependencies {
	t.Helper()
	// Every gateway keeps a state directory (gateway-config/v2
	// gateway.state_directory, required); a test that names none gets its own.
	if cfg.Gateway.StateDirectory == "" {
		cfg.Gateway.StateDirectory = filepath.Join(t.TempDir(), "state")
	}
	return appDependencies{
		loadConfig: func(path string) (config.Config, error) {
			if path != "gateway.yaml" {
				return config.Config{}, fmt.Errorf("config path = %q", path)
			}
			return cfg, nil
		},
		newProvider: func(config.ProviderConfig) (provider.Provider, error) {
			return fp, nil
		},
		newTierCEnrichmentProvider: func(config.ReportingConfig) (enrichment.Provider, error) {
			return &fakeTierCEnrichmentProvider{}, nil
		},
		newReportingProvider: func(config.ReportingConfig) (reporting.Provider, error) {
			return &fakeReportingProvider{}, nil
		},
		newBroker: func(broker.Options) (brokerClient, error) {
			return fb, nil
		},
		newSIM: func(cfg config.SIMConfig, opts sim.Options) (*sim.Client, error) {
			if opts.Probe != nil {
				return nil, errors.New("main wiring must not inject SIM probe in disabled path")
			}
			return sim.New(cfg, opts)
		},
		newFleet: func(cfg config.FleetConfig, opts fleet.Options) (*fleet.Client, error) {
			if opts.Credential != nil || opts.Health != nil {
				return nil, errors.New("main wiring must not inject fleet network/auth hooks in disabled path")
			}
			return fleet.New(cfg, opts)
		},
		newWebhookBridge: func(cfg config.WebhookBridgeConfig, opts webhookbridge.Options) (webhookBridgeRunner, error) {
			if !cfg.Enabled {
				return nil, errors.New("webhook bridge should not be constructed when disabled")
			}
			return newFakeWebhookBridge(), nil
		},
		newWeeklyReportRunner: func(*reporting.WeeklyReportGenerator, reporting.WeeklyReportRequest, reporting.Schedule, reporting.RunnerOptions) (weeklyReportRunner, error) {
			return newFakeWeeklyReportRunner(), nil
		},
		newSiteRegistry: site.NewRegistry,
		newHeartbeat: func(
			heartbeat.PublishFunc,
			heartbeat.ProviderStatus,
			heartbeat.SIMStatus,
			heartbeat.Options,
		) (heartbeatRunner, error) {
			return hb, nil
		},
		// No test process ends: a test that expects the exit replaces this.
		exitProcess: func(code int) { t.Errorf("the gateway ended the process with status %d", code) },
		logger:      slog.Default(),
		now: func() time.Time {
			return time.Unix(1_700_000_000, 0)
		},
	}
}

func TestHeartbeatAuthFromConfigReadsEnvSecret(t *testing.T) {
	t.Setenv("CUSTOM_GATEWAY_SECRET", "site-local-secret")

	auth, err := heartbeatAuthFromConfig(config.GatewayAuthConfig{
		Enabled:         true,
		SharedSecretEnv: "CUSTOM_GATEWAY_SECRET",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !auth.Enabled || auth.SharedSecret != "site-local-secret" {
		t.Fatalf("unexpected auth config: %#v", auth)
	}
}

func TestHeartbeatAuthFromConfigFailsWhenEnvSecretMissing(t *testing.T) {
	t.Setenv("MISSING_GATEWAY_SECRET", "")

	_, err := heartbeatAuthFromConfig(config.GatewayAuthConfig{
		Enabled:         true,
		SharedSecretEnv: "MISSING_GATEWAY_SECRET",
	})
	if err == nil {
		t.Fatal("expected missing env secret error")
	}
	if !strings.Contains(err.Error(), "MISSING_GATEWAY_SECRET") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestGatewayAuthSecretPassesToHeartbeatOptions(t *testing.T) {
	t.Setenv("CUSTOM_GATEWAY_SECRET", "site-local-secret")
	cfg := validConfig()
	cfg.Gateway.Auth = config.GatewayAuthConfig{
		Enabled:         true,
		SharedSecretEnv: "CUSTOM_GATEWAY_SECRET",
	}
	cfg.Gateway.StateDirectory = filepath.Join(t.TempDir(), "gateway-state")
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	deps := baseDeps(t, cfg, fb, fp, hb)
	var captured heartbeat.AuthConfig
	deps.newHeartbeat = func(
		_ heartbeat.PublishFunc,
		_ heartbeat.ProviderStatus,
		_ heartbeat.SIMStatus,
		opts heartbeat.Options,
	) (heartbeatRunner, error) {
		captured = opts.Auth
		return hb, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, "gateway.yaml", deps) }()
	select {
	case <-fb.subscribed:
	case <-time.After(eventBound):
		t.Fatal("gateway did not subscribe")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runGateway: %v", err)
		}
	case <-time.After(eventBound):
		t.Fatal("gateway did not stop")
	}
	if !captured.Enabled || captured.SharedSecret != "site-local-secret" {
		t.Fatalf("heartbeat auth = %#v", captured)
	}
}

func TestGatewayAuthMissingSecretStopsBeforeHeartbeat(t *testing.T) {
	t.Setenv("CUSTOM_GATEWAY_SECRET", "")
	cfg := validConfig()
	cfg.Gateway.Auth = config.GatewayAuthConfig{
		Enabled:         true,
		SharedSecretEnv: "CUSTOM_GATEWAY_SECRET",
	}
	cfg.Gateway.StateDirectory = filepath.Join(t.TempDir(), "gateway-state")
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	deps := baseDeps(t, cfg, fb, fp, hb)
	heartbeatCalled := false
	deps.newHeartbeat = func(
		heartbeat.PublishFunc,
		heartbeat.ProviderStatus,
		heartbeat.SIMStatus,
		heartbeat.Options,
	) (heartbeatRunner, error) {
		heartbeatCalled = true
		return hb, nil
	}

	err := runGateway(context.Background(), "gateway.yaml", deps)
	if err == nil || !strings.Contains(err.Error(), "CUSTOM_GATEWAY_SECRET") {
		t.Fatalf("unexpected error: %v", err)
	}
	if heartbeatCalled {
		t.Fatal("heartbeat should not be constructed when auth secret is missing")
	}
}

func TestMainStartupMissingConfig(t *testing.T) {
	providerCalled := false
	err := runGateway(context.Background(), "missing.yaml", appDependencies{
		loadConfig: func(string) (config.Config, error) {
			return config.Config{}, errors.New("missing config")
		},
		newProvider: func(config.ProviderConfig) (provider.Provider, error) {
			providerCalled = true
			return nil, nil
		},
	})
	if err == nil {
		t.Fatal("expected missing config error")
	}
	if providerCalled {
		t.Fatal("provider should not be constructed after config load failure")
	}
}

func TestGatewayStartupProviderFailureStopsBeforeBroker(t *testing.T) {
	brokerCalled := false
	cfg := validConfig()
	cfg.Gateway.StateDirectory = filepath.Join(t.TempDir(), "state")
	err := runGateway(context.Background(), "gateway.yaml", appDependencies{
		loadConfig: func(string) (config.Config, error) {
			return cfg, nil
		},
		newProvider: func(config.ProviderConfig) (provider.Provider, error) {
			return nil, errors.New("provider failed")
		},
		newBroker: func(broker.Options) (brokerClient, error) {
			brokerCalled = true
			return nil, nil
		},
	})
	if err == nil || !strings.Contains(err.Error(), "construct provider") {
		t.Fatalf("unexpected error: %v", err)
	}
	if brokerCalled {
		t.Fatal("broker should not be constructed after provider failure")
	}
}

func TestGatewayStartupConnectFailureStopsBeforeOptionalModules(t *testing.T) {
	fb := newFakeBroker()
	fb.connectErr = errors.New("connect failed")
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	simCalled := false
	fleetCalled := false
	deps := baseDeps(t, validConfig(), fb, fp, hb)
	deps.newSIM = func(config.SIMConfig, sim.Options) (*sim.Client, error) {
		simCalled = true
		return nil, nil
	}
	deps.newFleet = func(config.FleetConfig, fleet.Options) (*fleet.Client, error) {
		fleetCalled = true
		return nil, nil
	}

	err := runGateway(context.Background(), "gateway.yaml", deps)
	if err == nil || !strings.Contains(err.Error(), "connect broker") {
		t.Fatalf("unexpected error: %v", err)
	}
	if simCalled {
		t.Fatal("SIM should not be constructed after broker connect failure")
	}
	if fleetCalled {
		t.Fatal("fleet should not be constructed after broker connect failure")
	}
}

func TestGatewayStartupSubscribeFailureCancelsHeartbeatAndDisconnects(t *testing.T) {
	fb := newFakeBroker()
	fb.subscribeErr = errors.New("subscribe failed")
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()

	err := runGateway(context.Background(), "gateway.yaml", baseDeps(t, validConfig(), fb, fp, hb))
	if err == nil || !strings.Contains(err.Error(), "subscribe reasoning requests") {
		t.Fatalf("unexpected error: %v", err)
	}
	select {
	case <-fb.disconnectedCh:
	case <-time.After(eventBound):
		t.Fatal("broker should be disconnected after subscribe failure")
	}
}

func TestGatewayStartupRuntimeHeartbeatSubscribeFailureCancelsHeartbeatAndDisconnects(t *testing.T) {
	fb := newFakeBroker()
	fb.subscribeErrByTopic = map[string]error{
		"ori/dev-01/runtime/heartbeat": errors.New("runtime heartbeat subscribe failed"),
	}
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()

	err := runGateway(context.Background(), "gateway.yaml", baseDeps(t, validConfig(), fb, fp, hb))
	if err == nil || !strings.Contains(err.Error(), "subscribe runtime node heartbeats") {
		t.Fatalf("unexpected error: %v", err)
	}
	select {
	case <-fb.disconnectedCh:
	case <-time.After(eventBound):
		t.Fatal("broker should be disconnected after runtime heartbeat subscribe failure")
	}
}

func TestGatewayHeartbeatFailureReturnsError(t *testing.T) {
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := &fakeHeartbeat{
		started: make(chan struct{}),
		err:     errors.New("heartbeat failed"),
	}

	err := runGateway(context.Background(), "gateway.yaml", baseDeps(t, validConfig(), fb, fp, hb))
	if err == nil || !strings.Contains(err.Error(), "heartbeat stopped") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestGracefulShutdown(t *testing.T) {
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() {
		done <- runGateway(ctx, "gateway.yaml", baseDeps(t, validConfig(), fb, fp, hb))
	}()

	select {
	case <-fb.subscribed:
	case <-time.After(eventBound):
		t.Fatal("gateway did not subscribe")
	}
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runGateway returned %v", err)
		}
	case <-time.After(eventBound):
		t.Fatal("gateway did not stop after cancellation")
	}
	select {
	case <-fb.disconnectedCh:
	default:
		t.Fatal("broker was not disconnected")
	}
}

func TestMainWiresDispatcher(t *testing.T) {
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)

	go func() {
		done <- runGateway(ctx, "gateway.yaml", baseDeps(t, validConfig(), fb, fp, hb))
	}()

	select {
	case <-fb.subscribed:
	case <-time.After(eventBound):
		t.Fatal("gateway did not subscribe")
	}
	fb.mu.Lock()
	if _, ok := fb.handlers[contracts.GatewayReasoningRequestTopicFilter]; !ok {
		t.Fatalf("missing reasoning subscription, got topics %v", fb.subscribeTopics)
	}
	if fb.subscribeQoSByTopic[contracts.GatewayReasoningRequestTopicFilter] != broker.QoSReasoning {
		t.Fatalf("reasoning subscribe qos = %d", fb.subscribeQoSByTopic[contracts.GatewayReasoningRequestTopicFilter])
	}
	fb.mu.Unlock()

	handler := fb.currentHandler()
	if handler == nil {
		t.Fatal("missing subscription handler")
	}
	handler("ori/site-a/reasoning/request", validRequestPayload(t))
	resp := fb.publishedResponse(t)
	if resp.RequestID != "req-1" || resp.ActionTier != contracts.ActionTierC {
		t.Fatalf("unexpected response: %#v", resp)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runGateway returned %v", err)
		}
	case <-time.After(eventBound):
		t.Fatal("gateway did not stop")
	}
}

func TestMainEscalatesRepeatedRequestHandlerFailures(t *testing.T) {
	fb := newFakeBroker()
	fb.publishErr = errors.New("broker disconnected")
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	ctx := t.Context()
	done := make(chan error, 1)

	go func() {
		done <- runGateway(ctx, "gateway.yaml", baseDeps(t, validConfig(), fb, fp, hb))
	}()
	select {
	case <-fb.subscribed:
	case <-time.After(eventBound):
		t.Fatal("gateway did not subscribe")
	}
	handler := fb.currentHandler()
	if handler == nil {
		t.Fatal("missing subscription handler")
	}
	// Distinct requests: requests now run concurrently, and the dispatcher
	// refuses a request_id already in flight.
	for i := range defaultRequestFailureLimit {
		req := contracts.ReasoningRequest{
			RequestID: fmt.Sprintf("req-%d", i), DeviceID: "site-a", SensorType: "current_clamp",
			TriggerName: "overcurrent", Prompt: "Explain anomaly.", ActionTierHint: contracts.ActionTierC, TimeoutMS: 1000,
		}
		handler("ori/site-a/reasoning/request", mustJSON(t, req))
	}

	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "reasoning request failure limit reached") {
			t.Fatalf("unexpected error: %v", err)
		}
	case <-time.After(eventBound):
		t.Fatal("gateway did not escalate repeated request failures")
	}
	// runGateway joined every request it admitted before returning. That a
	// request after the decision is refused before the escalation is noticed
	// is TestTheFailureLimitStopsEveryAdmissionBeforeTheGatewayNoticesIt's.
	fp.mu.Lock()
	answered := len(fp.requests)
	fp.mu.Unlock()
	if answered != defaultRequestFailureLimit {
		t.Fatalf("the provider saw %d requests, want %d", answered, defaultRequestFailureLimit)
	}
}

func TestMainStartsHeartbeatBeforeSubscribe(t *testing.T) {
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	var mu sync.Mutex
	var events []string
	deps := baseDeps(t, validConfig(), fb, fp, hb)
	deps.newHeartbeat = func(
		heartbeat.PublishFunc,
		heartbeat.ProviderStatus,
		heartbeat.SIMStatus,
		heartbeat.Options,
	) (heartbeatRunner, error) {
		mu.Lock()
		events = append(events, "heartbeat")
		mu.Unlock()
		return hb, nil
	}
	deps.newBroker = func(broker.Options) (brokerClient, error) {
		return &subscribeEventBroker{
			fakeBroker: fb,
			onSubscribe: func() {
				mu.Lock()
				events = append(events, "subscribe")
				mu.Unlock()
			},
		}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)

	go func() {
		done <- runGateway(ctx, "gateway.yaml", deps)
	}()
	select {
	case <-fb.subscribed:
	case <-time.After(eventBound):
		t.Fatal("gateway did not subscribe")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runGateway returned %v", err)
		}
	case <-time.After(eventBound):
		t.Fatal("gateway did not stop")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(events) < 2 || events[0] != "heartbeat" || events[1] != "subscribe" {
		t.Fatalf("startup events = %v, want heartbeat before subscribe", events)
	}
}

func TestEvidenceUsesDedicatedPersistentBrokerSession(t *testing.T) {
	t.Setenv("GATEWAY_ENVELOPE", "runtime-gateway-envelope-secret")
	t.Setenv("GATEWAY_CUSTODY", "gateway-custody-secret-with-at-least-32-bytes")
	t.Setenv("EVIDENCE_ENDPOINT", "https://evidence.invalid/v1/evidence/artifacts")
	t.Setenv("EVIDENCE_CLIENT", "site-gateway-a")
	t.Setenv("EVIDENCE_SECRET", "evidence-ingest-secret-with-at-least-32-bytes")
	cfg := validConfig()
	cfg.Gateway.Auth = config.GatewayAuthConfig{Enabled: true, SharedSecretEnv: "GATEWAY_ENVELOPE"}
	cfg.Gateway.StateDirectory = filepath.Join(t.TempDir(), "gateway-state")
	cfg.Gateway.Custody = config.GatewayCustodyConfig{SecretEnv: "GATEWAY_CUSTODY"}
	cfg.Evidence = config.EvidenceConfig{
		Enabled: true, QueueDirectory: filepath.Join(t.TempDir(), "outbound"),
		ReturnQueueDirectory: filepath.Join(t.TempDir(), "returned"), MaxItems: 10,
		MaxBytes: 4 << 20, RetryIntervalS: 1, StoreProbeIntervalS: 900, EndpointEnv: "EVIDENCE_ENDPOINT",
		ClientIDEnv: "EVIDENCE_CLIENT", SecretEnv: "EVIDENCE_SECRET",
	}
	mainBroker := newFakeBroker()
	evidenceBroker := newFakeBroker()
	deps := baseDeps(t, cfg, mainBroker, &fakeProvider{healthy: true}, newFakeHeartbeat())
	var opts []broker.Options
	var optsMu sync.Mutex
	deps.newBroker = func(got broker.Options) (brokerClient, error) {
		optsMu.Lock()
		opts = append(opts, got)
		optsMu.Unlock()
		if got.ClientID == defaultEvidenceClientID {
			return evidenceBroker, nil
		}
		return mainBroker, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, "gateway.yaml", deps) }()
	deadline := time.Now().Add(eventBound)
	for time.Now().Before(deadline) {
		if evidenceBroker.handlerFor(contracts.EvidenceOutboundTopicFilter) != nil &&
			evidenceBroker.handlerFor("ori/dev-01/evidence/inbound/ack") != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if evidenceBroker.handlerFor(contracts.EvidenceOutboundTopicFilter) == nil ||
		evidenceBroker.handlerFor("ori/dev-01/evidence/inbound/ack") == nil {
		t.Fatalf("evidence broker subscriptions = %v", evidenceBroker.subscribeTopics)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	optsMu.Lock()
	defer optsMu.Unlock()
	if len(opts) != 2 || opts[0].ClientID != defaultClientID || opts[0].PersistentSession ||
		opts[1].ClientID != defaultEvidenceClientID || !opts[1].PersistentSession {
		t.Fatalf("broker options = %#v", opts)
	}
}

func TestMainDisabledOptionalModulesDoNotFailStartup(t *testing.T) {
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)

	go func() {
		done <- runGateway(ctx, "gateway.yaml", baseDeps(t, validConfig(), fb, fp, hb))
	}()

	select {
	case <-fb.subscribed:
	case <-time.After(eventBound):
		t.Fatal("gateway did not start with disabled optional modules")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runGateway returned %v", err)
		}
	case <-time.After(eventBound):
		t.Fatal("gateway did not stop")
	}
}

func TestMainSubscribesToRuntimeNodeHeartbeats(t *testing.T) {
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)

	go func() {
		done <- runGateway(ctx, "gateway.yaml", baseDeps(t, validConfig(), fb, fp, hb))
	}()
	select {
	case <-fb.subscribed:
	case <-time.After(eventBound):
		t.Fatal("gateway did not subscribe")
	}
	deadline := time.Now().Add(eventBound)
	for time.Now().Before(deadline) {
		fb.mu.Lock()
		_, ok := fb.handlers["ori/dev-01/runtime/heartbeat"]
		qos := fb.subscribeQoSByTopic["ori/dev-01/runtime/heartbeat"]
		fb.mu.Unlock()
		if ok {
			if qos != broker.QoSHeartbeat {
				t.Fatalf("runtime heartbeat qos = %d", qos)
			}
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("runGateway returned %v", err)
				}
			case <-time.After(eventBound):
				t.Fatal("gateway did not stop")
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("missing runtime heartbeat subscription, got topics %v", fb.subscribeTopics)
}

func TestMainRuntimeHeartbeatUpdatesInjectedRegistry(t *testing.T) {
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	registry, _ := newTestReceiptRegistry(1_700_000_000_000)
	deps := baseDeps(t, validConfig(), fb, fp, hb)
	deps.newSiteRegistry = func() *site.Registry { return registry }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)

	go func() {
		done <- runGateway(ctx, "gateway.yaml", deps)
	}()
	select {
	case <-fb.subscribed:
	case <-time.After(eventBound):
		t.Fatal("gateway did not subscribe")
	}
	var handler broker.MessageHandler
	deadline := time.Now().Add(eventBound)
	for time.Now().Before(deadline) {
		handler = fb.handlerFor("ori/dev-01/runtime/heartbeat")
		if handler != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if handler == nil {
		t.Fatalf("missing runtime heartbeat handler, got topics %v", fb.subscribeTopics)
	}
	payload, err := json.Marshal(contracts.RuntimeNodeHeartbeat{
		DeviceID:       "dev-01",
		Status:         site.NodeStatusHealthy,
		LastSeenMS:     1234567890000,
		ActiveTriggers: []string{"grid_low"},
	})
	if err != nil {
		t.Fatal(err)
	}
	handler("ori/dev-01/runtime/heartbeat", payload)

	snapshot := registry.Snapshot()
	if len(snapshot) != 1 {
		t.Fatalf("expected one runtime node, got %d", len(snapshot))
	}
	if snapshot[0].DeviceID != "dev-01" || snapshot[0].GatewaySeen != 1_700_000_000_000 {
		t.Fatalf("unexpected registry snapshot: %#v", snapshot[0])
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runGateway returned %v", err)
		}
	case <-time.After(eventBound):
		t.Fatal("gateway did not stop")
	}
}

func TestMainRuntimeHeartbeatVerifiesSignedPayloadWhenGatewayAuthEnabled(t *testing.T) {
	t.Setenv("CUSTOM_GATEWAY_SECRET", "site-local-secret")
	cfg := validConfig()
	cfg.Gateway.Auth = config.GatewayAuthConfig{
		Enabled:         true,
		SharedSecretEnv: "CUSTOM_GATEWAY_SECRET",
	}
	cfg.Gateway.StateDirectory = filepath.Join(t.TempDir(), "gateway-state")
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	registry := site.NewRegistry()
	deps := baseDeps(t, cfg, fb, fp, hb)
	deps.newSiteRegistry = func() *site.Registry { return registry }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)

	go func() {
		done <- runGateway(ctx, "gateway.yaml", deps)
	}()
	select {
	case <-fb.subscribed:
	case <-time.After(eventBound):
		t.Fatal("gateway did not subscribe")
	}
	var handler broker.MessageHandler
	deadline := time.Now().Add(eventBound)
	for time.Now().Before(deadline) {
		handler = fb.handlerFor("ori/dev-01/runtime/heartbeat")
		if handler != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if handler == nil {
		t.Fatalf("missing runtime heartbeat handler, got topics %v", fb.subscribeTopics)
	}
	signedAt := int64(1_700_000_000_000)
	beat := contracts.RuntimeNodeHeartbeat{
		DeviceID:       "dev-01",
		Status:         site.NodeStatusHealthy,
		LastSeenMS:     signedAt,
		ActiveTriggers: []string{},
	}
	auth, err := mqttauth.Sign(beat, contracts.RuntimeHeartbeatMessageType, "dev-01", "", signedAt, "site-local-secret")
	if err != nil {
		t.Fatal(err)
	}
	beat.Auth = &auth
	payload, err := json.Marshal(beat)
	if err != nil {
		t.Fatal(err)
	}
	handler("ori/dev-01/runtime/heartbeat", payload)
	if len(registry.Snapshot()) != 1 {
		t.Fatalf("signed runtime heartbeat should update registry, got %#v", registry.Snapshot())
	}

	unsigned, err := json.Marshal(contracts.RuntimeNodeHeartbeat{
		DeviceID:       "dev-02",
		Status:         site.NodeStatusHealthy,
		LastSeenMS:     signedAt,
		ActiveTriggers: []string{},
	})
	if err != nil {
		t.Fatal(err)
	}
	handler("ori/dev-02/runtime/heartbeat", unsigned)
	if len(registry.Snapshot()) != 1 {
		t.Fatalf("unsigned runtime heartbeat should be rejected when auth enabled, got %#v", registry.Snapshot())
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runGateway returned %v", err)
		}
	case <-time.After(eventBound):
		t.Fatal("gateway did not stop")
	}
}

// testReceiptClock is a site registry receipt clock a test moves: advance
// moves its wall and monotonic readings together.
type testReceiptClock struct {
	wallMS atomic.Int64
	mono   atomic.Int64
}

func newTestReceiptRegistry(wallMS int64) (*site.Registry, *testReceiptClock) {
	c := &testReceiptClock{}
	c.wallMS.Store(wallMS)
	return site.NewRegistryWithClock(
		func() time.Time { return time.UnixMilli(c.wallMS.Load()) },
		func() time.Duration { return time.Duration(c.mono.Load()) },
	), c
}

func (c *testReceiptClock) advance(d time.Duration) {
	c.wallMS.Add(d.Milliseconds())
	c.mono.Add(int64(d))
}

// The eviction loop evicts a node the gateway has not heard from past the
// TTL, and keeps nodes still reporting whatever their clocks say.
func TestEvictStaleRuntimeNodesRemovesNodesSilentOnReceipt(t *testing.T) {
	registry, clock := newTestReceiptRegistry(10_000)
	registry.Upsert(site.NodeHeartbeat{DeviceID: "stale", Status: site.NodeStatusHealthy, LastSeenMS: 10_000})
	clock.advance(time.Second)
	registry.Upsert(site.NodeHeartbeat{DeviceID: "future", Status: site.NodeStatusHealthy, LastSeenMS: 100_000})
	registry.Upsert(site.NodeHeartbeat{DeviceID: "fresh", Status: site.NodeStatusHealthy, LastSeenMS: 1})

	go evictStaleRuntimeNodes(t.Context(), registry, 3*time.Millisecond, slog.Default())
	deadline := time.Now().Add(eventBound)
	for time.Now().Before(deadline) {
		snapshot := registry.Snapshot()
		if len(snapshot) == 2 && snapshot[0].DeviceID != "stale" && snapshot[1].DeviceID != "stale" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the silent node was not evicted, or a reporting one was: %#v", registry.Snapshot())
}

// syncBuffer is a log sink safe to read while a goroutine writes to it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestEvictStaleRuntimeNodesRetainsSilentCriticalNode(t *testing.T) {
	registry, clock := newTestReceiptRegistry(2000)
	registry.Upsert(site.NodeHeartbeat{DeviceID: "critical", Status: site.NodeStatusCritical, LastSeenMS: 1000})
	registry.Upsert(site.NodeHeartbeat{DeviceID: "degraded", Status: site.NodeStatusDegraded, LastSeenMS: 1000})
	clock.advance(time.Second)
	var logs syncBuffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))

	go evictStaleRuntimeNodes(t.Context(), registry, 3*time.Millisecond, logger)
	deadline := time.Now().Add(eventBound)
	for time.Now().Before(deadline) {
		snapshot := registry.Snapshot()
		if len(snapshot) == 1 && snapshot[0].DeviceID == "critical" &&
			strings.Contains(logs.String(), "device_id=degraded") {
			time.Sleep(20 * time.Millisecond)
			if n := strings.Count(logs.String(), "silent after a critical heartbeat"); n != 1 {
				t.Fatalf("silent critical node reported %d times, want once:\n%s", n, logs.String())
			}
			for _, want := range []string{
				`level=ERROR msg="runtime node silent after a critical heartbeat; kept critical until it reports again" device_id=critical gateway_seen_ms=2000 last_seen_ms=1000`,
				`level=WARN msg="runtime node heartbeat stale" device_id=degraded last_seen_ms=1000`,
			} {
				if n := strings.Count(logs.String(), want+"\n"); n != 1 {
					t.Fatalf("log line %q appears %d times, want once:\n%s", want, n, logs.String())
				}
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("critical node not retained or degraded node not evicted: %#v\n%s", registry.Snapshot(), logs.String())
}

func TestEvictStaleRuntimeNodesJudgesCriticalSilenceOnGatewayReceipt(t *testing.T) {
	const arrivalMS = int64(1_000_000)
	registry, clock := newTestReceiptRegistry(arrivalMS)
	registry.Upsert(site.NodeHeartbeat{DeviceID: "ahead", Status: site.NodeStatusCritical, LastSeenMS: arrivalMS + 2000})
	registry.Upsert(site.NodeHeartbeat{DeviceID: "behind", Status: site.NodeStatusCritical, LastSeenMS: arrivalMS - 200_000})
	var logs syncBuffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	const ttl = 15 * time.Millisecond
	const interval = ttl / 3 // the eviction tick

	go evictStaleRuntimeNodes(t.Context(), registry, ttl, logger)
	time.Sleep(20 * interval)
	if strings.Contains(logs.String(), "silent after a critical heartbeat") {
		t.Fatalf("a critical node still reporting was logged silent within the TTL of its arrival:\n%s", logs.String())
	}

	clock.advance(16 * time.Millisecond)
	deadline := time.Now().Add(eventBound)
	for time.Now().Before(deadline) && strings.Count(logs.String(), "silent after a critical heartbeat") < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(20 * interval)
	out := logs.String()
	for _, fields := range []string{
		"device_id=ahead gateway_seen_ms=1000000 last_seen_ms=1002000",
		"device_id=behind gateway_seen_ms=1000000 last_seen_ms=800000",
	} {
		want := `level=ERROR msg="runtime node silent after a critical heartbeat; kept critical until it reports again" ` + fields + "\n"
		if n := strings.Count(out, want); n != 1 {
			t.Fatalf("log line %q appears %d times past the TTL of its arrival, want once:\n%s", want, n, out)
		}
	}
	if n := strings.Count(out, "silent after a critical heartbeat"); n != 2 {
		t.Fatalf("%d silent lines, want 2:\n%s", n, out)
	}
}

func validTierCEnrichmentRequestPayload(t *testing.T) []byte {
	t.Helper()
	payload, err := json.Marshal(contracts.TierCEnrichmentRequest{
		RequestID:         "enrich-1",
		ProposalID:        "proposal-1",
		DeviceID:          "dev-01",
		SkillName:         "energy-anomaly-detector",
		TriggerName:       "sustained_high_load",
		SensorID:          "current-main",
		SensorType:        "current_clamp",
		ReadingValue:      18.4,
		Unit:              "A",
		ProposedAction:    "open_hvac_contactor",
		SafeDefaultAction: "alert_operator",
		OperatorMessage:   "Approve HVAC scale-back?",
		TimeoutMS:         1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func TestMainDoesNotSubscribeTierCEnrichmentWhenDisabled(t *testing.T) {
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)

	go func() {
		done <- runGateway(ctx, "gateway.yaml", baseDeps(t, validConfig(), fb, fp, hb))
	}()
	select {
	case <-fb.subscribed:
	case <-time.After(eventBound):
		t.Fatal("gateway did not subscribe")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runGateway returned %v", err)
		}
	case <-time.After(eventBound):
		t.Fatal("gateway did not stop")
	}
	if _, ok := fb.handlers["ori/dev-01/tier_c/enrichment/request"]; ok {
		t.Fatalf("tier c enrichment subscription should be disabled, topics %v", fb.subscribeTopics)
	}
}

func TestMainSubscribesAndHandlesTierCEnrichmentWhenEnabled(t *testing.T) {
	cfg := validConfig()
	cfg.Reporting = config.ReportingConfig{
		Provider:        config.ReportingProviderGemini,
		Gemini:          config.ReportingGeminiConfig{APIKeyEnv: "GEMINI_API_KEY", Model: "gemini-2.5-flash"},
		TierCEnrichment: config.TierCEnrichmentConfig{Enabled: true},
	}
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	enrichmentProvider := &fakeTierCEnrichmentProvider{}
	deps := baseDeps(t, cfg, fb, fp, hb)
	deps.newTierCEnrichmentProvider = func(config.ReportingConfig) (enrichment.Provider, error) {
		return enrichmentProvider, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)

	go func() {
		done <- runGateway(ctx, "gateway.yaml", deps)
	}()
	select {
	case <-fb.subscribed:
	case <-time.After(eventBound):
		t.Fatal("gateway did not subscribe")
	}
	var handler broker.MessageHandler
	deadline := time.Now().Add(eventBound)
	for time.Now().Before(deadline) {
		handler = fb.handlerFor("ori/dev-01/tier_c/enrichment/request")
		if handler != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if handler == nil {
		t.Fatalf("missing tier c enrichment handler, got topics %v", fb.subscribeTopics)
	}
	if fb.subscribeQoSByTopic["ori/dev-01/tier_c/enrichment/request"] != broker.QoSReasoning {
		t.Fatalf("tier c enrichment qos = %d", fb.subscribeQoSByTopic["ori/dev-01/tier_c/enrichment/request"])
	}
	handler("ori/dev-01/tier_c/enrichment/request", validTierCEnrichmentRequestPayload(t))

	deadline = time.Now().Add(eventBound)
	for time.Now().Before(deadline) {
		fb.mu.Lock()
		var payload []byte
		var retain bool
		var qos byte
		for _, msg := range fb.published {
			if msg.topic == "ori/dev-01/tier_c/enrichment/response" {
				payload = append([]byte(nil), msg.payload...)
				retain = msg.retain
				qos = msg.qos
				break
			}
		}
		fb.mu.Unlock()
		if payload != nil {
			if retain {
				t.Fatal("tier c enrichment response must not be retained")
			}
			if qos != broker.QoSReasoning {
				t.Fatalf("tier c enrichment response qos = %d", qos)
			}
			var resp contracts.TierCEnrichmentResponse
			if err := json.Unmarshal(payload, &resp); err != nil {
				t.Fatal(err)
			}
			if resp.RequestID != "enrich-1" || resp.ProposalID != "proposal-1" || resp.Explanation == "" {
				t.Fatalf("unexpected enrichment response: %#v", resp)
			}
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("runGateway returned %v", err)
				}
			case <-time.After(eventBound):
				t.Fatal("gateway did not stop")
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for tier c enrichment response")
}

func TestMainTierCEnrichmentProviderFailureStopsStartupWhenEnabled(t *testing.T) {
	cfg := validConfig()
	cfg.Reporting = config.ReportingConfig{
		Provider:        config.ReportingProviderGemini,
		Gemini:          config.ReportingGeminiConfig{APIKeyEnv: "GEMINI_API_KEY", Model: "gemini-2.5-flash"},
		TierCEnrichment: config.TierCEnrichmentConfig{Enabled: true},
	}
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	deps := baseDeps(t, cfg, fb, fp, hb)
	deps.newTierCEnrichmentProvider = func(config.ReportingConfig) (enrichment.Provider, error) {
		return nil, errors.New("reporting provider unavailable")
	}

	err := runGateway(context.Background(), "gateway.yaml", deps)
	if err == nil || !strings.Contains(err.Error(), "construct tier c enrichment provider") {
		t.Fatalf("unexpected error: %v", err)
	}
	select {
	case <-fb.disconnectedCh:
	case <-time.After(eventBound):
		t.Fatal("broker should be disconnected after enrichment provider startup failure")
	}
}

func TestMainTierCEnrichmentSubscribeFailureCancelsHeartbeatAndDisconnects(t *testing.T) {
	cfg := validConfig()
	cfg.Reporting = config.ReportingConfig{
		Provider:        config.ReportingProviderGemini,
		Gemini:          config.ReportingGeminiConfig{APIKeyEnv: "GEMINI_API_KEY", Model: "gemini-2.5-flash"},
		TierCEnrichment: config.TierCEnrichmentConfig{Enabled: true},
	}
	fb := newFakeBroker()
	fb.subscribeErrByTopic = map[string]error{
		"ori/dev-01/tier_c/enrichment/request": errors.New("tier c subscribe failed"),
	}
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()

	err := runGateway(context.Background(), "gateway.yaml", baseDeps(t, cfg, fb, fp, hb))
	if err == nil || !strings.Contains(err.Error(), "subscribe tier c enrichment requests") {
		t.Fatalf("unexpected error: %v", err)
	}
	select {
	case <-fb.disconnectedCh:
	case <-time.After(eventBound):
		t.Fatal("broker should be disconnected after tier c enrichment subscribe failure")
	}
}

func TestGatewayPassesWebhookBridgePostureToHeartbeat(t *testing.T) {
	cfg := validConfig()
	cfg.WebhookBridge = config.WebhookBridgeConfig{
		Enabled:             true,
		ListenAddr:          "0.0.0.0:8090",
		Path:                "/webhooks/sms/africastalking",
		TargetURL:           "http://127.0.0.1:8080/webhooks/sms/africastalking",
		ProviderSourceCIDRs: []string{"102.89.0.0/16", "197.210.0.0/16"},
		RuntimeTokenEnv:     "ORI_SMS_WEBHOOK_TOKEN",
		HMACSecretEnv:       "ORI_SMS_WEBHOOK_HMAC_SECRET",
		RequestTimeoutMS:    3000,
		MaxBodyBytes:        65536,
	}
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	bridge := newFakeWebhookBridge()
	deps := baseDeps(t, cfg, fb, fp, hb)
	deps.newWebhookBridge = func(config.WebhookBridgeConfig, webhookbridge.Options) (webhookBridgeRunner, error) {
		return bridge, nil
	}
	var captured func() *contracts.WebhookBridgePosture
	deps.newHeartbeat = func(
		_ heartbeat.PublishFunc,
		_ heartbeat.ProviderStatus,
		_ heartbeat.SIMStatus,
		opts heartbeat.Options,
	) (heartbeatRunner, error) {
		captured = opts.WebhookBridge
		return hb, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, "gateway.yaml", deps) }()
	select {
	case <-fb.subscribed:
	case <-time.After(eventBound):
		t.Fatal("gateway did not subscribe")
	}
	select {
	case <-bridge.started:
	case <-time.After(eventBound):
		t.Fatal("webhook bridge did not start")
	}
	if captured == nil {
		t.Fatal("webhook bridge posture probe was not passed to heartbeat")
	}
	posture := captured()
	if posture == nil || !posture.Enabled || !posture.Ready {
		t.Fatalf("webhook bridge posture missing: %#v", posture)
	}
	if posture.LoopbackOnly || !posture.SourceCIDRsConfigured || posture.ProviderCIDRCount != 2 {
		t.Fatalf("webhook bridge CIDR posture wrong: %#v", posture)
	}
	if posture.BodyLimitBytes != 65536 || posture.RequestTimeoutMS != 3000 {
		t.Fatalf("webhook bridge limits wrong: %#v", posture)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runGateway returned %v", err)
		}
	case <-time.After(eventBound):
		t.Fatal("gateway did not stop")
	}
}

func TestWebhookBridgePostureOmittedForDisabledBridge(t *testing.T) {
	probe := webhookBridgePostureProbe(config.WebhookBridgeConfig{
		Enabled:          false,
		ListenAddr:       "127.0.0.1:8090",
		Path:             "/webhooks/sms/africastalking",
		RequestTimeoutMS: config.DefaultWebhookBridgeRequestTimeoutMS,
		MaxBodyBytes:     config.DefaultWebhookBridgeMaxBodyBytes,
	}, func() bool { return true })
	if probe != nil {
		t.Fatalf("disabled bridge posture should be omitted, got %#v", probe())
	}
}

func TestWebhookBridgePostureReadyTracksProbe(t *testing.T) {
	ready := false
	probe := webhookBridgePostureProbe(config.WebhookBridgeConfig{
		Enabled:             true,
		TargetURL:           "http://127.0.0.1:8080/webhook",
		ProviderSourceCIDRs: []string{"127.0.0.1/32"},
		RequestTimeoutMS:    3000,
		MaxBodyBytes:        65536,
	}, func() bool { return ready })
	if probe == nil {
		t.Fatal("expected enabled bridge probe")
	}
	if probe().Ready {
		t.Fatal("bridge should not be ready before readiness probe is true")
	}
	ready = true
	if !probe().Ready {
		t.Fatal("bridge should be ready after readiness probe is true")
	}
}

func TestGatewayStartsWebhookBridgeWhenEnabled(t *testing.T) {
	cfg := validConfig()
	cfg.WebhookBridge = config.WebhookBridgeConfig{
		Enabled:          true,
		ListenAddr:       "127.0.0.1:8090",
		Path:             "/webhooks/sms/africastalking",
		TargetURL:        "http://127.0.0.1:8080/webhooks/sms/africastalking",
		RuntimeTokenEnv:  "RUNTIME_TOKEN",
		HMACSecretEnv:    "WEBHOOK_HMAC_SECRET",
		RequestTimeoutMS: 1000,
		MaxBodyBytes:     65536,
	}
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	bridge := newFakeWebhookBridge()
	deps := baseDeps(t, cfg, fb, fp, hb)
	constructed := false
	deps.newWebhookBridge = func(got config.WebhookBridgeConfig, opts webhookbridge.Options) (webhookBridgeRunner, error) {
		constructed = true
		if !got.Enabled || got.TargetURL != cfg.WebhookBridge.TargetURL {
			t.Fatalf("unexpected bridge config: %#v", got)
		}
		if opts.Now == nil || opts.Logger == nil {
			t.Fatal("expected bridge options to include clock and logger")
		}
		return bridge, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, "gateway.yaml", deps) }()
	select {
	case <-bridge.started:
	case <-time.After(eventBound):
		t.Fatal("webhook bridge did not start")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runGateway returned %v", err)
		}
	case <-time.After(eventBound):
		t.Fatal("gateway did not stop")
	}
	if !constructed {
		t.Fatal("webhook bridge was not constructed")
	}
}

func TestGatewayWebhookBridgeRuntimeErrorReturnsError(t *testing.T) {
	cfg := validConfig()
	cfg.WebhookBridge = config.WebhookBridgeConfig{Enabled: true}
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	bridge := &fakeWebhookBridge{started: make(chan struct{}), err: errors.New("listener failed")}
	deps := baseDeps(t, cfg, fb, fp, hb)
	deps.newWebhookBridge = func(config.WebhookBridgeConfig, webhookbridge.Options) (webhookBridgeRunner, error) {
		return bridge, nil
	}

	err := runGateway(context.Background(), "gateway.yaml", deps)
	if err == nil || !strings.Contains(err.Error(), "webhook bridge stopped") || !strings.Contains(err.Error(), "listener failed") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestGatewayWebhookBridgeUnexpectedNilReturnIsError(t *testing.T) {
	cfg := validConfig()
	cfg.WebhookBridge = config.WebhookBridgeConfig{Enabled: true}
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	bridge := &fakeWebhookBridge{started: make(chan struct{}), returnNil: true}
	deps := baseDeps(t, cfg, fb, fp, hb)
	deps.newWebhookBridge = func(config.WebhookBridgeConfig, webhookbridge.Options) (webhookBridgeRunner, error) {
		return bridge, nil
	}

	err := runGateway(context.Background(), "gateway.yaml", deps)
	if err == nil || !strings.Contains(err.Error(), "webhook bridge stopped unexpectedly") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestGatewayWebhookBridgeFailureReturnsErrorBeforeBrokerConnect(t *testing.T) {
	cfg := validConfig()
	cfg.WebhookBridge = config.WebhookBridgeConfig{Enabled: true}
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	deps := baseDeps(t, cfg, fb, fp, hb)
	brokerCalled := false
	deps.newBroker = func(broker.Options) (brokerClient, error) {
		brokerCalled = true
		return fb, nil
	}
	deps.newWebhookBridge = func(config.WebhookBridgeConfig, webhookbridge.Options) (webhookBridgeRunner, error) {
		return nil, errors.New("bridge config invalid")
	}

	err := runGateway(context.Background(), "gateway.yaml", deps)
	if err == nil || !strings.Contains(err.Error(), "construct webhook bridge") {
		t.Fatalf("unexpected error: %v", err)
	}
	if brokerCalled {
		t.Fatal("broker should not be constructed after webhook bridge config failure")
	}
}

func TestGatewayAuthSecretsFromConfigReadsPreviousSecret(t *testing.T) {
	t.Setenv("GATEWAY_SECRET_CURRENT", "current-secret")
	t.Setenv("GATEWAY_SECRET_PREVIOUS", "previous-secret")

	secrets, err := gatewayAuthSecretsFromConfig(config.GatewayAuthConfig{
		Enabled:                 true,
		SharedSecretEnv:         "GATEWAY_SECRET_CURRENT",
		PreviousSharedSecretEnv: "GATEWAY_SECRET_PREVIOUS",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !secrets.Enabled || secrets.CurrentSecret != "current-secret" || secrets.PreviousSecret != "previous-secret" {
		t.Fatalf("unexpected secrets: %#v", secrets)
	}
}

func TestGatewayAuthSecretsFromConfigRejectsMissingPreviousSecret(t *testing.T) {
	t.Setenv("GATEWAY_SECRET_CURRENT", "current-secret")
	t.Setenv("GATEWAY_SECRET_PREVIOUS", "")

	_, err := gatewayAuthSecretsFromConfig(config.GatewayAuthConfig{
		Enabled:                 true,
		SharedSecretEnv:         "GATEWAY_SECRET_CURRENT",
		PreviousSharedSecretEnv: "GATEWAY_SECRET_PREVIOUS",
	})
	if err == nil || !strings.Contains(err.Error(), "GATEWAY_SECRET_PREVIOUS") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestGatewayAuthSecretsFromConfigRejectsMatchingPreviousSecret(t *testing.T) {
	t.Setenv("GATEWAY_SECRET_CURRENT", "same-secret")
	t.Setenv("GATEWAY_SECRET_PREVIOUS", "same-secret")

	_, err := gatewayAuthSecretsFromConfig(config.GatewayAuthConfig{
		Enabled:                 true,
		SharedSecretEnv:         "GATEWAY_SECRET_CURRENT",
		PreviousSharedSecretEnv: "GATEWAY_SECRET_PREVIOUS",
	})
	if err == nil || !strings.Contains(err.Error(), "must reference a secret different") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRuntimeClientOptionsFromSecretsBuildsSecureOptions(t *testing.T) {
	secrets := gatewayAuthSecrets{Enabled: true, CurrentSecret: "current-secret", PreviousSecret: "previous-secret"}
	encryption := config.GatewayEncryptionConfig{Enabled: true}

	opts, err := runtimeClientOptionsFromSecrets(encryption, secrets, func() time.Time { return time.UnixMilli(1234567890000) })
	if err != nil {
		t.Fatal(err)
	}
	if len(opts) != 2 {
		t.Fatalf("expected auth and encryption options, got %d", len(opts))
	}
}

func TestGatewayCleanShutdownWhenHeartbeatReturnsNilAfterCancel(t *testing.T) {
	cfg := validConfig()
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := &fakeHeartbeat{started: make(chan struct{}), returnNilAfterCancel: true}
	deps := baseDeps(t, cfg, fb, fp, hb)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, "gateway.yaml", deps) }()
	select {
	case <-hb.started:
	case <-time.After(eventBound):
		t.Fatal("heartbeat did not start")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runGateway returned %v", err)
		}
	case <-time.After(eventBound):
		t.Fatal("gateway did not stop")
	}
}

func TestGatewayConstructsSecureRuntimeClientForWeeklyReports(t *testing.T) {
	t.Setenv("GATEWAY_SECRET_CURRENT", "weekly-report-current-secret-0123456789")
	t.Setenv("GEMINI_API_KEY", "gemini-key")
	cfg := validConfig()
	cfg.Gateway.Auth = config.GatewayAuthConfig{Enabled: true, SharedSecretEnv: "GATEWAY_SECRET_CURRENT"}
	cfg.Gateway.StateDirectory = filepath.Join(t.TempDir(), "gateway-state")
	cfg.Gateway.Encryption.Enabled = true
	cfg.Reporting = config.ReportingConfig{
		Provider:     config.ReportingProviderGemini,
		Gemini:       config.ReportingGeminiConfig{APIKeyEnv: "GEMINI_API_KEY", Model: "gemini-2.5-flash"},
		WeeklyReport: config.WeeklyReportConfig{Enabled: true, Day: "monday", Time: "08:00", Timezone: "Africa/Lagos", DeviceID: "site-a", SensorIDs: []string{"current-main"}},
	}
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	deps := baseDeps(t, cfg, fb, fp, hb)
	runtimeClientCalled := false
	reportingProviderCalled := false
	weeklyRunnerCalled := false
	weeklyRunner := newFakeWeeklyReportRunner()
	deps.newRuntimeClient = func(b brokerClient, opts ...runtimeclient.MQTTClientOption) (runtimeclient.Client, error) {
		runtimeClientCalled = true
		if b == nil {
			t.Fatal("runtime client broker is nil")
		}
		if len(opts) != 5 {
			t.Fatalf("expected auth, encryption, logger, signing clock and lifetime options, got %d", len(opts))
		}
		return runtimeclient.NewMQTTClient(b, append(opts, instantExportPacing())...)
	}
	deps.newReportingProvider = func(got config.ReportingConfig) (reporting.Provider, error) {
		reportingProviderCalled = true
		if got.Provider != config.ReportingProviderGemini {
			t.Fatalf("unexpected reporting provider config: %#v", got)
		}
		return &fakeReportingProvider{}, nil
	}
	deps.newWeeklyReportRunner = func(generator *reporting.WeeklyReportGenerator, req reporting.WeeklyReportRequest, schedule reporting.Schedule, opts reporting.RunnerOptions) (weeklyReportRunner, error) {
		weeklyRunnerCalled = true
		if generator == nil || opts.Logger == nil || opts.Now == nil {
			t.Fatal("weekly runner missing generator/options")
		}
		if req.DeviceID != "site-a" || len(req.SensorIDs) != 1 || req.SensorIDs[0] != "current-main" {
			t.Fatalf("unexpected weekly request: %#v", req)
		}
		if schedule.Location == nil || schedule.Weekday != time.Monday {
			t.Fatalf("unexpected schedule: %#v", schedule)
		}
		return weeklyRunner, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, "gateway.yaml", deps) }()
	select {
	case <-fb.subscribed:
	case <-time.After(eventBound):
		t.Fatal("gateway did not subscribe")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runGateway returned %v", err)
		}
	case <-time.After(eventBound):
		t.Fatal("gateway did not stop")
	}
	if !runtimeClientCalled {
		t.Fatal("weekly reporting did not construct runtime export client")
	}
	if !reportingProviderCalled {
		t.Fatal("weekly reporting did not construct reporting provider")
	}
	if !weeklyRunnerCalled {
		t.Fatal("weekly reporting did not construct runner")
	}
}

func TestGatewayWeeklyReportRuntimeClientFailureStopsStartup(t *testing.T) {
	t.Setenv("GEMINI_API_KEY", "gemini-key")
	cfg := validConfig()
	cfg.Reporting = config.ReportingConfig{
		Provider:     config.ReportingProviderGemini,
		Gemini:       config.ReportingGeminiConfig{APIKeyEnv: "GEMINI_API_KEY", Model: "gemini-2.5-flash"},
		WeeklyReport: config.WeeklyReportConfig{Enabled: true, Day: "monday", Time: "08:00", Timezone: "Africa/Lagos", DeviceID: "site-a", SensorIDs: []string{"current-main"}},
	}
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	deps := baseDeps(t, cfg, fb, fp, hb)
	deps.newRuntimeClient = func(brokerClient, ...runtimeclient.MQTTClientOption) (runtimeclient.Client, error) {
		return nil, errors.New("runtime export unavailable")
	}

	err := runGateway(context.Background(), "gateway.yaml", deps)
	if err == nil || !strings.Contains(err.Error(), "construct runtime export client") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestGatewayWeeklyReportWiresFileDelivererWhenOutputDirSet(t *testing.T) {
	t.Setenv("GEMINI_API_KEY", "gemini-key")
	outputDir := t.TempDir()
	cfg := validConfig()
	cfg.Reporting = config.ReportingConfig{
		Provider: config.ReportingProviderGemini,
		Gemini:   config.ReportingGeminiConfig{APIKeyEnv: "GEMINI_API_KEY", Model: "gemini-2.5-flash"},
		WeeklyReport: config.WeeklyReportConfig{
			Enabled: true, Day: "monday", Time: "08:00", Timezone: "Africa/Lagos",
			DeviceID: "site-a", SensorIDs: []string{"current-main"},
			Delivery: config.WeeklyReportDeliveryConfig{
				File: config.WeeklyReportFileDeliveryConfig{Enabled: true, Path: outputDir},
			},
		},
	}
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	deps := baseDeps(t, cfg, fb, fp, hb)
	weeklyRunner := newFakeWeeklyReportRunner()
	var capturedDeliverers []reporting.Deliverer
	deps.newWeeklyReportRunner = func(_ *reporting.WeeklyReportGenerator, _ reporting.WeeklyReportRequest, _ reporting.Schedule, opts reporting.RunnerOptions) (weeklyReportRunner, error) {
		capturedDeliverers = opts.Deliverers
		return weeklyRunner, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, "gateway.yaml", deps) }()
	select {
	case <-fb.subscribed:
	case <-time.After(eventBound):
		t.Fatal("gateway did not subscribe")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("runGateway returned unexpected error: %v", err)
	}

	if len(capturedDeliverers) != 2 {
		t.Fatalf("expected 2 deliverers (log + file), got %d", len(capturedDeliverers))
	}
	if _, ok := capturedDeliverers[0].(*reporting.LogDeliverer); !ok {
		t.Errorf("expected first deliverer to be *reporting.LogDeliverer, got %T", capturedDeliverers[0])
	}
	fd, ok := capturedDeliverers[1].(*reporting.FileDeliverer)
	if !ok {
		t.Fatalf("expected second deliverer to be *reporting.FileDeliverer, got %T", capturedDeliverers[1])
	}
	if fd.Dir != outputDir {
		t.Errorf("FileDeliverer.Dir = %q, want %q", fd.Dir, outputDir)
	}
}

func TestGatewayWeeklyReportMissingOutputDirStopsStartup(t *testing.T) {
	t.Setenv("GEMINI_API_KEY", "gemini-key")
	cfg := validConfig()
	cfg.Reporting = config.ReportingConfig{
		Provider: config.ReportingProviderGemini,
		Gemini:   config.ReportingGeminiConfig{APIKeyEnv: "GEMINI_API_KEY", Model: "gemini-2.5-flash"},
		WeeklyReport: config.WeeklyReportConfig{
			Enabled: true, Day: "monday", Time: "08:00", Timezone: "Africa/Lagos",
			DeviceID: "site-a", SensorIDs: []string{"current-main"},
			Delivery: config.WeeklyReportDeliveryConfig{
				File: config.WeeklyReportFileDeliveryConfig{Enabled: true, Path: "/nonexistent/path/that/does/not/exist"},
			},
		},
	}
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	deps := baseDeps(t, cfg, fb, fp, hb)

	err := runGateway(context.Background(), "gateway.yaml", deps)
	if err == nil || !strings.Contains(err.Error(), "weekly report file deliverer") {
		t.Fatalf("expected file deliverer startup error, got: %v", err)
	}
}

func TestGatewayWeeklyReportOnlyLogDelivererWhenNoOutputDir(t *testing.T) {
	t.Setenv("GEMINI_API_KEY", "gemini-key")
	cfg := validConfig()
	cfg.Reporting = config.ReportingConfig{
		Provider: config.ReportingProviderGemini,
		Gemini:   config.ReportingGeminiConfig{APIKeyEnv: "GEMINI_API_KEY", Model: "gemini-2.5-flash"},
		WeeklyReport: config.WeeklyReportConfig{
			Enabled: true, Day: "monday", Time: "08:00", Timezone: "Africa/Lagos",
			DeviceID: "site-a", SensorIDs: []string{"current-main"},
		},
	}
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	deps := baseDeps(t, cfg, fb, fp, hb)
	weeklyRunner := newFakeWeeklyReportRunner()
	var capturedDeliverers []reporting.Deliverer
	deps.newWeeklyReportRunner = func(_ *reporting.WeeklyReportGenerator, _ reporting.WeeklyReportRequest, _ reporting.Schedule, opts reporting.RunnerOptions) (weeklyReportRunner, error) {
		capturedDeliverers = opts.Deliverers
		return weeklyRunner, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, "gateway.yaml", deps) }()
	select {
	case <-fb.subscribed:
	case <-time.After(eventBound):
		t.Fatal("gateway did not subscribe")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("runGateway returned unexpected error: %v", err)
	}

	if len(capturedDeliverers) != 1 {
		t.Fatalf("expected 1 deliverer (log only), got %d", len(capturedDeliverers))
	}
	if _, ok := capturedDeliverers[0].(*reporting.LogDeliverer); !ok {
		t.Errorf("expected first deliverer to be *reporting.LogDeliverer, got %T", capturedDeliverers[0])
	}
}

func TestGatewayWeeklyReportWiresCloudDelivererWhenEnabled(t *testing.T) {
	t.Setenv("GEMINI_API_KEY", "gemini-key")
	t.Setenv("ORI_CLOUD_API_KEY", "cloud-key")

	// Stand up a real HTTPS server to receive the deliverer constructor's validation.
	// The deliverer itself is only constructed at startup, not invoked, so we just
	// need the endpoint URL to be a valid https URL.
	cfg := validConfig()
	cfg.Reporting = config.ReportingConfig{
		Provider: config.ReportingProviderGemini,
		Gemini:   config.ReportingGeminiConfig{APIKeyEnv: "GEMINI_API_KEY", Model: "gemini-2.5-flash"},
		WeeklyReport: config.WeeklyReportConfig{
			Enabled: true, Day: "monday", Time: "08:00", Timezone: "Africa/Lagos",
			DeviceID: "site-a", SensorIDs: []string{"current-main"},
			Delivery: config.WeeklyReportDeliveryConfig{
				Cloud: config.WeeklyReportCloudDeliveryConfig{
					Enabled:  true,
					Endpoint: "https://cloud.example.com/reports",
					AuthEnv:  "ORI_CLOUD_API_KEY",
				},
			},
		},
	}
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	deps := baseDeps(t, cfg, fb, fp, hb)
	weeklyRunner := newFakeWeeklyReportRunner()
	var capturedDeliverers []reporting.Deliverer
	deps.newWeeklyReportRunner = func(_ *reporting.WeeklyReportGenerator, _ reporting.WeeklyReportRequest, _ reporting.Schedule, opts reporting.RunnerOptions) (weeklyReportRunner, error) {
		capturedDeliverers = opts.Deliverers
		return weeklyRunner, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, "gateway.yaml", deps) }()
	select {
	case <-fb.subscribed:
	case <-time.After(eventBound):
		t.Fatal("gateway did not subscribe")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("runGateway returned error: %v", err)
	}

	if len(capturedDeliverers) != 2 {
		t.Fatalf("expected 2 deliverers (log + cloud), got %d", len(capturedDeliverers))
	}
	if _, ok := capturedDeliverers[0].(*reporting.LogDeliverer); !ok {
		t.Errorf("expected first deliverer to be *reporting.LogDeliverer, got %T", capturedDeliverers[0])
	}
	if _, ok := capturedDeliverers[1].(*reporting.CloudDeliverer); !ok {
		t.Errorf("expected second deliverer to be *reporting.CloudDeliverer, got %T", capturedDeliverers[1])
	}
}

func TestGatewayWeeklyReportCloudDelivererMissingEnvVarStopsStartup(t *testing.T) {
	t.Setenv("GEMINI_API_KEY", "gemini-key")
	t.Setenv("ORI_CLOUD_API_KEY", "") // deliberately empty

	cfg := validConfig()
	cfg.Reporting = config.ReportingConfig{
		Provider: config.ReportingProviderGemini,
		Gemini:   config.ReportingGeminiConfig{APIKeyEnv: "GEMINI_API_KEY", Model: "gemini-2.5-flash"},
		WeeklyReport: config.WeeklyReportConfig{
			Enabled: true, Day: "monday", Time: "08:00", Timezone: "Africa/Lagos",
			DeviceID: "site-a", SensorIDs: []string{"current-main"},
			Delivery: config.WeeklyReportDeliveryConfig{
				Cloud: config.WeeklyReportCloudDeliveryConfig{
					Enabled:  true,
					Endpoint: "https://cloud.example.com/reports",
					AuthEnv:  "ORI_CLOUD_API_KEY",
				},
			},
		},
	}
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()

	err := runGateway(context.Background(), "gateway.yaml", baseDeps(t, cfg, fb, fp, hb))
	if err == nil || !strings.Contains(err.Error(), "ORI_CLOUD_API_KEY") {
		t.Fatalf("expected missing env var error, got: %v", err)
	}
}

func TestSupervisedRunnersReportsRunnerErrors(t *testing.T) {
	runners := newSupervisedRunners(context.Background())
	wantErr := errors.New("boom")
	runners.start("test runner", func(context.Context) error { return wantErr })

	err := runners.wait()
	if err == nil || !strings.Contains(err.Error(), "test runner stopped") || !errors.Is(err, wantErr) {
		t.Fatalf("unexpected runner error: %v", err)
	}
}

func TestSupervisedRunnersWaitsForAllRunners(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	runners := newSupervisedRunners(ctx)
	started := make(chan struct{}, 2)
	runners.start("one", func(ctx context.Context) error {
		started <- struct{}{}
		<-ctx.Done()
		return ctx.Err()
	})
	runners.start("two", func(ctx context.Context) error {
		started <- struct{}{}
		<-ctx.Done()
		return ctx.Err()
	})
	<-started
	<-started
	cancel()
	if err := runners.wait(); err != nil {
		t.Fatalf("unexpected runner shutdown error: %v", err)
	}
}

func TestSupervisedRunnersUnexpectedNilReturnIsError(t *testing.T) {
	runners := newSupervisedRunners(context.Background())
	runners.start("nil runner", func(context.Context) error { return nil })

	err := runners.wait()
	if err == nil || !strings.Contains(err.Error(), "nil runner stopped unexpectedly") {
		t.Fatalf("unexpected runner error: %v", err)
	}
}

func TestSupervisedRunnersDoneIsNilWhenNoRunners(t *testing.T) {
	runners := newSupervisedRunners(context.Background())
	if runners.done() != nil {
		t.Fatal("empty runner group should not produce a selectable channel")
	}
}

func TestGatewaySiteHealthServerStartsWhenEnabled(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close() // release so the gateway can bind it

	cfg := validConfig()
	cfg.SiteHealth = config.SiteHealthConfig{Enabled: true, ListenAddr: addr}

	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, "gateway.yaml", baseDeps(t, cfg, fb, fp, hb)) }()

	// wait for broker subscription then poll the health endpoint
	select {
	case <-fb.subscribed:
	case <-time.After(eventBound):
		cancel()
		t.Fatal("gateway did not start")
	}

	deadline := time.Now().Add(eventBound)
	var resp *http.Response
	for time.Now().Before(deadline) {
		resp, err = http.Get("http://" + addr + "/health") //nolint:noctx
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		cancel()
		t.Fatalf("site health server did not become ready: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var health map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&health); err != nil {
		cancel()
		t.Fatalf("invalid JSON from site health server: %v", err)
	}
	if _, ok := health["status"]; !ok {
		cancel()
		t.Fatal("site health response missing 'status' field")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runGateway returned error: %v", err)
		}
	case <-time.After(eventBound):
		t.Fatal("gateway did not stop")
	}
}

// The node TTL is the contract's 90 seconds whatever the gateway's own
// heartbeat_interval_s, at both ends of its 1 to 30 range: a TTL derived as
// 3 × the interval would be 3 s at 1. A node exactly at the TTL is fresh, and
// stale past it.
func TestSiteHealthJudgesNodesOnTheNinetySecondTTLWhateverTheHeartbeatInterval(t *testing.T) {
	for _, intervalS := range []int{1, 30} {
		t.Run(fmt.Sprint(intervalS), func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			addr := l.Addr().String()
			l.Close()

			cfg := validConfig()
			cfg.Gateway.HeartbeatIntervalS = intervalS
			cfg.SiteHealth = config.SiteHealthConfig{Enabled: true, ListenAddr: addr}
			fb := newFakeBroker()
			deps := baseDeps(t, cfg, fb, &fakeProvider{healthy: true}, newFakeHeartbeat())
			registry, clock := newTestReceiptRegistry(deps.now().UnixMilli())
			deps.newSiteRegistry = func() *site.Registry { return registry }
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- runGateway(ctx, "gateway.yaml", deps) }()
			select {
			case <-fb.subscribed:
			case <-time.After(eventBound):
				t.Fatal("gateway did not subscribe")
			}
			var handler broker.MessageHandler
			for deadline := time.Now().Add(eventBound); handler == nil && time.Now().Before(deadline); {
				if handler = fb.handlerFor("ori/dev-01/runtime/heartbeat"); handler == nil {
					time.Sleep(10 * time.Millisecond)
				}
			}
			if handler == nil {
				t.Fatalf("missing runtime heartbeat handler, got topics %v", fb.subscribeTopics)
			}
			payload, err := json.Marshal(contracts.RuntimeNodeHeartbeat{
				DeviceID:       "dev-01",
				Status:         site.NodeStatusHealthy,
				LastSeenMS:     deps.now().UnixMilli(),
				ActiveTriggers: []string{},
			})
			if err != nil {
				t.Fatal(err)
			}
			handler("ori/dev-01/runtime/heartbeat", payload)

			stale := func() bool {
				t.Helper()
				var resp *http.Response
				for deadline := time.Now().Add(eventBound); ; {
					if resp, err = http.Get("http://" + addr + "/health"); err == nil || time.Now().After(deadline) { //nolint:noctx
						break
					}
					time.Sleep(10 * time.Millisecond)
				}
				if err != nil {
					t.Fatalf("site health server did not answer: %v", err)
				}
				defer resp.Body.Close()
				var health site.SiteHealth
				if err := json.NewDecoder(resp.Body).Decode(&health); err != nil {
					t.Fatal(err)
				}
				if len(health.Nodes) != 1 || !health.Nodes[0].GatewayObserved {
					t.Fatalf("want the one observed node, got %+v", health.Nodes)
				}
				return health.Nodes[0].Stale
			}
			clock.advance(site.NodeTTL)
			if stale() {
				t.Fatalf("a node exactly at the 90 s TTL is stale with heartbeat_interval_s %d", intervalS)
			}
			clock.advance(time.Millisecond)
			if !stale() {
				t.Fatalf("a node past the 90 s TTL is fresh with heartbeat_interval_s %d", intervalS)
			}

			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("runGateway returned error: %v", err)
				}
			case <-time.After(eventBound):
				t.Fatal("gateway did not stop")
			}
		})
	}
}

// Eviction ticks every 30 s, too slowly to drive through runGateway, so its
// TTL is checked where runGateway passes it: site.NodeTTL, the same value as
// the projector's, never one derived from heartbeat_interval_s.
func TestEvictionAndTheProjectorShareTheNodeTTL(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "app.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	isNodeTTL := func(e ast.Expr) bool {
		sel, ok := e.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		pkg, ok := sel.X.(*ast.Ident)
		return ok && pkg.Name == "site" && sel.Sel.Name == "NodeTTL"
	}
	var evictions, projections int
	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			if fn, ok := n.Fun.(*ast.Ident); ok && fn.Name == "evictStaleRuntimeNodes" {
				evictions++
				if len(n.Args) != 4 || !isNodeTTL(n.Args[2]) {
					t.Errorf("evictStaleRuntimeNodes is not passed site.NodeTTL")
				}
			}
		case *ast.KeyValueExpr:
			if key, ok := n.Key.(*ast.Ident); ok && key.Name == "NodeTTL" {
				projections++
				if !isNodeTTL(n.Value) {
					t.Errorf("the projector's NodeTTL is not site.NodeTTL")
				}
			}
		}
		return true
	})
	if evictions != 1 || projections != 1 {
		t.Fatalf("found %d eviction calls and %d projector TTLs, want one of each", evictions, projections)
	}
}

func TestGatewaySiteHealthIncludesEnabledEvidenceDelivery(t *testing.T) {
	t.Setenv("GATEWAY_ENVELOPE", "runtime-gateway-envelope-secret")
	t.Setenv("GATEWAY_CUSTODY", "gateway-custody-secret-with-at-least-32-bytes")
	t.Setenv("EVIDENCE_ENDPOINT", "https://127.0.0.1:1/v1/evidence/artifacts")
	t.Setenv("EVIDENCE_CLIENT", "site-gateway-a")
	t.Setenv("EVIDENCE_SECRET", "evidence-ingest-secret-with-at-least-32-bytes")

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

	queueDirectory := filepath.Join(t.TempDir(), "outbound")
	returnQueueDirectory := filepath.Join(t.TempDir(), "returned")
	queue, err := courier.OpenDurableQueue(courier.QueueOptions{
		Directory: queueDirectory, MaxItems: 10, MaxBytes: 4 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := queue.Enqueue(courier.ArtifactCheckpoint, []byte("checkpoint-wire-bytes")); err != nil {
		t.Fatal(err)
	}

	cfg := validConfig()
	cfg.SiteHealth = config.SiteHealthConfig{Enabled: true, ListenAddr: addr}
	cfg.Gateway.Auth = config.GatewayAuthConfig{Enabled: true, SharedSecretEnv: "GATEWAY_ENVELOPE"}
	cfg.Gateway.StateDirectory = filepath.Join(t.TempDir(), "gateway-state")
	cfg.Gateway.Custody = config.GatewayCustodyConfig{SecretEnv: "GATEWAY_CUSTODY"}
	cfg.Evidence = config.EvidenceConfig{
		Enabled: true, QueueDirectory: queueDirectory,
		ReturnQueueDirectory: returnQueueDirectory, MaxItems: 10,
		MaxBytes: 4 << 20, RetryIntervalS: 1, StoreProbeIntervalS: 900, EndpointEnv: "EVIDENCE_ENDPOINT",
		ClientIDEnv: "EVIDENCE_CLIENT", SecretEnv: "EVIDENCE_SECRET",
	}

	mainBroker := newFakeBroker()
	evidenceBroker := newFakeBroker()
	deps := baseDeps(t, cfg, mainBroker, &fakeProvider{healthy: true}, newFakeHeartbeat())
	deps.newBroker = func(opts broker.Options) (brokerClient, error) {
		if opts.ClientID == defaultEvidenceClientID {
			return evidenceBroker, nil
		}
		return mainBroker, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, "gateway.yaml", deps) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	deadline := time.Now().Add(eventBound)
	for {
		resp, getErr := http.Get("http://" + addr + "/health") //nolint:noctx
		if getErr == nil {
			defer resp.Body.Close()
			var health site.SiteHealth
			if err := json.NewDecoder(resp.Body).Decode(&health); err != nil {
				t.Fatal(err)
			}
			if health.Gateway.EvidenceDelivery == nil {
				t.Fatal("enabled evidence courier is absent from site health")
			}
			if health.Gateway.EvidenceDelivery.Degraded {
				if health.Status != site.SiteStatusDegraded ||
					health.Gateway.EvidenceDelivery.Pending != 1 ||
					health.Gateway.EvidenceDelivery.LastError != "channel_unavailable" {
					t.Fatalf("degraded evidence delivery = %#v; site status = %q", health.Gateway.EvidenceDelivery, health.Status)
				}
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("site health server did not become ready: %v", getErr)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestGatewaySiteHealthDisabledDoesNotStartServer(t *testing.T) {
	cfg := validConfig()
	cfg.SiteHealth = config.SiteHealthConfig{Enabled: false}

	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, "gateway.yaml", baseDeps(t, cfg, fb, fp, hb)) }()

	select {
	case <-fb.subscribed:
	case <-time.After(eventBound):
		cancel()
		t.Fatal("gateway did not start")
	}

	// default listen addr must not be in use
	_, err := http.Get("http://" + config.DefaultSiteHealthListenAddr + "/health") //nolint:noctx
	if err == nil {
		cancel()
		t.Fatal("site health server should not be listening when disabled")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runGateway returned error: %v", err)
		}
	case <-time.After(eventBound):
		t.Fatal("gateway did not stop")
	}
}

func TestGatewaySiteHealthConstructsRuntimeClientForPosture(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

	cfg := validConfig()
	cfg.SiteHealth = config.SiteHealthConfig{Enabled: true, ListenAddr: addr}

	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	deps := baseDeps(t, cfg, fb, fp, hb)

	runtimeClientCalled := false
	fakeRC := &runtimeclient.FakeClient{
		HealthSnapshot: runtimeclient.HealthSnapshot{DeviceID: "dev-01"},
	}
	deps.newRuntimeClient = func(_ brokerClient, _ ...runtimeclient.MQTTClientOption) (runtimeclient.Client, error) {
		runtimeClientCalled = true
		return fakeRC, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, "gateway.yaml", deps) }()
	select {
	case <-fb.subscribed:
	case <-time.After(eventBound):
		cancel()
		t.Fatal("gateway did not subscribe")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runGateway returned error: %v", err)
		}
	case <-time.After(eventBound):
		t.Fatal("gateway did not stop")
	}
	if !runtimeClientCalled {
		t.Fatal("site health enabled: expected runtime client to be constructed")
	}
}

func TestGatewaySiteHealthPostureFetchedAfterHeartbeat(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

	cfg := validConfig()
	cfg.SiteHealth = config.SiteHealthConfig{Enabled: true, ListenAddr: addr}

	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	registry := site.NewRegistry()
	deps := baseDeps(t, cfg, fb, fp, hb)
	deps.newSiteRegistry = func() *site.Registry { return registry }
	deps.newRuntimeClient = func(_ brokerClient, _ ...runtimeclient.MQTTClientOption) (runtimeclient.Client, error) {
		return &runtimeclient.FakeClient{
			HealthSnapshot: runtimeclient.HealthSnapshot{
				DeviceID: "dev-01",
				GatewayBrokerPosture: &runtimeclient.GatewayBrokerPosture{
					Available:            true,
					RequiresACLHardening: true,
				},
				StateStoreEncryption: &runtimeclient.StateStoreEncryptionPosture{
					Available: true,
					Satisfied: true,
				},
			},
		}, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, "gateway.yaml", deps) }()

	select {
	case <-fb.subscribed:
	case <-time.After(eventBound):
		t.Fatal("gateway did not subscribe")
	}

	var handler broker.MessageHandler
	deadline := time.Now().Add(eventBound)
	for time.Now().Before(deadline) {
		handler = fb.handlerFor("ori/dev-01/runtime/heartbeat")
		if handler != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if handler == nil {
		t.Fatalf("missing runtime heartbeat handler, got topics %v", fb.subscribeTopics)
	}

	payload, err := json.Marshal(contracts.RuntimeNodeHeartbeat{
		DeviceID:       "dev-01",
		Status:         site.NodeStatusHealthy,
		LastSeenMS:     1_700_000_000_000,
		ActiveTriggers: []string{},
	})
	if err != nil {
		t.Fatal(err)
	}
	handler("ori/dev-01/runtime/heartbeat", payload)

	deadline = time.Now().Add(eventBound)
	for time.Now().Before(deadline) {
		snapshot := registry.Snapshot()
		if len(snapshot) == 1 && snapshot[0].Posture != nil {
			p := snapshot[0].Posture
			if p.BrokerHardening == nil || !p.BrokerHardening.Available || !p.BrokerHardening.RequiresACLHardening {
				t.Fatalf("broker hardening posture wrong: %#v", p.BrokerHardening)
			}
			if p.Encryption == nil || !p.Encryption.Available || !p.Encryption.Satisfied {
				t.Fatalf("encryption posture wrong: %#v", p.Encryption)
			}
			cancel()
			if err := <-done; err != nil {
				t.Fatalf("runGateway returned error: %v", err)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("posture not set after heartbeat; registry: %#v", registry.Snapshot())
}

func TestPostureDebouncer(t *testing.T) {
	d := newPostureDebouncer()

	if !d.tryStart("dev-1") {
		t.Fatal("first tryStart should succeed")
	}
	if d.tryStart("dev-1") {
		t.Fatal("second tryStart while in-flight should be rejected")
	}
	// Independent device is unaffected.
	if !d.tryStart("dev-2") {
		t.Fatal("tryStart for a different device should succeed")
	}

	d.done("dev-1")
	if !d.tryStart("dev-1") {
		t.Fatal("tryStart after done should succeed")
	}
}

func TestPostureDebouncerLimitsToOneGoroutinePerDevice(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

	cfg := validConfig()
	cfg.SiteHealth = config.SiteHealthConfig{Enabled: true, ListenAddr: addr}

	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	registry := site.NewRegistry()
	deps := baseDeps(t, cfg, fb, fp, hb)
	deps.newSiteRegistry = func() *site.Registry { return registry }

	// Controlled fake: Health() blocks until unblocked, counting concurrent calls.
	var (
		healthMu      sync.Mutex
		concurrentMax int
		concurrent    int
		unblock       = make(chan struct{})
	)
	deps.newRuntimeClient = func(_ brokerClient, _ ...runtimeclient.MQTTClientOption) (runtimeclient.Client, error) {
		return &blockingHealthClient{
			onHealth: func() {
				healthMu.Lock()
				concurrent++
				if concurrent > concurrentMax {
					concurrentMax = concurrent
				}
				healthMu.Unlock()
				<-unblock
				healthMu.Lock()
				concurrent--
				healthMu.Unlock()
			},
			snapshot: runtimeclient.HealthSnapshot{DeviceID: "dev-01"},
		}, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, "gateway.yaml", deps) }()

	select {
	case <-fb.subscribed:
	case <-time.After(eventBound):
		t.Fatal("gateway did not subscribe")
	}
	var handler broker.MessageHandler
	deadline := time.Now().Add(eventBound)
	for time.Now().Before(deadline) {
		handler = fb.handlerFor("ori/dev-01/runtime/heartbeat")
		if handler != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if handler == nil {
		t.Fatalf("missing heartbeat handler")
	}

	payload, err := json.Marshal(contracts.RuntimeNodeHeartbeat{
		DeviceID: "dev-01", Status: site.NodeStatusHealthy,
		LastSeenMS: 1_700_000_000_000, ActiveTriggers: []string{},
	})
	if err != nil {
		t.Fatal(err)
	}

	// The first heartbeat starts a fetch; wait until it is inside Health(),
	// so the next two arrive while it is in flight.
	handler("ori/dev-01/runtime/heartbeat", payload)
	inFlight := time.Now().Add(eventBound)
	for {
		healthMu.Lock()
		entered := concurrent
		healthMu.Unlock()
		if entered == 1 {
			break
		}
		if time.Now().After(inFlight) {
			t.Fatal("the first posture fetch never reached Health")
		}
		time.Sleep(5 * time.Millisecond)
	}
	handler("ori/dev-01/runtime/heartbeat", payload)
	handler("ori/dev-01/runtime/heartbeat", payload)

	// An absence window: a second fetch the debouncer wrongly started would
	// enter Health() within it.
	time.Sleep(50 * time.Millisecond)

	// Unblock all in-flight fetches and let them finish.
	close(unblock)
	time.Sleep(50 * time.Millisecond)

	healthMu.Lock()
	max := concurrentMax
	healthMu.Unlock()

	if max > 1 {
		t.Errorf("debouncer allowed %d concurrent posture fetches for the same device, want 1", max)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runGateway returned error: %v", err)
		}
	case <-time.After(eventBound):
		t.Fatal("gateway did not stop")
	}
}

// blockingHealthClient is a runtimeclient.Client whose Health call invokes onHealth
// (which may block) then returns the configured snapshot.
type blockingHealthClient struct {
	onHealth func()
	snapshot runtimeclient.HealthSnapshot
}

func (c *blockingHealthClient) Health(_ context.Context, req runtimeclient.HealthRequest) (runtimeclient.HealthSnapshot, error) {
	if _, err := runtimeclient.NormalizeHealthRequest(req); err != nil {
		return runtimeclient.HealthSnapshot{}, err
	}
	if c.onHealth != nil {
		c.onHealth()
	}
	return c.snapshot, nil
}

func (c *blockingHealthClient) SensorHistory(_ context.Context, _ runtimeclient.SensorHistoryRequest) ([]runtimeclient.SensorAggregate, error) {
	return nil, nil
}
func (c *blockingHealthClient) ActionLog(_ context.Context, _ runtimeclient.ActionLogRequest) ([]runtimeclient.ActionLogEntry, error) {
	return nil, nil
}
func (c *blockingHealthClient) TierCDecisionLog(_ context.Context, _ runtimeclient.TierCDecisionLogRequest) ([]runtimeclient.TierCDecisionEntry, error) {
	return nil, nil
}
func (c *blockingHealthClient) ReasoningLog(_ context.Context, _ runtimeclient.ReasoningLogRequest) ([]runtimeclient.ReasoningLogEntry, error) {
	return nil, nil
}

func TestMainTierCEnrichmentUnderGatewayAuthDropsUnsignedAndSignsResponses(t *testing.T) {
	t.Setenv("GATEWAY_ENVELOPE", "runtime-gateway-envelope-secret")
	cfg := validConfig()
	cfg.Gateway.Auth = config.GatewayAuthConfig{Enabled: true, SharedSecretEnv: "GATEWAY_ENVELOPE"}
	cfg.Gateway.StateDirectory = filepath.Join(t.TempDir(), "gateway-state")
	cfg.Reporting = config.ReportingConfig{
		Provider:        config.ReportingProviderGemini,
		Gemini:          config.ReportingGeminiConfig{APIKeyEnv: "GEMINI_API_KEY", Model: "gemini-2.5-flash"},
		TierCEnrichment: config.TierCEnrichmentConfig{Enabled: true},
	}
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	enrichmentProvider := &fakeTierCEnrichmentProvider{}
	deps := baseDeps(t, cfg, fb, fp, hb)
	deps.newTierCEnrichmentProvider = func(config.ReportingConfig) (enrichment.Provider, error) {
		return enrichmentProvider, nil
	}
	clock := deps.now
	if clock == nil {
		clock = time.Now
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- runGateway(ctx, "gateway.yaml", deps)
	}()
	select {
	case <-fb.subscribed:
	case <-time.After(eventBound):
		t.Fatal("gateway did not subscribe")
	}
	var handler broker.MessageHandler
	deadline := time.Now().Add(eventBound)
	for time.Now().Before(deadline) && handler == nil {
		handler = fb.handlerFor("ori/dev-01/tier_c/enrichment/request")
		time.Sleep(10 * time.Millisecond)
	}
	if handler == nil {
		t.Fatalf("missing tier c enrichment handler, got topics %v", fb.subscribeTopics)
	}
	responsePayload := func() []byte {
		fb.mu.Lock()
		defer fb.mu.Unlock()
		for _, msg := range fb.published {
			if msg.topic == "ori/dev-01/tier_c/enrichment/response" {
				return append([]byte(nil), msg.payload...)
			}
		}
		return nil
	}

	handler("ori/dev-01/tier_c/enrichment/request", validTierCEnrichmentRequestPayload(t))
	time.Sleep(100 * time.Millisecond)
	if responsePayload() != nil {
		t.Fatal("an unsigned enrichment request was answered while gateway auth is enabled")
	}
	enrichmentProvider.mu.Lock()
	unsignedReached := len(enrichmentProvider.requests)
	enrichmentProvider.mu.Unlock()
	if unsignedReached != 0 {
		t.Fatalf("an unsigned enrichment request reached the provider %d times", unsignedReached)
	}

	var req contracts.TierCEnrichmentRequest
	if err := json.Unmarshal(validTierCEnrichmentRequestPayload(t), &req); err != nil {
		t.Fatal(err)
	}
	auth, err := mqttauth.Sign(req, contracts.TierCEnrichmentRequestMessageType, req.DeviceID, req.RequestID, clock().UnixMilli(), "runtime-gateway-envelope-secret")
	if err != nil {
		t.Fatal(err)
	}
	req.Auth = &auth
	signed, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	handler("ori/dev-01/tier_c/enrichment/request", signed)

	deadline = time.Now().Add(eventBound)
	for time.Now().Before(deadline) {
		if payload := responsePayload(); payload != nil {
			verifier, err := mqttauth.NewVerifier(mqttauth.Config{SharedSecret: "runtime-gateway-envelope-secret", Now: clock})
			if err != nil {
				t.Fatal(err)
			}
			verified, err := verifier.VerifyJSON(payload, contracts.TierCEnrichmentResponseMessageType, "dev-01", "enrich-1")
			if err != nil {
				t.Fatalf("enrichment response does not verify: %v", err)
			}
			if verified["proposal_id"] != "proposal-1" || verified["explanation"] == "" {
				t.Fatalf("unexpected verified enrichment response: %v", verified)
			}
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("runGateway returned %v", err)
				}
			case <-time.After(eventBound):
				t.Fatal("gateway did not stop")
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for the signed tier c enrichment response")
}

func TestMainReasoningUnderGatewayAuthDropsUnsignedAndSignsResponses(t *testing.T) {
	t.Setenv("GATEWAY_ENVELOPE", "runtime-gateway-envelope-secret")
	cfg := validConfig()
	cfg.Gateway.Auth = config.GatewayAuthConfig{Enabled: true, SharedSecretEnv: "GATEWAY_ENVELOPE"}
	cfg.Gateway.StateDirectory = filepath.Join(t.TempDir(), "gateway-state")
	fb := newFakeBroker()
	fp := &fakeProvider{healthy: true}
	hb := newFakeHeartbeat()
	deps := baseDeps(t, cfg, fb, fp, hb)
	clock := deps.now
	if clock == nil {
		clock = time.Now
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- runGateway(ctx, "gateway.yaml", deps)
	}()
	select {
	case <-fb.subscribed:
	case <-time.After(eventBound):
		t.Fatal("gateway did not subscribe")
	}
	var handler broker.MessageHandler
	deadline := time.Now().Add(eventBound)
	for time.Now().Before(deadline) && handler == nil {
		handler = fb.handlerFor(contracts.GatewayReasoningRequestTopicFilter)
		time.Sleep(10 * time.Millisecond)
	}
	if handler == nil {
		t.Fatalf("missing reasoning handler, got topics %v", fb.subscribeTopics)
	}
	responsePayload := func() []byte {
		fb.mu.Lock()
		defer fb.mu.Unlock()
		for _, msg := range fb.published {
			if msg.topic == "ori/site-a/reasoning/response" {
				return append([]byte(nil), msg.payload...)
			}
		}
		return nil
	}

	handler("ori/site-a/reasoning/request", validRequestPayload(t))
	time.Sleep(100 * time.Millisecond)
	if responsePayload() != nil {
		t.Fatal("an unsigned reasoning request was answered while gateway auth is enabled")
	}

	var req contracts.ReasoningRequest
	if err := json.Unmarshal(validRequestPayload(t), &req); err != nil {
		t.Fatal(err)
	}
	auth, err := mqttauth.Sign(req, contracts.ReasoningRequestMessageType, req.DeviceID, req.RequestID, clock().UnixMilli(), "runtime-gateway-envelope-secret")
	if err != nil {
		t.Fatal(err)
	}
	req.Auth = &auth
	signed, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	handler("ori/site-a/reasoning/request", signed)

	deadline = time.Now().Add(eventBound)
	for time.Now().Before(deadline) {
		if payload := responsePayload(); payload != nil {
			verifier, err := mqttauth.NewVerifier(mqttauth.Config{SharedSecret: "runtime-gateway-envelope-secret", Now: clock})
			if err != nil {
				t.Fatal(err)
			}
			verified, err := verifier.VerifyJSON(payload, contracts.ReasoningResponseMessageType, "site-a", "req-1")
			if err != nil {
				t.Fatalf("reasoning response does not verify: %v", err)
			}
			if verified["action_tier"] != contracts.ActionTierC || verified["device_id"] != "site-a" {
				t.Fatalf("unexpected verified reasoning response: %v", verified)
			}
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("runGateway returned %v", err)
				}
			case <-time.After(eventBound):
				t.Fatal("gateway did not stop")
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for the signed reasoning response")
}

func TestInboundAckResultLogsAnUnrecognisedReasonQuoted(t *testing.T) {
	var logs syncBuffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	logInboundAckResult(logger, courier.NewUnrecognisedInboundReasonError("refused", "not_a\n\"reason\""))
	logInboundAckResult(logger, errors.New("evidence: acknowledgement does not name the queued authority artifact"))
	logInboundAckResult(logger, nil)
	out := logs.String()
	for _, want := range []string{
		`level=WARN msg="evidence inbound acknowledgement unrecognised; authority artifact held until a receiver state change" outcome="\"refused\"" reason="\"not_a\\n\\\"reason\\\"\""` + "\n",
		`level=WARN msg="evidence inbound acknowledgement refused" error="evidence: acknowledgement does not name the queued authority artifact"` + "\n",
	} {
		if strings.Count(out, want) != 1 {
			t.Fatalf("log line %q not logged once:\n%s", want, out)
		}
	}
	if strings.Count(out, "\n") != 2 {
		t.Fatalf("a nil result was logged:\n%s", out)
	}
}
