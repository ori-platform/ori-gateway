// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package heartbeat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
	mqttsrv "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/hooks/auth"
	"github.com/mochi-mqtt/server/v2/listeners"
	"github.com/ori-platform/ori-gateway/internal/broker"
	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/mochitest"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
	"github.com/ori-platform/ori-gateway/internal/provider"
)

type stubProvider struct {
	name    string
	healthy bool
}

func (s stubProvider) Name() string { return s.name }

func (s stubProvider) Healthy(context.Context) bool { return s.healthy }

func (s stubProvider) Reason(context.Context, contracts.ReasoningRequest) (contracts.ReasoningResponse, error) {
	return contracts.ReasoningResponse{}, errors.New("not implemented")
}

func startTestBroker(t *testing.T) (brokerURL string, stop func()) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}

	srv := mqttsrv.New(&mqttsrv.Options{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err := srv.AddHook(new(auth.AllowHook), nil); err != nil {
		t.Fatal(err)
	}
	tcp := listeners.NewTCP(listeners.Config{ID: "test", Address: addr})
	if err := srv.AddListener(tcp); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		_ = srv.Serve()
		close(done)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	return "tcp://" + addr, func() {
		mochitest.Close(t, srv, tcp)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Log("mqtt test broker shutdown timed out")
		}
	}
}

func TestHeartbeatPublishes(t *testing.T) {
	brokerURL, stop := startTestBroker(t)
	defer stop()

	ctx := t.Context()

	// A runtime receives the gateway heartbeat; the gateway's own client never
	// subscribes to it, so the receiver here is a plain MQTT client.
	client := mqtt.NewClient(mqtt.NewClientOptions().AddBroker(brokerURL).SetClientID("heartbeat-sub"))
	if token := client.Connect(); !token.WaitTimeout(5*time.Second) || token.Error() != nil {
		t.Fatalf("connect heartbeat subscriber: %v", token.Error())
	}
	defer client.Disconnect(100)

	received := make(chan contracts.Heartbeat, 1)
	token := client.Subscribe(contracts.GatewayHealthTopic, broker.QoSHeartbeat, func(_ mqtt.Client, msg mqtt.Message) {
		var beat contracts.Heartbeat
		if err := json.Unmarshal(msg.Payload(), &beat); err != nil {
			t.Errorf("unmarshal heartbeat: %v", err)
			return
		}
		select {
		case received <- beat:
		default:
		}
	})
	if !token.WaitTimeout(5*time.Second) || token.Error() != nil {
		t.Fatalf("subscribe heartbeat: %v", token.Error())
	}

	pubClient, err := broker.New(broker.Options{
		BrokerURL: brokerURL,
		ClientID:  "heartbeat-pub",
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := pubClient.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer pubClient.Disconnect(ctx)

	startedAt := time.Unix(1_700_000_000, 0)
	now := startedAt
	publisher, err := NewPublisher(PublishFromBroker(pubClient), stubProvider{name: "echo", healthy: true}, Options{
		Auth:      AuthConfig{SharedSecret: "site-local-secret"},
		Interval:  time.Hour,
		StartedAt: startedAt,
		Now:       func() time.Time { return now },
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	go func() { _ = publisher.Run(ctx) }()

	select {
	case beat := <-received:
		if beat.Status != StatusStarting {
			t.Fatalf("status = %q, want %q", beat.Status, StatusStarting)
		}
		if beat.Provider != "echo" {
			t.Fatalf("provider = %q", beat.Provider)
		}
		if beat.UptimeS < 0 {
			t.Fatalf("uptime_s = %v", beat.UptimeS)
		}
		if beat.TimestampMS <= 0 {
			t.Fatalf("timestamp_ms = %d", beat.TimestampMS)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for heartbeat")
	}
}

func TestHeartbeatPublishesHealthyAfterFirst(t *testing.T) {
	var payloads [][]byte
	var mu sync.Mutex
	publish := func(_ context.Context, payload []byte) error {
		mu.Lock()
		payloads = append(payloads, append([]byte(nil), payload...))
		mu.Unlock()
		return nil
	}

	ctx := t.Context()

	publisher, err := NewPublisher(publish, stubProvider{name: "echo", healthy: true}, Options{
		Auth:     AuthConfig{SharedSecret: "site-local-secret"},
		Interval: 10 * time.Millisecond,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	go func() { _ = publisher.Run(ctx) }()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(payloads)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(payloads) < 2 {
		t.Fatal("expected second heartbeat")
	}
	var second contracts.Heartbeat
	if err := json.Unmarshal(payloads[1], &second); err != nil {
		t.Fatal(err)
	}
	if second.Status != StatusHealthy {
		t.Fatalf("status = %q, want healthy", second.Status)
	}
}

func TestHeartbeatRestartOnPanic(t *testing.T) {
	var calls atomic.Int32
	publish := func(context.Context, []byte) error {
		if calls.Add(1) == 1 {
			panic("boom")
		}
		return nil
	}

	ctx := t.Context()

	publisher, err := NewPublisher(publish, stubProvider{name: "echo", healthy: true}, Options{
		Auth:     AuthConfig{SharedSecret: "site-local-secret"},
		Interval: time.Hour,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	go func() { _ = publisher.Run(ctx) }()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if calls.Load() >= 2 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("publish calls = %d, want >= 2 after panic restart", calls.Load())
}

func TestHeartbeatFailureLimit(t *testing.T) {
	var fatalCalls atomic.Int32
	publish := func(context.Context, []byte) error {
		return errors.New("publish failed")
	}

	ctx := t.Context()

	publisher, err := NewPublisher(publish, stubProvider{name: "echo", healthy: true}, Options{
		Auth:         AuthConfig{SharedSecret: "site-local-secret"},
		Interval:     1 * time.Millisecond,
		FailureLimit: 3,
		Fatal:        func(int) { fatalCalls.Add(1) },
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() { done <- publisher.Run(ctx) }()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("expected fatal after repeated publish failures")
	}
	if got := fatalCalls.Load(); got != 1 {
		t.Fatalf("fatal calls = %d, want exactly 1", got)
	}
}

func TestHeartbeatPublishesImmediately(t *testing.T) {
	var firstAt time.Time
	var mu sync.Mutex
	publish := func(_ context.Context, _ []byte) error {
		mu.Lock()
		defer mu.Unlock()
		if firstAt.IsZero() {
			firstAt = time.Now()
		}
		return nil
	}

	ctx := t.Context()

	started := time.Now()
	publisher, err := NewPublisher(publish, stubProvider{name: "echo", healthy: true}, Options{
		Auth:     AuthConfig{SharedSecret: "site-local-secret"},
		Interval: time.Hour,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	go func() { _ = publisher.Run(ctx) }()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		got := !firstAt.IsZero()
		mu.Unlock()
		if got {
			mu.Lock()
			elapsed := firstAt.Sub(started)
			mu.Unlock()
			if elapsed > 500*time.Millisecond {
				t.Fatalf("first heartbeat took %v, expected immediate publish", elapsed)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("first heartbeat was not published immediately")
}

func TestHeartbeatProviderDegradedStatus(t *testing.T) {
	var payloads [][]byte
	var mu sync.Mutex
	publish := func(_ context.Context, payload []byte) error {
		mu.Lock()
		payloads = append(payloads, append([]byte(nil), payload...))
		mu.Unlock()
		return nil
	}

	ctx := t.Context()

	publisher, err := NewPublisher(publish, stubProvider{name: "llama_cpp", healthy: false}, Options{
		Auth:     AuthConfig{SharedSecret: "site-local-secret"},
		Interval: 20 * time.Millisecond,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	go func() { _ = publisher.Run(ctx) }()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(payloads)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(payloads) < 2 {
		t.Fatal("expected at least two heartbeats")
	}
	var first contracts.Heartbeat
	if err := json.Unmarshal(payloads[0], &first); err != nil {
		t.Fatal(err)
	}
	if first.Status != StatusStarting {
		t.Fatalf("first status = %q", first.Status)
	}
	var second contracts.Heartbeat
	if err := json.Unmarshal(payloads[1], &second); err != nil {
		t.Fatal(err)
	}
	if second.Status != StatusDegraded {
		t.Fatalf("second status = %q, want degraded", second.Status)
	}
}

func TestHeartbeatContextCancellationStopsCleanly(t *testing.T) {
	publish := func(context.Context, []byte) error { return nil }

	ctx, cancel := context.WithCancel(context.Background())
	publisher, err := NewPublisher(publish, stubProvider{name: "echo", healthy: true}, Options{
		Auth:     AuthConfig{SharedSecret: "site-local-secret"},
		Interval: time.Hour,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() { done <- publisher.Run(ctx) }()

	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run returned %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop after context cancellation")
	}
}

func TestHeartbeatTimestampsMonotonic(t *testing.T) {
	var timestamps []int64
	var mu sync.Mutex
	now := time.Unix(1_700_000_000, 0)
	publish := func(_ context.Context, payload []byte) error {
		var beat contracts.Heartbeat
		if err := json.Unmarshal(payload, &beat); err != nil {
			return err
		}
		mu.Lock()
		timestamps = append(timestamps, beat.TimestampMS)
		mu.Unlock()
		return nil
	}

	ctx := t.Context()

	publisher, err := NewPublisher(publish, stubProvider{name: "echo", healthy: true}, Options{
		Auth:      AuthConfig{SharedSecret: "site-local-secret"},
		Interval:  1 * time.Millisecond,
		StartedAt: now,
		Now: func() time.Time {
			now = now.Add(1 * time.Millisecond)
			return now
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	go func() { _ = publisher.Run(ctx) }()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(timestamps)
		mu.Unlock()
		if n >= 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	for i := 1; i < len(timestamps); i++ {
		if timestamps[i] <= timestamps[i-1] {
			t.Fatalf("timestamps not monotonic: %v", timestamps)
		}
	}
}

func TestHeartbeatUptimeIsFloat64(t *testing.T) {
	payloads := make(chan []byte, 1)
	publish := func(_ context.Context, p []byte) error {
		select {
		case payloads <- append([]byte(nil), p...):
		default:
		}
		return nil
	}

	ctx := t.Context()

	startedAt := time.Unix(0, 0)
	now := startedAt.Add(2500 * time.Millisecond)
	publisher, err := NewPublisher(publish, provider.EchoProvider{}, Options{
		Auth:      AuthConfig{SharedSecret: "site-local-secret"},
		Interval:  time.Hour,
		StartedAt: startedAt,
		Now:       func() time.Time { return now },
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	go func() { _ = publisher.Run(ctx) }()

	var payload []byte
	select {
	case payload = <-payloads:
	case <-time.After(time.Second):
		t.Fatal("no heartbeat published")
	}

	var raw map[string]any
	if err := json.Unmarshal(payload, &raw); err != nil {
		t.Fatal(err)
	}
	uptime, ok := raw["uptime_s"].(float64)
	if !ok {
		t.Fatalf("uptime_s type = %T, want float64", raw["uptime_s"])
	}
	if uptime != 2.5 {
		t.Fatalf("uptime_s = %v, want 2.5", uptime)
	}
}

func TestHeartbeatSignedWhenAuthEnabled(t *testing.T) {
	payloads := make(chan []byte, 1)
	publish := func(_ context.Context, payload []byte) error {
		payloads <- append([]byte(nil), payload...)
		return nil
	}

	ctx := t.Context()

	startedAt := time.Unix(1_700_000_000, 0)
	now := startedAt.Add(2500 * time.Millisecond)
	publisher, err := NewPublisher(publish, stubProvider{name: "echo", healthy: true}, Options{
		Interval:  time.Hour,
		StartedAt: startedAt,
		Now:       func() time.Time { return now },
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:      AuthConfig{SharedSecret: "site-local-secret"},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = publisher.Run(ctx) }()

	var beat contracts.Heartbeat
	select {
	case payload := <-payloads:
		if err := json.Unmarshal(payload, &beat); err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("no heartbeat published")
	}
	if beat.Auth == nil {
		t.Fatal("expected signed heartbeat")
	}
	if beat.Auth.SignedAtMS != beat.TimestampMS {
		t.Fatalf("signed_at_ms = %d, want timestamp_ms %d", beat.Auth.SignedAtMS, beat.TimestampMS)
	}
	if beat.Auth.Scheme != contracts.HeartbeatAuthScheme {
		t.Fatalf("scheme = %q", beat.Auth.Scheme)
	}
	if !strings.HasPrefix(beat.Auth.Signature, "hmac-sha256:") {
		t.Fatalf("unexpected signature: %q", beat.Auth.Signature)
	}
}

func TestSignedHeartbeatIncludesWebhookBridgeInCanonicalPayload(t *testing.T) {
	payloads := make(chan []byte, 1)
	publish := func(_ context.Context, payload []byte) error {
		payloads <- append([]byte(nil), payload...)
		return nil
	}

	ctx := t.Context()
	startedAt := time.Unix(1_700_000_000, 0)
	now := startedAt.Add(time.Second)
	publisher, err := NewPublisher(publish, stubProvider{name: "echo", healthy: true}, Options{
		Interval:  time.Hour,
		StartedAt: startedAt,
		Now:       func() time.Time { return now },
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:      AuthConfig{SharedSecret: "site-local-secret"},
		WebhookBridge: func() *contracts.WebhookBridgePosture {
			return &contracts.WebhookBridgePosture{Enabled: true, Ready: true, ProviderCIDRCount: 1}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = publisher.Run(ctx) }()

	var beat contracts.Heartbeat
	select {
	case payload := <-payloads:
		if err := json.Unmarshal(payload, &beat); err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("no heartbeat published")
	}
	if beat.WebhookBridge == nil || !beat.WebhookBridge.Ready {
		t.Fatalf("webhook bridge posture missing from signed heartbeat: %#v", beat.WebhookBridge)
	}
	verified, err := SignHeartbeat(contracts.Heartbeat{
		Status:        beat.Status,
		UptimeS:       beat.UptimeS,
		Provider:      beat.Provider,
		SIMAvailable:  beat.SIMAvailable,
		TimestampMS:   beat.TimestampMS,
		WebhookBridge: beat.WebhookBridge,
	}, "site-local-secret")
	if err != nil {
		t.Fatal(err)
	}
	if beat.Auth == nil || verified.Auth == nil || beat.Auth.Signature != verified.Auth.Signature {
		t.Fatalf("signature did not include webhook bridge canonical payload: got %#v want %#v", beat.Auth, verified.Auth)
	}
}

func TestHeartbeatAuthRequiresSecret(t *testing.T) {
	_, err := NewPublisher(func(context.Context, []byte) error { return nil }, stubProvider{name: "echo", healthy: true}, Options{
		Interval: time.Hour,
		Auth:     AuthConfig{},
	})
	if err == nil {
		t.Fatal("expected auth secret validation error")
	}
}

func TestPublishFromBrokerRejectsNilClient(t *testing.T) {
	publish := PublishFromBroker(nil)
	if err := publish(context.Background(), []byte(`{}`)); err == nil {
		t.Fatal("expected nil broker client error")
	}
}

// TestHeartbeatCarriesSIMAvailableFalse: gateway-api/v2 freezes the
// heartbeat's sim_available member, and gateway-config/v3 configures no
// probe, so every heartbeat carries it, false.
func TestHeartbeatCarriesSIMAvailableFalse(t *testing.T) {
	payloads := make(chan []byte, 1)
	publish := func(_ context.Context, payload []byte) error {
		select {
		case payloads <- append([]byte(nil), payload...):
		default:
		}
		return nil
	}
	publisher, err := NewPublisher(publish, stubProvider{name: "echo", healthy: true}, Options{
		Interval: time.Hour,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:     AuthConfig{SharedSecret: "site-local-secret"},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = publisher.Run(t.Context()) }()

	select {
	case payload := <-payloads:
		var members map[string]json.RawMessage
		if err := json.Unmarshal(payload, &members); err != nil {
			t.Fatal(err)
		}
		if got, ok := members["sim_available"]; !ok || string(got) != "false" {
			t.Fatalf("sim_available = %q (present %v), want false in %s", got, ok, payload)
		}
	case <-time.After(time.Second):
		t.Fatal("no heartbeat published")
	}
}

func TestHeartbeatIncludesWebhookBridgePosture(t *testing.T) {
	payloads := make(chan []byte, 1)
	publish := func(_ context.Context, payload []byte) error {
		payloads <- append([]byte(nil), payload...)
		return nil
	}

	ctx := t.Context()

	publisher, err := NewPublisher(publish, stubProvider{name: "echo", healthy: true}, Options{
		Auth:     AuthConfig{SharedSecret: "site-local-secret"},
		Interval: time.Hour,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		WebhookBridge: func() *contracts.WebhookBridgePosture {
			return &contracts.WebhookBridgePosture{
				Enabled:                 true,
				Ready:                   true,
				LoopbackOnly:            false,
				SourceCIDRsConfigured:   true,
				ProviderCIDRCount:       2,
				RuntimeTargetConfigured: true,
				BodyLimitBytes:          65536,
				RequestTimeoutMS:        3000,
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = publisher.Run(ctx) }()

	var beat contracts.Heartbeat
	select {
	case payload := <-payloads:
		if err := json.Unmarshal(payload, &beat); err != nil {
			t.Fatal(err)
		}
		encoded := string(payload)
		for _, forbidden := range []string{"ORI_SMS_WEBHOOK_TOKEN", "ORI_SMS_WEBHOOK_HMAC_SECRET", "http://", "127.0.0.1/32"} {
			if strings.Contains(encoded, forbidden) {
				t.Fatalf("heartbeat leaked sensitive bridge config %q in %s", forbidden, encoded)
			}
		}
	case <-time.After(time.Second):
		t.Fatal("no heartbeat published")
	}
	if beat.WebhookBridge == nil || !beat.WebhookBridge.Ready || beat.WebhookBridge.ProviderCIDRCount != 2 {
		t.Fatalf("webhook bridge posture not published: %#v", beat.WebhookBridge)
	}
	if beat.WebhookBridge.BodyLimitBytes != 65536 || beat.WebhookBridge.RequestTimeoutMS != 3000 {
		t.Fatalf("webhook bridge limits not published: %#v", beat.WebhookBridge)
	}
}

// stalledMark is a durable mark whose writes after the start's never return
// until the test ends, as a hung disk's would.
type stalledMark struct {
	started atomic.Bool
	hung    chan struct{}
}

func (m *stalledMark) Found() (int64, bool) { return 0, false }

func (m *stalledMark) Persist(int64) error {
	if m.started.CompareAndSwap(false, true) {
		return nil
	}
	<-m.hung
	return nil
}

// TestAStalledMarkWriteDegradesTheHeartbeatWithoutStoppingIt signs every
// heartbeat from a durable clock whose mark writes hang after the start: the
// heartbeat keeps publishing, no beat waits longer than the write bound plus
// slack, it reports degraded, and the failure limit is never reached (GW-6
// counts only failures to build or publish).
func TestAStalledMarkWriteDegradesTheHeartbeatWithoutStoppingIt(t *testing.T) {
	mark := &stalledMark{hung: make(chan struct{})}
	t.Cleanup(func() { close(mark.hung) })
	clock, err := mqttauth.NewDurableSigningClock(time.Now, mark, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var beats []contracts.Heartbeat
	var at []time.Time
	publish := func(_ context.Context, payload []byte) error {
		var beat contracts.Heartbeat
		if err := json.Unmarshal(payload, &beat); err != nil {
			return err
		}
		mu.Lock()
		beats, at = append(beats, beat), append(at, time.Now())
		mu.Unlock()
		return nil
	}
	var fatal atomic.Bool
	publisher, err := NewPublisher(publish, stubProvider{name: "llama_cpp", healthy: true}, Options{
		Auth:     AuthConfig{SharedSecret: "site-local-secret"},
		Interval: 50 * time.Millisecond, FailureLimit: 2,
		Logger:       slog.New(slog.DiscardHandler),
		Fatal:        func(int) { fatal.Store(true) },
		SigningClock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = publisher.Run(t.Context()) }()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if fatal.Load() {
		t.Fatal("a stalled mark write reached the heartbeat failure limit")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(beats) < 20 {
		t.Fatalf("%d heartbeats in 4s; a stalled mark write stopped them", len(beats))
	}
	for i := 1; i < len(at); i++ {
		if gap := at[i].Sub(at[i-1]); gap > mqttauth.MarkWriteBound+500*time.Millisecond {
			t.Fatalf("heartbeat %d waited %v after the one before", i, gap)
		}
	}
	if last := beats[len(beats)-1]; last.Status != StatusDegraded {
		t.Fatalf("the heartbeat reports %q during an episode, want degraded", last.Status)
	}
}

// TestTheHeartbeatThatOpensAnEpisodeReportsIt jumps the wall clock past the
// signing reservation while every write after the start's hangs: the first
// heartbeat signed after the jump waits for the write bound, opens the
// episode, and already reports degraded, as does every heartbeat after it.
func TestTheHeartbeatThatOpensAnEpisodeReportsIt(t *testing.T) {
	mark := &stalledMark{hung: make(chan struct{})}
	t.Cleanup(func() { close(mark.hung) })
	var offset atomic.Int64
	now := func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
	clock, err := mqttauth.NewDurableSigningClock(now, mark, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	beats := make(chan contracts.Heartbeat, 64)
	publish := func(_ context.Context, payload []byte) error {
		var beat contracts.Heartbeat
		if err := json.Unmarshal(payload, &beat); err != nil {
			return err
		}
		beats <- beat
		return nil
	}
	publisher, err := NewPublisher(publish, stubProvider{name: "llama_cpp", healthy: true}, Options{
		Auth:     AuthConfig{SharedSecret: "site-local-secret"},
		Interval: 200 * time.Millisecond, Now: now,
		Logger: slog.New(slog.DiscardHandler), Fatal: func(int) {}, SigningClock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = publisher.Run(t.Context()) }()
	next := func() contracts.Heartbeat {
		t.Helper()
		select {
		case beat := <-beats:
			return beat
		case <-time.After(5 * time.Second):
			t.Fatal("no heartbeat")
			return contracts.Heartbeat{}
		}
	}
	next()
	offset.Store(int64(time.Minute))
	jumped := now().UnixMilli()
	// Drop any heartbeat already signed before the jump.
	beat := next()
	for beat.TimestampMS < jumped {
		beat = next()
	}
	for i := range 3 {
		if beat.Status != StatusDegraded {
			t.Fatalf("heartbeat %d after the jump, signed at %d during an episode, reports %q", i, beat.TimestampMS, beat.Status)
		}
		beat = next()
	}
}

// TestAPublishTheStopInterruptsIsNotAFailure holds a publish until the run is
// stopped, with a failure limit of one: the interrupted publish counts toward
// no limit, so stopping never ends the process.
func TestAPublishTheStopInterruptsIsNotAFailure(t *testing.T) {
	var fatalCalls atomic.Int32
	publishing := make(chan struct{})
	var once sync.Once
	publish := func(ctx context.Context, _ []byte) error {
		once.Do(func() { close(publishing) })
		<-ctx.Done()
		return fmt.Errorf("broker: publish: %w", ctx.Err())
	}
	ctx, cancel := context.WithCancel(context.Background())
	publisher, err := NewPublisher(publish, stubProvider{name: "echo", healthy: true}, Options{
		Auth:         AuthConfig{SharedSecret: "site-local-secret"},
		Interval:     time.Hour,
		FailureLimit: 1,
		Fatal:        func(int) { fatalCalls.Add(1) },
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- publisher.Run(ctx) }()
	<-publishing
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop after its context was cancelled")
	}
	if got := fatalCalls.Load(); got != 0 {
		t.Fatalf("fatal calls = %d, want none: an interrupted publish was counted as a failure", got)
	}
}

// TestAHeartbeatTheStoppedClockRefusesIsNotAFailure runs the publisher on a
// signing clock the decision to stop has already closed, while the run's own
// context is still live, as between the two steps of a stop, with a failure
// limit of one: the refusal counts toward no limit.
func TestAHeartbeatTheStoppedClockRefusesIsNotAFailure(t *testing.T) {
	var fatalCalls atomic.Int32
	clock, err := mqttauth.NewDurableSigningClock(time.Now, persistedMark{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	clock.Close()
	if _, err := clock.Next(); !errors.Is(err, mqttauth.ErrSigningClockClosed) {
		t.Fatalf("a closed clock issued %v, want ErrSigningClockClosed", err)
	}
	publisher, err := NewPublisher(func(context.Context, []byte) error { return nil }, stubProvider{name: "echo", healthy: true}, Options{
		Auth:         AuthConfig{SharedSecret: "site-local-secret"},
		Interval:     time.Millisecond,
		FailureLimit: 1,
		Fatal:        func(int) { fatalCalls.Add(1) },
		Logger:       slog.New(slog.DiscardHandler),
		SigningClock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- publisher.Run(ctx) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop after its context was cancelled")
	}
	if got := fatalCalls.Load(); got != 0 {
		t.Fatalf("fatal calls = %d, want none: a refusal by the stopped clock was counted as a failure", got)
	}
}

// persistedMark is a mark every write of which completes at once.
type persistedMark struct{}

func (persistedMark) Found() (int64, bool) { return 0, false }
func (persistedMark) Persist(int64) error  { return nil }

// TestHeartbeatIsDegradedWhileAStateStoreIsUnavailable reports degraded,
// even before the first publish and with a healthy provider, for exactly as
// long as the posture store, or the retained-critical store, is unavailable
// (gateway-config/v2 The posture store, The retained-critical store).
func TestHeartbeatIsDegradedWhileAStateStoreIsUnavailable(t *testing.T) {
	for name, set := range map[string]func(*Options, func() bool){
		"posture":           func(o *Options, f func() bool) { o.PostureStoreUnavailable = f },
		"retained-critical": func(o *Options, f func() bool) { o.RetainedCriticalStoreUnavailable = f },
		"alert-delivery":    func(o *Options, f func() bool) { o.AlertDeliveryStoreUnavailable = f },
		"app-notice":        func(o *Options, f func() bool) { o.AppNoticeStoreUnavailable = f },
	} {
		t.Run(name, func(t *testing.T) { testHeartbeatDegradedWhileUnavailable(t, set) })
	}
}

func testHeartbeatDegradedWhileUnavailable(t *testing.T, set func(*Options, func() bool)) {
	var unavailable atomic.Bool
	unavailable.Store(true)
	var payloads [][]byte
	var mu sync.Mutex
	publish := func(_ context.Context, payload []byte) error {
		mu.Lock()
		payloads = append(payloads, append([]byte(nil), payload...))
		mu.Unlock()
		return nil
	}
	opts := Options{
		Auth:     AuthConfig{SharedSecret: "site-local-secret"},
		Interval: 20 * time.Millisecond,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	set(&opts, unavailable.Load)
	publisher, err := NewPublisher(publish, stubProvider{name: "echo", healthy: true}, opts)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = publisher.Run(t.Context()) }()
	statusAt := func(i int) string {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			mu.Lock()
			if len(payloads) > i {
				var beat contracts.Heartbeat
				err := json.Unmarshal(payloads[i], &beat)
				mu.Unlock()
				if err != nil {
					t.Fatal(err)
				}
				return beat.Status
			}
			mu.Unlock()
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("no heartbeat %d", i)
		return ""
	}
	for i := range 2 {
		if got := statusAt(i); got != StatusDegraded {
			t.Fatalf("heartbeat %d status = %q while the store is unavailable, want degraded", i, got)
		}
	}
	unavailable.Store(false)
	mu.Lock()
	next := len(payloads) + 1
	mu.Unlock()
	if got := statusAt(next); got != StatusHealthy {
		t.Fatalf("status once the store is available = %q, want healthy", got)
	}
}
