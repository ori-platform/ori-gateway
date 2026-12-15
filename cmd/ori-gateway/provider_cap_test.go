// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/provider"
)

// capProvider holds every reasoning call until release is closed or the
// call's context ends, counting calls and the most it saw in flight.
type capProvider struct {
	fakeProvider
	release  chan struct{}
	inFlight atomic.Int64
	peak     atomic.Int64
	calls    atomic.Int64
}

func (p *capProvider) Reason(ctx context.Context, req contracts.ReasoningRequest) (contracts.ReasoningResponse, error) {
	now := p.inFlight.Add(1)
	defer p.inFlight.Add(-1)
	for {
		peak := p.peak.Load()
		if now <= peak || p.peak.CompareAndSwap(peak, now) {
			break
		}
	}
	p.calls.Add(1)
	select {
	case <-p.release:
	case <-ctx.Done():
		return contracts.ReasoningResponse{}, ctx.Err()
	}
	return p.fakeProvider.Reason(ctx, req)
}

func longReasoningRequest(t *testing.T, deviceID, requestID string) []byte {
	t.Helper()
	return mustJSON(t, signReasoningRequest(t, contracts.ReasoningRequest{
		RequestID: requestID, DeviceID: deviceID, SensorType: "current_clamp", TriggerName: "overcurrent",
		Prompt: "p", ActionTierHint: contracts.ActionTierC, TimeoutMS: 8000,
	}))
}

// providerCallCap is the reasoning cap the gateway owns, the burst below
// exceeds it by two so two requests wait.
const providerCallCap = 4

// TestAHeartbeatIsNotDelayedWhileTheProviderCapIsFull fills the reasoning cap
// and its waiting room through a real broker: no more calls than the cap are
// in flight, and a runtime heartbeat still reaches site health while they
// are. Released, every request is answered, the waiting ones served.
func TestAHeartbeatIsNotDelayedWhileTheProviderCapIsFull(t *testing.T) {
	prov := &capProvider{fakeProvider: fakeProvider{healthy: true}, release: make(chan struct{})}
	brokerURL, siteAddr, now := startGatewayOnABroker(t, prov, nil)
	var once sync.Once
	release := func() { once.Do(func() { close(prov.release) }) }
	t.Cleanup(release)
	peer := newRuntimePeer(t, brokerURL, "ori/dev-01/reasoning/response")

	const sent = providerCallCap + 2
	for i := range sent {
		peer.publish(t, "ori/dev-01/reasoning/request", longReasoningRequest(t, "dev-01", fmt.Sprintf("cap-%d", i)))
	}
	waitUntil(t, "the cap to be full", func() bool { return prov.inFlight.Load() == providerCallCap })
	time.Sleep(100 * time.Millisecond)
	if got := prov.inFlight.Load(); got != providerCallCap {
		t.Fatalf("in flight = %d, want exactly the cap %d while two requests wait", got, providerCallCap)
	}
	peer.publish(t, "ori/dev-01/runtime/heartbeat", signedHeartbeat(t, contracts.RuntimeNodeHeartbeat{
		DeviceID: "dev-01", Status: "healthy", LastSeenMS: now().UnixMilli(), ActiveTriggers: []string{},
	}))
	waitUntil(t, "the heartbeat to reach site health while the cap is full", func() bool {
		_, nodes := siteIngress(t, siteAddr)
		return strings.Contains(string(mustJSON(t, nodes)), `"gateway_observed":true`)
	})
	release()
	waitUntil(t, "every request to be answered", func() bool {
		return len(peer.received("ori/dev-01/reasoning/response")) == sent
	})
	for _, raw := range peer.received("ori/dev-01/reasoning/response") {
		var reply contracts.ReasoningResponse
		if err := json.Unmarshal(raw, &reply); err != nil {
			t.Fatal(err)
		}
		if reply.Error != nil {
			t.Fatalf("request %s answered with an error: %s", reply.RequestID, *reply.Error)
		}
	}
	if peak := prov.peak.Load(); peak > providerCallCap {
		t.Fatalf("peak in flight = %d, over the cap %d", peak, providerCallCap)
	}
}

// TestAStopReleasesRequestsWaitingOnTheProviderCap stops the gateway with the
// cap full and requests waiting: runGateway returns promptly, having joined
// every one, and no waiter reached the provider.
func TestAStopReleasesRequestsWaitingOnTheProviderCap(t *testing.T) {
	prov := &capProvider{fakeProvider: fakeProvider{healthy: true}, release: make(chan struct{})}
	cfg := validConfig()
	fb := newFakeBroker()
	deps := baseDeps(t, cfg, fb, &prov.fakeProvider, newFakeHeartbeat())
	deps.logger = slog.New(slog.DiscardHandler)
	deps.newProvider = func(config.ProviderConfig) (provider.Provider, error) { return prov, nil }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, "gateway.yaml", deps) }()

	filter := contracts.GatewayReasoningRequestTopicFilter
	waitUntil(t, "the subscription", func() bool { return fb.handlerFor(filter) != nil })
	for i := range providerCallCap + 3 {
		fb.handlerFor(filter)("ori/dev-01/reasoning/request", longReasoningRequest(t, "dev-01", fmt.Sprintf("stop-%d", i)))
	}
	waitUntil(t, "the cap to be full", func() bool { return prov.inFlight.Load() == providerCallCap })
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(eventBound):
		t.Fatal("runGateway did not return: a waiter was not released")
	}
	if got := prov.calls.Load(); got != providerCallCap {
		t.Fatalf("provider calls = %d, want only the cap's %d: a waiter reached the provider", got, providerCallCap)
	}
}
