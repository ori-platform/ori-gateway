// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/gatewaystate"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
	"github.com/ori-platform/ori-gateway/internal/site"
)

const retainedStoreFile = ".ori-retained-critical-v1"

type retainedHealth struct {
	Gateway struct {
		Status string `json:"status"`
	} `json:"gateway"`
	Nodes []struct {
		DeviceID           string   `json:"device_id"`
		Status             string   `json:"status"`
		GatewayObserved    bool     `json:"gateway_observed"`
		Stale              bool     `json:"stale"`
		DegradationReasons []string `json:"degradation_reasons"`
	} `json:"nodes"`
}

// retainedGateway is one run of the gateway over a state directory a test
// keeps across runs.
type retainedGateway struct {
	fb   *fakeBroker
	addr string
	stop func()
}

func startRetainedGateway(t *testing.T, stateDir string, devices []string) retainedGateway {
	t.Helper()
	cfg := validConfig()
	cfg.Gateway.DeviceIDs = devices
	cfg.Gateway.StateDirectory = stateDir
	cfg.SiteHealth = config.SiteHealthConfig{Enabled: true, ListenAddr: loopbackAddr(t)}
	fb := newFakeBroker()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- runGateway(ctx, "gateway.yaml", baseDeps(t, cfg, fb, &fakeProvider{healthy: true}, newFakeHeartbeat()))
	}()
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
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
	t.Cleanup(stop)
	topic := "ori/" + devices[0] + "/runtime/heartbeat"
	deadline := time.Now().Add(eventBound)
	for fb.handlerFor(topic) == nil {
		if time.Now().After(deadline) {
			t.Fatal("the runtime heartbeat topic was never subscribed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	return retainedGateway{fb: fb, addr: cfg.SiteHealth.ListenAddr, stop: stop}
}

func (g retainedGateway) heartbeat(t *testing.T, deviceID, status string, lastSeenMS int64) {
	t.Helper()
	beat := map[string]any{
		"device_id": deviceID, "status": status, "last_seen_ms": lastSeenMS, "active_triggers": []string{},
	}
	auth, err := mqttauth.Sign(beat, contracts.RuntimeHeartbeatMessageType, deviceID, "", defaultTestNow.UnixMilli(), defaultTestGatewaySecret)
	if err != nil {
		t.Fatal(err)
	}
	beat["auth"] = auth
	payload, err := json.Marshal(beat)
	if err != nil {
		t.Fatal(err)
	}
	topic := "ori/" + deviceID + "/runtime/heartbeat"
	g.fb.handlerFor(topic)(topic, payload)
}

func (g retainedGateway) health(t *testing.T) retainedHealth {
	t.Helper()
	deadline := time.Now().Add(eventBound)
	for {
		resp, err := http.Get("http://" + g.addr + "/health") //nolint:noctx
		if err == nil {
			defer resp.Body.Close()
			var health retainedHealth
			if err := json.NewDecoder(resp.Body).Decode(&health); err != nil {
				t.Fatal(err)
			}
			return health
		}
		if time.Now().After(deadline) {
			t.Fatalf("site health never served: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func waitForStore(t *testing.T, stateDir string, holds func(string) bool) {
	t.Helper()
	deadline := time.Now().Add(eventBound)
	for {
		data, err := os.ReadFile(filepath.Join(stateDir, retainedStoreFile))
		if err == nil && holds(string(data)) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the retained-critical store never held what was expected: %q, %v", data, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestACriticalNodeStaysCriticalAcrossAGatewayRestart: a node whose last
// heartbeat was critical, silent across a restart, is projected critical,
// not observed and stale, with no reasons restored, until its next heartbeat
// replaces it (gateway-api/v2 Site Health, Eviction; gateway-config/v2 The
// retained-critical store).
func TestACriticalNodeStaysCriticalAcrossAGatewayRestart(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "gateway-state")
	first := startRetainedGateway(t, stateDir, []string{"dev-01"})
	first.heartbeat(t, "dev-01", "critical", 1000)
	waitForStore(t, stateDir, func(s string) bool { return strings.Contains(s, `"dev-01"`) })
	first.stop()

	second := startRetainedGateway(t, stateDir, []string{"dev-01"})
	health := second.health(t)
	if len(health.Nodes) != 1 {
		t.Fatalf("nodes = %+v", health.Nodes)
	}
	n := health.Nodes[0]
	if n.Status != "critical" || n.GatewayObserved || !n.Stale || n.DegradationReasons != nil {
		t.Fatalf("after the restart dev-01 = %+v, want critical, not observed, stale, no reasons", n)
	}
	if health.Gateway.Status == "degraded" {
		t.Fatal("a readable store degraded the gateway")
	}

	second.heartbeat(t, "dev-01", "healthy", 2000)
	if n := second.health(t).Nodes[0]; n.Status != "healthy" || !n.GatewayObserved {
		t.Fatalf("after a healthy heartbeat dev-01 = %+v, want healthy and observed", n)
	}
	waitForStore(t, stateDir, func(s string) bool { return !strings.Contains(s, `"dev-01"`) })
}

// TestARemovedDeviceIsNotRestored: an entry for a device no longer in
// gateway.device_ids is discarded at the restart.
func TestARemovedDeviceIsNotRestored(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "gateway-state")
	first := startRetainedGateway(t, stateDir, []string{"dev-01", "dev-02"})
	first.heartbeat(t, "dev-01", "critical", 1000)
	waitForStore(t, stateDir, func(s string) bool { return strings.Contains(s, `"dev-01"`) })
	first.stop()

	second := startRetainedGateway(t, stateDir, []string{"dev-02"})
	health := second.health(t)
	if len(health.Nodes) != 1 || health.Nodes[0].DeviceID != "dev-02" || health.Nodes[0].Status != "degraded" {
		t.Fatalf("nodes = %+v, want only dev-02, degraded", health.Nodes)
	}
}

// TestAnUnreadableRetainedCriticalStoreDegradesTheGatewayButStartsIt: the
// store confers no authority, so the gateway starts and reports degraded.
func TestAnUnreadableRetainedCriticalStoreDegradesTheGatewayButStartsIt(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "gateway-state")
	first := startRetainedGateway(t, stateDir, []string{"dev-01"})
	first.stop()
	if err := os.WriteFile(filepath.Join(stateDir, retainedStoreFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	second := startRetainedGateway(t, stateDir, []string{"dev-01"})
	if status := second.health(t).Gateway.Status; status != "degraded" {
		t.Fatalf("gateway status = %q with an unreadable store, want degraded", status)
	}
	// A critical heartbeat is still projected at once, and the corrupt store
	// is never replaced while it cannot be read.
	second.heartbeat(t, "dev-01", "critical", 1000)
	if n := second.health(t).Nodes[0]; n.Status != "critical" {
		t.Fatalf("dev-01 = %+v, want critical", n)
	}
	time.Sleep(200 * time.Millisecond)
	if data, err := os.ReadFile(filepath.Join(stateDir, retainedStoreFile)); err != nil || string(data) != "{" {
		t.Fatalf("an unreadable store was replaced: %q, %v", data, err)
	}
}

// TestAGatewayWithoutAStateDirectoryRefusesToStart: every gateway keeps one
// (gateway-config/v2 gateway.state_directory, required).
func TestAGatewayWithoutAStateDirectoryRefusesToStart(t *testing.T) {
	cfg := validConfig()
	setDeviceSecrets(t, &cfg, defaultTestGatewaySecret)
	deps := baseDeps(t, cfg, newFakeBroker(), &fakeProvider{healthy: true}, newFakeHeartbeat())
	deps.loadConfig = func(string) (config.Config, error) { return cfg, nil }
	err := runGateway(context.Background(), "gateway.yaml", deps)
	if err == nil || !strings.Contains(err.Error(), "gateway.state_directory is required") {
		t.Fatalf("runGateway = %v, want a refusal for the missing state directory", err)
	}
}

// hungRetainedStore holds every write of the retained-critical store until
// release is closed, as a stalled disk would.
type hungRetainedStore struct {
	inner   site.RetainedStore
	entered chan struct{}
	release chan struct{}
	writing atomic.Int32
}

func (s *hungRetainedStore) Read() ([]byte, error) { return s.inner.Read() }

func (s *hungRetainedStore) Write(data []byte) error {
	s.writing.Add(1)
	defer s.writing.Add(-1)
	select {
	case s.entered <- struct{}{}:
	default:
	}
	<-s.release
	return s.inner.Write(data)
}

// TestAStalledRetainedCriticalWriteHoldsTheStateDirectoryAtAStop stops the
// gateway while a write of the retained-critical store hangs: past the
// quiescence bound the process ends with status 1 without releasing the
// state directory, and a write that lands inside the bound lets the stop
// release it (gateway-config/v2 gateway.state_directory rules 3 and 13).
func TestAStalledRetainedCriticalWriteHoldsTheStateDirectoryAtAStop(t *testing.T) {
	for _, lands := range []bool{false, true} {
		t.Run(map[bool]string{false: "past the bound", true: "inside the bound"}[lands], func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "gateway-state")
			cfg := validConfig()
			cfg.Gateway.StateDirectory = dir
			fb := newFakeBroker()
			deps := baseDeps(t, cfg, fb, &fakeProvider{healthy: true}, newFakeHeartbeat())
			deps.logger = slog.New(slog.DiscardHandler)
			var exited atomic.Int32
			deps.exitProcess = func(code int) { exited.Store(int32(code)) }
			deps.stateQuiescenceBound = 200 * time.Millisecond
			if lands {
				deps.stateQuiescenceBound = 5 * time.Second
			}
			hung := &hungRetainedStore{entered: make(chan struct{}, 1), release: make(chan struct{})}
			deps.retainedStore = func(inner site.RetainedStore) site.RetainedStore {
				hung.inner = inner
				return hung
			}
			released := false
			release := func() {
				if !released {
					released = true
					close(hung.release)
				}
			}
			// Registered after the state directory's TempDir, so it runs
			// first: a released write lands before the directory is removed.
			t.Cleanup(func() {
				release()
				deadline := time.Now().Add(eventBound)
				for hung.writing.Load() > 0 && time.Now().Before(deadline) {
					time.Sleep(time.Millisecond)
				}
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- runGateway(ctx, "gateway.yaml", deps) }()
			const topic = "ori/dev-01/runtime/heartbeat"
			deadline := time.Now().Add(eventBound)
			for fb.handlerFor(topic) == nil {
				if time.Now().After(deadline) {
					t.Fatal("the runtime heartbeat topic was never subscribed")
				}
				time.Sleep(10 * time.Millisecond)
			}
			fb.handlerFor(topic)(topic, signedHeartbeat(t, contracts.RuntimeNodeHeartbeat{
				DeviceID: "dev-01", Status: site.NodeStatusCritical, LastSeenMS: 1000, ActiveTriggers: []string{},
			}))
			select {
			case <-hung.entered:
			case <-time.After(eventBound):
				t.Fatal("no write of the retained-critical store was held")
			}
			cancel()
			if !lands {
				// The process is ended at the bound; here exitProcess only
				// records it, and the run stays joined to the store's loop,
				// which the outstanding write holds.
				deadline := time.Now().Add(eventBound)
				for exited.Load() != 1 {
					if time.Now().After(deadline) {
						t.Fatalf("exit status %d past the quiescence bound, want 1", exited.Load())
					}
					time.Sleep(5 * time.Millisecond)
				}
				if owner, err := gatewaystate.Acquire(dir); err == nil {
					_ = owner.Close()
					t.Fatal("a second owner acquired the state directory while a write was outstanding")
				}
				release()
				select {
				case err := <-done:
					if err == nil || !strings.Contains(err.Error(), "not quiescent") {
						t.Fatalf("runGateway = %v, want the stop reported not quiescent", err)
					}
				case <-time.After(eventBound):
					t.Fatal("runGateway did not return once the write landed")
				}
				if owner, err := gatewaystate.Acquire(dir); err == nil {
					_ = owner.Close()
					t.Fatal("the state directory was released in the process that ended without quiescence")
				}
				return
			}
			select {
			case err := <-done:
				t.Fatalf("runGateway returned (%v) with a write outstanding inside the bound", err)
			case <-time.After(200 * time.Millisecond):
			}
			release()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("runGateway = %v after quiescence", err)
				}
			case <-time.After(eventBound):
				t.Fatal("runGateway did not return once the write landed")
			}
			if exited.Load() != 0 {
				t.Fatal("a stop that reached quiescence ended the process")
			}
			owner, err := gatewaystate.Acquire(dir)
			if err != nil {
				t.Fatalf("after a quiescent stop the state directory is still held: %v", err)
			}
			_ = owner.Close()
		})
	}
}
