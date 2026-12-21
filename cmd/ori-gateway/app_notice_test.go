// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/broker"
	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/gatewaystate"
	"github.com/ori-platform/ori-gateway/internal/heartbeat"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
)

var noticeDevices = []string{"site-a-edge-01", "site-a-edge-02"}

func noticeConfig(t *testing.T, lanApp bool) config.Config {
	t.Helper()
	cfg := validConfig()
	cfg.Gateway.DeviceIDs = noticeDevices
	cfg.Gateway.StateDirectory = filepath.Join(t.TempDir(), "gateway-state")
	cfg.SiteHealth = config.SiteHealthConfig{Enabled: true, ListenAddr: loopbackAddr(t)}
	if lanApp {
		certFile, keyFile := lanAppFiles(t)
		cfg.LanApp = lanAppConfig(certFile, keyFile)
		cfg.LanApp.DeviceID = noticeDevices[0]
	}
	return cfg
}

func runNoticeGateway(t *testing.T, cfg config.Config) (*fakeBroker, <-chan heartbeat.Options) {
	t.Helper()
	fb := newFakeBroker()
	hb := newFakeHeartbeat()
	deps := baseDeps(t, cfg, fb, &fakeProvider{healthy: true}, hb)
	built := make(chan heartbeat.Options, 1)
	deps.newHeartbeat = func(_ heartbeat.PublishFunc, _ heartbeat.ProviderStatus, opts heartbeat.Options) (heartbeatRunner, error) {
		built <- opts
		return hb, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, "gateway.yaml", deps) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("runGateway returned %v", err)
			}
		case <-time.After(eventBound):
			t.Error("gateway did not stop")
		}
	})
	return fb, built
}

// gatewayPosture reads the gateway operational posture of site health.
func gatewayPosture(t *testing.T, addr string) map[string]json.RawMessage {
	t.Helper()
	var health struct {
		Gateway map[string]json.RawMessage `json:"gateway"`
	}
	waitUntil(t, "site health", func() bool {
		resp, err := http.Get("http://" + addr + "/health") //nolint:noctx
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		return json.NewDecoder(resp.Body).Decode(&health) == nil && health.Gateway != nil
	})
	return health.Gateway
}

func signedNotice(t *testing.T, device, alertID string, signedAt int64) []byte {
	t.Helper()
	notice := map[string]any{
		"v": 1, "message_type": contracts.AppNoticeMessageType, "device_id": device, "alert_id": alertID,
		"notice": "optional", "class": "grid_power_restored", "text": "Grid power is back.", "created_at_ms": 1787000000000,
	}
	auth, err := mqttauth.Sign(notice, contracts.AppNoticeMessageType, device, alertID, signedAt, deviceSecretValue(defaultTestGatewaySecret, device))
	if err != nil {
		t.Fatal(err)
	}
	notice["auth"] = auth
	return mustJSON(t, notice)
}

// With lan_app enabled, the gateway subscribes to every configured device's
// notice topic at QoS 1, commits a signed notice to the store in its state
// directory, and answers accepted, signed from the shared clock under the
// alert_id; site health carries one app_notices member per device.
func TestAnAppNoticeIsHeldAndAcknowledged(t *testing.T) {
	cfg := noticeConfig(t, true)
	fb, built := runNoticeGateway(t, cfg)
	for _, device := range noticeDevices {
		topic := "ori/" + device + "/runtime/app-notice"
		waitUntil(t, "the app-notice subscription of "+device, func() bool { return fb.handlerFor(topic) != nil })
		fb.mu.Lock()
		qos := fb.subscribeQoSByTopic[topic]
		fb.mu.Unlock()
		if qos != broker.QoSAppNotice {
			t.Fatalf("%s subscribed at QoS %d", topic, qos)
		}
	}
	device := noticeDevices[1]
	topic := "ori/" + device + "/runtime/app-notice"
	const alertID = "q3Jx0bS6lVb8nT2aXw9e1g"
	fb.handlerFor(topic)(topic, signedNotice(t, device, alertID, defaultTestNow.UnixMilli()+1))
	var ack publishedMessage
	waitUntil(t, "the acknowledgement", func() bool {
		fb.mu.Lock()
		defer fb.mu.Unlock()
		for _, m := range fb.published {
			if m.topic == topic+"/ack" {
				ack = m
				return true
			}
		}
		return false
	})
	if ack.qos != 1 || ack.retain {
		t.Fatalf("acknowledgement qos %d retained %v", ack.qos, ack.retain)
	}
	verifier, err := mqttauth.NewVerifier(mqttauth.Config{Credentials: verifyCreds(t, defaultTestGatewaySecret, ""), Now: func() time.Time { return defaultTestNow }})
	if err != nil {
		t.Fatal(err)
	}
	var members map[string]any
	if err := verifier.VerifyJSONCorrelatedThenDecide(ack.payload, contracts.AppNoticeAckMessageType, device, "alert_id", alertID,
		func(m map[string]any) (bool, error) { members = m; return true, nil }); err != nil {
		t.Fatalf("the acknowledgement does not verify: %v", err)
	}
	if members["outcome"] != "accepted" || members["reason"] != "" {
		t.Fatalf("acknowledgement %s", ack.payload)
	}
	entries, err := os.ReadDir(filepath.Join(cfg.Gateway.StateDirectory, "app-notice-store"))
	if err != nil {
		t.Fatal(err)
	}
	held := 0
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".notice") {
			held++
		}
	}
	if held != 1 {
		t.Fatalf("the store holds %d notices", held)
	}
	posture := gatewayPosture(t, cfg.SiteHealth.ListenAddr)
	if got := string(posture["app_notices"]); got != `{"site-a-edge-01":{"state":"available"},"site-a-edge-02":{"state":"available"}}` {
		t.Fatalf("app_notices %s", got)
	}
	if opts := <-built; opts.AppNoticeStoreUnavailable == nil || opts.AppNoticeStoreUnavailable() {
		t.Fatal("the heartbeat does not read the app-notice store as available")
	}
}

// With lan_app disabled, nothing subscribes to a notice topic, no store is
// opened in the state directory, and site health carries no app_notices.
func TestDisabledLanAppHoldsNoNotices(t *testing.T) {
	cfg := noticeConfig(t, false)
	fb, built := runNoticeGateway(t, cfg)
	posture := gatewayPosture(t, cfg.SiteHealth.ListenAddr)
	if _, ok := posture["app_notices"]; ok {
		t.Fatalf("app_notices with lan_app disabled: %s", posture["app_notices"])
	}
	fb.mu.Lock()
	for _, topic := range fb.subscribeTopics {
		if strings.Contains(topic, "app-notice") {
			t.Errorf("subscribed %s with lan_app disabled", topic)
		}
	}
	fb.mu.Unlock()
	if _, err := os.Stat(filepath.Join(cfg.Gateway.StateDirectory, "app-notice-store")); !os.IsNotExist(err) {
		t.Fatalf("the app-notice store exists with lan_app disabled: %v", err)
	}
	if opts := <-built; opts.AppNoticeStoreUnavailable != nil {
		t.Fatal("the heartbeat reads an app-notice store with lan_app disabled")
	}
}

// A store holding a notice file it cannot read starts unavailable: the
// gateway still starts, reports itself degraded, and every device reads
// unavailable.
func TestAnUnreadableAppNoticeStoreDegradesTheGateway(t *testing.T) {
	cfg := noticeConfig(t, true)
	if _, err := gatewaystate.Open(cfg.Gateway.StateDirectory); err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(cfg.Gateway.StateDirectory, "app-notice-store")
	if err := os.Mkdir(store, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store, "0.notice"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, built := runNoticeGateway(t, cfg)
	posture := gatewayPosture(t, cfg.SiteHealth.ListenAddr)
	if got := string(posture["app_notices"]); got != `{"site-a-edge-01":{"state":"unavailable"},"site-a-edge-02":{"state":"unavailable"}}` {
		t.Fatalf("app_notices %s", got)
	}
	if string(posture["status"]) != `"degraded"` {
		t.Fatalf("gateway %s with its app-notice store unavailable", posture["status"])
	}
	if opts := <-built; opts.AppNoticeStoreUnavailable == nil || !opts.AppNoticeStoreUnavailable() {
		t.Fatal("the heartbeat does not read the app-notice store as unavailable")
	}
}
