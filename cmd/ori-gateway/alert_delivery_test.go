// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/alertdelivery"
	"github.com/ori-platform/ori-gateway/internal/broker"
	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/heartbeat"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

const alertDevice = "site-a-edge-01"

// alertRecord is the alert-delivery corpus's first carried record, for
// alertDevice.
func alertRecord(t *testing.T) []byte {
	t.Helper()
	raw, err := specvectors.Read("alert-delivery/vectors/alert-delivery-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		CarriageSequences []struct {
			Events []struct {
				TopicDevice string `json:"topic_device"`
				Message     string `json:"message"`
			} `json:"events"`
		} `json:"carriage_sequences"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	event := corpus.CarriageSequences[0].Events[0]
	if event.TopicDevice != alertDevice {
		t.Fatalf("corpus record is for %s", event.TopicDevice)
	}
	return []byte(event.Message)
}

type alertHealth struct {
	Gateway struct {
		Status string `json:"status"`
	} `json:"gateway"`
	Nodes []struct {
		DeviceID      string `json:"device_id"`
		AlertDelivery struct {
			QueuedCount       int              `json:"queued_count"`
			OldestQueuedAgeMS *int64           `json:"oldest_queued_age_ms"`
			StoreState        string           `json:"store_state"`
			Refused           map[string]int64 `json:"refused"`
			Rejected          map[string]int64 `json:"rejected"`
			RejectedEvicted   map[string]int64 `json:"rejected_evicted"`
			RejectedState     string           `json:"rejected_store_state"`
			Held              map[string]int64 `json:"held"`
			Unauthenticated   *int64           `json:"unauthenticated_refusals"`
		} `json:"alert_delivery"`
	} `json:"nodes"`
}

// allZero reports whether m holds exactly keys, each at zero.
func allZero(m map[string]int64, keys []string) bool {
	if len(m) != len(keys) {
		return false
	}
	for _, k := range keys {
		if v, ok := m[k]; !ok || v != 0 {
			return false
		}
	}
	return true
}

func readAlertHealth(addr string) (alertHealth, bool) {
	resp, err := http.Get("http://" + addr + "/health") //nolint:noctx
	if err != nil {
		return alertHealth{}, false
	}
	defer resp.Body.Close()
	var health alertHealth
	if json.NewDecoder(resp.Body).Decode(&health) != nil || len(health.Nodes) != 1 {
		return alertHealth{}, false
	}
	return health, true
}

// awaitAlertHealth polls site health until ok holds of it.
func awaitAlertHealth(t *testing.T, addr, what string, ok func(alertHealth) bool) alertHealth {
	t.Helper()
	deadline := time.Now().Add(eventBound)
	for {
		health, served := readAlertHealth(addr)
		if served && ok(health) {
			return health
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: site health %+v", what, health)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func alertConfig(t *testing.T, enabled bool) config.Config {
	t.Helper()
	cfg := validConfig()
	cfg.Gateway.DeviceIDs = []string{alertDevice}
	cfg.Gateway.StateDirectory = filepath.Join(t.TempDir(), "gateway-state")
	cfg.SiteHealth = config.SiteHealthConfig{Enabled: true, ListenAddr: loopbackAddr(t)}
	if enabled {
		cfg.AlertDelivery = config.AlertDeliveryConfig{
			Enabled: true, QueueDirectory: filepath.Join(t.TempDir(), "alert-delivery"), MaxRecordsPerDevice: 4,
		}
	}
	return cfg
}

func runAlertGateway(t *testing.T, cfg config.Config) *fakeBroker {
	t.Helper()
	fb, _ := runAlertGatewayWith(t, cfg)
	return fb
}

// runAlertGatewayWith also returns the options the heartbeat was built with,
// once it has been.
func runAlertGatewayWith(t *testing.T, cfg config.Config) (*fakeBroker, <-chan heartbeat.Options) {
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
	go func() {
		done <- runGateway(ctx, "gateway.yaml", deps)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(eventBound):
			t.Error("gateway did not stop")
		}
	})
	return fb, built
}

// TestAnAlertDeliveryRecordIsHeldAndAcknowledged drives a record through the
// gateway's own subscription: it is committed to the queue directory,
// acknowledged queued on the device's ack topic at QoS 1, not retained, and
// reported in the node's site health.
func TestAnAlertDeliveryRecordIsHeldAndAcknowledged(t *testing.T) {
	cfg := alertConfig(t, true)
	fb := runAlertGateway(t, cfg)
	const topic = "ori/" + alertDevice + "/runtime/alert-delivery"
	waitUntil(t, "the alert-delivery subscription", func() bool { return fb.handlerFor(topic) != nil })
	fb.mu.Lock()
	qos := fb.subscribeQoSByTopic[topic]
	fb.mu.Unlock()
	if qos != broker.QoSAlertDelivery {
		t.Fatalf("subscribed at QoS %d", qos)
	}
	fb.handlerFor(topic)(topic, alertRecord(t))
	var ack publishedMessage
	waitUntil(t, "the custody acknowledgement", func() bool {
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
	var members map[string]any
	if err := json.Unmarshal(ack.payload, &members); err != nil {
		t.Fatal(err)
	}
	if ack.qos != 1 || ack.retain || members["outcome"] != "queued" || members["reason"] != "" || members["device_id"] != alertDevice {
		t.Fatalf("acknowledgement qos %d retained %v: %s", ack.qos, ack.retain, ack.payload)
	}
	entries, err := os.ReadDir(cfg.AlertDelivery.QueueDirectory)
	if err != nil {
		t.Fatal(err)
	}
	records := 0
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".record") {
			records++
		}
	}
	if records != 1 {
		t.Fatalf("the queue directory holds %d records", records)
	}
	health := awaitAlertHealth(t, cfg.SiteHealth.ListenAddr, "the record held", func(h alertHealth) bool {
		return h.Nodes[0].AlertDelivery.QueuedCount == 1
	})
	custody := health.Nodes[0].AlertDelivery
	if custody.StoreState != "available" || custody.OldestQueuedAgeMS == nil || len(custody.Refused) != 6 ||
		custody.RejectedState != "available" || !allZero(custody.Rejected, alertdelivery.RejectReasons) ||
		!allZero(custody.RejectedEvicted, alertdelivery.RejectReasons) || !allZero(custody.Held, alertdelivery.HeldReasons) ||
		custody.Unauthenticated == nil || *custody.Unauthenticated != 0 {
		t.Fatalf("custody %+v", custody)
	}
	// A record not of the contract's form is refused malformed and counted.
	fb.handlerFor(topic)(topic, []byte(`{"v":1}`))
	awaitAlertHealth(t, cfg.SiteHealth.ListenAddr, "the refusal counted", func(h alertHealth) bool {
		return h.Nodes[0].AlertDelivery.Refused["malformed"] == 1
	})
}

// TestAnUnreadableCustodyStoreDegradesTheGateway: a store holding bytes that
// are not the record their name says starts unavailable, and the gateway
// reports itself degraded.
func TestAnUnreadableCustodyStoreDegradesTheGateway(t *testing.T) {
	cfg := alertConfig(t, true)
	if err := os.MkdirAll(cfg.AlertDelivery.QueueDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.AlertDelivery.QueueDirectory, strings.Repeat("0", 64)+".record"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, built := runAlertGatewayWith(t, cfg)
	health := awaitAlertHealth(t, cfg.SiteHealth.ListenAddr, "an unavailable store", func(h alertHealth) bool {
		return h.Nodes[0].AlertDelivery.StoreState == "unavailable"
	})
	if health.Gateway.Status != "degraded" {
		t.Fatalf("gateway %s with its custody store unavailable", health.Gateway.Status)
	}
	if opts := <-built; opts.AlertDeliveryStoreUnavailable == nil || !opts.AlertDeliveryStoreUnavailable() {
		t.Fatal("the heartbeat does not read the custody store as unavailable")
	}
}

// TestAQueueDirectoryItCannotTakeRefusesTheStart: a queue directory that is a
// regular file refuses the start.
func TestAQueueDirectoryItCannotTakeRefusesTheStart(t *testing.T) {
	cfg := alertConfig(t, true)
	if err := os.WriteFile(cfg.AlertDelivery.QueueDirectory, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Bounded, so a start that is not refused fails here rather than hanging.
	ctx, cancel := context.WithTimeout(context.Background(), eventBound)
	defer cancel()
	err := runGateway(ctx, "gateway.yaml", baseDeps(t, cfg, newFakeBroker(), &fakeProvider{healthy: true}, newFakeHeartbeat()))
	if err == nil || !strings.Contains(err.Error(), "alert-delivery custody store") {
		t.Fatalf("start = %v, want it refused at the custody store", err)
	}
}

// TestDisabledAlertDeliveryTouchesNothing: with alert_delivery off, nothing
// subscribes to the topic, and each node reads
// disabled with every counted reason at zero.
func TestDisabledAlertDeliveryTouchesNothing(t *testing.T) {
	cfg := alertConfig(t, false)
	fb := runAlertGateway(t, cfg)
	health := awaitAlertHealth(t, cfg.SiteHealth.ListenAddr, "site health", func(alertHealth) bool { return true })
	custody := health.Nodes[0].AlertDelivery
	if custody.StoreState != "disabled" || custody.QueuedCount != 0 || custody.OldestQueuedAgeMS != nil || len(custody.Refused) != 6 ||
		custody.RejectedState != "disabled" || !allZero(custody.Rejected, alertdelivery.RejectReasons) ||
		!allZero(custody.RejectedEvicted, alertdelivery.RejectReasons) || !allZero(custody.Held, alertdelivery.HeldReasons) ||
		custody.Unauthenticated == nil || *custody.Unauthenticated != 0 {
		t.Fatalf("disabled custody %+v", custody)
	}
	fb.mu.Lock()
	defer fb.mu.Unlock()
	for _, topic := range fb.subscribeTopics {
		if strings.Contains(topic, "alert-delivery") {
			t.Fatalf("subscribed %s with alert_delivery disabled", topic)
		}
	}
}

// TestAForwardingSecretMustBeItsOwn refuses the start, before the queue
// directory is opened, when the forwarding secret's value is empty or is the
// value of another credential or forwarding key, naming neither.
func TestAForwardingSecretMustBeItsOwn(t *testing.T) {
	for name, tc := range map[string]struct {
		secret, envelope, endpoint string
		refused                    bool
	}{
		"its own":                 {"forwarding-secret", "envelope-secret", "https://receiver.invalid", false},
		"empty":                   {"", "envelope-secret", "https://receiver.invalid", true},
		"the envelope secret's":   {"shared-value", "shared-value", "https://receiver.invalid", true},
		"the endpoint's":          {"https://receiver.invalid", "envelope-secret", "https://receiver.invalid", true},
		"only whitespace":         {" \t", "envelope-secret", "https://receiver.invalid", true},
		"the envelope's, trimmed": {"shared-value", "shared-value\n", "https://receiver.invalid", true},
		"padded, the envelope's":  {" shared-value ", "shared-value", "https://receiver.invalid", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("AD_SECRET", tc.secret)
			t.Setenv("AD_ENDPOINT", tc.endpoint)
			t.Setenv("AD_CLIENT", "site-a-gateway")
			t.Setenv("GATEWAY_ENVELOPE", tc.envelope)
			cfg := alertConfig(t, true)
			setSecretKey(&cfg, "gateway.auth.devices."+alertDevice+".secret_env", "GATEWAY_ENVELOPE")
			cfg.AlertDelivery.EndpointEnv, cfg.AlertDelivery.ClientIDEnv, cfg.AlertDelivery.SecretEnv = "AD_ENDPOINT", "AD_CLIENT", "AD_SECRET"
			err := checkForwardingSecret(cfg)
			if (err != nil) != tc.refused {
				t.Fatalf("check = %v, want refused %v", err, tc.refused)
			}
			if err != nil && (strings.Contains(err.Error(), tc.secret) && tc.secret != "" || strings.Contains(err.Error(), "AD_") || strings.Contains(err.Error(), "GATEWAY_ENVELOPE")) {
				t.Fatalf("the refusal names a value or a variable: %v", err)
			}
		})
	}
	cfg := alertConfig(t, true)
	t.Setenv("AD_SECRET", "")
	cfg.AlertDelivery.EndpointEnv, cfg.AlertDelivery.ClientIDEnv, cfg.AlertDelivery.SecretEnv = "AD_ENDPOINT", "AD_CLIENT", "AD_SECRET"
	ctx, cancel := context.WithTimeout(context.Background(), eventBound)
	defer cancel()
	err := runGateway(ctx, "gateway.yaml", baseDeps(t, cfg, newFakeBroker(), &fakeProvider{healthy: true}, newFakeHeartbeat()))
	if err == nil || !strings.Contains(err.Error(), "secret_env") {
		t.Fatalf("start = %v, want it refused", err)
	}
	if _, statErr := os.Stat(cfg.AlertDelivery.QueueDirectory); !os.IsNotExist(statErr) {
		t.Fatal("the queue directory was opened before the secret was checked")
	}
}

// TestEveryRuleEightVariableIsCompared: the forwarding secret may hold the
// value of none of the variables rule 8 names.
func TestEveryRuleEightVariableIsCompared(t *testing.T) {
	for _, set := range []func(*config.Config){
		func(c *config.Config) { c.AlertDelivery.ClientIDEnv = "SAME" },
		func(c *config.Config) { setSecretKey(c, "gateway.auth.devices."+alertDevice+".secret_env", "SAME") },
		func(c *config.Config) {
			setSecretKey(c, "gateway.auth.devices."+alertDevice+".previous_secret_env", "SAME")
		},
		func(c *config.Config) { setSecretKey(c, "gateway.custody.secret_env", "SAME") },
		func(c *config.Config) { setSecretKey(c, "evidence.secret_env", "SAME") },
	} {
		t.Setenv("AD_SECRET", "one-value")
		t.Setenv("SAME", "one-value")
		t.Setenv("AD_ENDPOINT", "https://receiver.invalid")
		t.Setenv("AD_CLIENT", "site-a-gateway")
		cfg := alertConfig(t, true)
		cfg.AlertDelivery.EndpointEnv, cfg.AlertDelivery.ClientIDEnv, cfg.AlertDelivery.SecretEnv = "AD_ENDPOINT", "AD_CLIENT", "AD_SECRET"
		set(&cfg)
		if err := checkForwardingSecret(cfg); err == nil {
			t.Fatalf("a forwarding secret equal to another variable's value was taken: %+v", cfg.AlertDelivery)
		}
	}
}

// TestTheAcknowledgementIsSignedWithAuthOn drives a record through a gateway
// with gateway.auth on: its acknowledgement verifies under the envelope
// secret as alert_delivery_ack for the device, with an empty request_id.
func TestTheAcknowledgementIsSignedWithAuthOn(t *testing.T) {
	t.Setenv("GATEWAY_ENVELOPE", "runtime-gateway-envelope-secret")
	cfg := alertConfig(t, true)
	setDeviceSecrets(t, &cfg, "runtime-gateway-envelope-secret")
	fb := runAlertGateway(t, cfg)
	const topic = "ori/" + alertDevice + "/runtime/alert-delivery"
	waitUntil(t, "the alert-delivery subscription", func() bool { return fb.handlerFor(topic) != nil })
	verifier, err := mqttauth.NewVerifier(mqttauth.Config{
		Credentials: testCredentials(t, cfg, "runtime-gateway-envelope-secret", ""), Now: func() time.Time { return time.Unix(1_700_000_000, 0) },
	})
	if err != nil {
		t.Fatal(err)
	}
	fb.handlerFor(topic)(topic, alertRecord(t))
	var ack []byte
	waitUntil(t, "the custody acknowledgement", func() bool {
		fb.mu.Lock()
		defer fb.mu.Unlock()
		for _, m := range fb.published {
			if m.topic == topic+"/ack" {
				ack = m.payload
				return true
			}
		}
		return false
	})
	if _, err := verifier.VerifyJSON(ack, "alert_delivery_ack", alertDevice, ""); err != nil {
		t.Fatalf("the acknowledgement does not verify: %v: %s", err, ack)
	}
}

// TestTheCustodyStoreIsReleasedAtStop: once the gateway has stopped, the
// queue directory can be taken again.
func TestTheCustodyStoreIsReleasedAtStop(t *testing.T) {
	cfg := alertConfig(t, true)
	fb := newFakeBroker()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- runGateway(ctx, "gateway.yaml", baseDeps(t, cfg, fb, &fakeProvider{healthy: true}, newFakeHeartbeat()))
	}()
	waitUntil(t, "the alert-delivery subscription", func() bool {
		return fb.handlerFor("ori/"+alertDevice+"/runtime/alert-delivery") != nil
	})
	cancel()
	select {
	case <-done:
	case <-time.After(eventBound):
		t.Fatal("gateway did not stop")
	}
	store, err := alertdelivery.Open(cfg.AlertDelivery.QueueDirectory, 4, nil)
	if err != nil {
		t.Fatalf("the queue directory is still held after the stop: %v", err)
	}
	_ = store.Close()
}

// TestForwardingSettingsTheContractRefusesRefuseTheStart: an endpoint that
// is not an HTTPS origin, or a client identifier outside the header's form,
// refuses the start, naming neither value nor variable.
func TestForwardingSettingsTheContractRefusesRefuseTheStart(t *testing.T) {
	for name, tc := range map[string]struct{ endpoint, client string }{
		"plain http":     {"http://receiver.invalid", "site-a-gateway"},
		"a path":         {"https://receiver.invalid/v1", "site-a-gateway"},
		"a query":        {"https://receiver.invalid?k=v", "site-a-gateway"},
		"no client":      {"https://receiver.invalid", ""},
		"control in id":  {"https://receiver.invalid", "site\x7fa"},
		"client too big": {"https://receiver.invalid", strings.Repeat("c", 129)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("AD_SECRET", "forwarding-secret")
			t.Setenv("AD_ENDPOINT", tc.endpoint)
			t.Setenv("AD_CLIENT", tc.client)
			cfg := alertConfig(t, true)
			cfg.AlertDelivery.EndpointEnv, cfg.AlertDelivery.ClientIDEnv, cfg.AlertDelivery.SecretEnv = "AD_ENDPOINT", "AD_CLIENT", "AD_SECRET"
			ctx, cancel := context.WithTimeout(context.Background(), eventBound)
			defer cancel()
			err := runGateway(ctx, "gateway.yaml", baseDeps(t, cfg, newFakeBroker(), &fakeProvider{healthy: true}, newFakeHeartbeat()))
			if err == nil || !strings.Contains(err.Error(), "alert-delivery forwarding") {
				t.Fatalf("start = %v, want it refused", err)
			}
			if strings.Contains(err.Error(), "receiver.invalid") || strings.Contains(err.Error(), "AD_") ||
				(tc.client != "" && strings.Contains(err.Error(), tc.client)) {
				t.Fatalf("the refusal names a value or a variable: %v", err)
			}
		})
	}
}

// TestSiteHealthCarriesTheForwardingCounts: each node's forwarding members
// are the store's held and rejected counts and the forwarder's
// unauthenticated refusals, every key present, and the rejected store's
// state.
func TestSiteHealthCarriesTheForwardingCounts(t *testing.T) {
	queue := filepath.Join(t.TempDir(), "q")
	store, err := alertdelivery.Open(queue, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if v, _ := store.Commit(alertDevice, alertRecord(t)); v != alertdelivery.VerdictQueued {
		t.Fatal(v)
	}
	digest := store.Entries()[0].Digest
	if _, err := store.Hold(digest, "not_owned"); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"outcome":"refused","reason":"","v":1}`)
	}))
	defer server.Close()
	fwd, err := alertdelivery.NewForwarder(alertdelivery.ForwarderOptions{
		Endpoint: server.URL, ClientID: "gateway-site-a", Secret: strings.Repeat("ab", 32),
		Store: store, HTTPClient: server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- fwd.Run(ctx) }()
	deadline := time.Now().Add(10 * time.Second)
	for fwd.UnauthenticatedRefusals(alertDevice) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done

	view := siteAlertDelivery([]string{alertDevice}, store, nil, fwd)[alertDevice]
	if view.UnauthenticatedRefusals != 1 || view.Held["not_owned"] != 1 || len(view.Held) != len(alertdelivery.HeldReasons) ||
		view.RejectedStoreState != "available" || !allZero(view.Rejected, alertdelivery.RejectReasons) {
		t.Fatalf("held view %+v", view)
	}
	if err := store.Reject(digest, "malformed", http.StatusBadRequest); err != nil {
		t.Fatal(err)
	}
	view = siteAlertDelivery([]string{alertDevice}, store, nil, fwd)[alertDevice]
	if view.Rejected["malformed"] != 1 || len(view.Rejected) != len(alertdelivery.RejectReasons) ||
		!allZero(view.Held, alertdelivery.HeldReasons) || !allZero(view.RejectedEvicted, alertdelivery.RejectReasons) {
		t.Fatalf("rejected view %+v", view)
	}
	// The same bytes again are a new record; rejected again, with one
	// rejected payload per device, the first is evicted for capacity.
	recommit := func() string {
		t.Helper()
		if v, _ := store.Commit(alertDevice, alertRecord(t)); v != alertdelivery.VerdictQueued {
			t.Fatal(v)
		}
		return store.Entries()[0].Digest
	}
	if err := store.Reject(recommit(), "malformed", http.StatusBadRequest); err != nil {
		t.Fatal(err)
	}
	view = siteAlertDelivery([]string{alertDevice}, store, nil, fwd)[alertDevice]
	if view.Rejected["malformed"] != 2 || view.RejectedEvicted["malformed"] != 1 || len(view.RejectedEvicted) != len(alertdelivery.RejectReasons) {
		t.Fatalf("evicted view %+v", view)
	}
	// A rejected store that cannot be written reads unavailable; its counts
	// stay as last read.
	rejectedDir := filepath.Join(queue, "rejected")
	if err := os.Chmod(rejectedDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(rejectedDir, 0o700) })
	if err := store.Reject(recommit(), "malformed", http.StatusBadRequest); err == nil {
		t.Fatal("a rejection into a read-only store succeeded")
	}
	view = siteAlertDelivery([]string{alertDevice}, store, nil, fwd)[alertDevice]
	if view.RejectedStoreState != "unavailable" || view.Rejected["malformed"] != 2 || view.RejectedEvicted["malformed"] != 1 {
		t.Fatalf("unavailable view %+v", view)
	}
}

// setSecretKey gives key the name env in cfg.SecretKeys, as config.Load
// would from the document.
func setSecretKey(cfg *config.Config, key, env string) {
	for i := range cfg.SecretKeys {
		if cfg.SecretKeys[i].Key == key {
			cfg.SecretKeys[i].Env = env
			return
		}
	}
	cfg.SecretKeys = append(cfg.SecretKeys, config.SecretKey{Key: key, Env: env})
}
