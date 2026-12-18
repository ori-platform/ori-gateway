// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/broker"
	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/evidence/courier"
	"github.com/ori-platform/ori-gateway/internal/runtimeclient"
)

const wiringFirmware = "ori-fw-7c9f2b3a"

// The return store the running gateway opens treats a mapped firmware device
// as configured, under its manager's declaration: an evidence disposition for
// it under a gateway-evidence-carriage/v1 manager enters its lane and is never
// kept outside it (gateway-config/v3 evidence.firmware_devices).
func TestTheReturnStoreCarriesAMappedFirmwareDevicesDisposition(t *testing.T) {
	cfg := validConfig()
	cfg.Gateway.DeviceIDs = []string{"dev-01"}
	cfg.Evidence = config.EvidenceConfig{
		Enabled: true, QueueDirectory: filepath.Join(t.TempDir(), "outbound"),
		ReturnQueueDirectory: filepath.Join(t.TempDir(), "returned"), MaxItems: 10, MaxBytes: 8 << 20,
		DeviceCarriage:  map[string]string{"dev-01": config.CarriageEvidenceCarriageV1},
		FirmwareDevices: map[string]string{wiringFirmware: "dev-01"},
	}
	sink, err := courier.OpenDurableAuthoritySink(returnQueueOptions(cfg, nil, time.Now))
	if err != nil {
		t.Fatal(err)
	}
	disposition := fmt.Appendf(nil, `{"anchor_epoch_id":"sha256:7f1b65b8b24f69807441d80c8901207cf22657a9630b12901418a99efbd36f0a","decided_at_ms":1787000000001,"device_id":%q,"key_id":"ed25519:authority","scope":"epoch","signature":"ed25519:authority","v":1}`, wiringFirmware)
	if err := sink.Store(context.Background(), courier.AuthorityArtifact{Type: courier.AuthorityEvidenceDisposition, DeviceID: wiringFirmware, Payload: disposition}); err != nil {
		t.Fatal(err)
	}
	if sink.Len() != 1 || sink.KeepsIncompatible() {
		t.Fatalf("stored %d, kept outside its lane %v", sink.Len(), sink.KeepsIncompatible())
	}
}

// Through the real broker client and its ingress gate (GW-21): a flood on
// unconfigured device segments exhausts their shared allowance and is dropped
// for volume, and a mapped firmware device's registration, on its own rate,
// is still admitted and acknowledged queued.
func TestAFirmwareDeviceKeepsItsOwnIngressRateThroughTheRealGate(t *testing.T) {
	t.Setenv("GATEWAY_ENVELOPE", "runtime-gateway-envelope-secret")
	t.Setenv("GATEWAY_CUSTODY", "gateway-custody-secret-with-at-least-32-bytes")
	t.Setenv("EVIDENCE_ENDPOINT", "https://127.0.0.1:1/v1/evidence/artifacts")
	t.Setenv("EVIDENCE_CLIENT", "site-gateway-a")
	t.Setenv("EVIDENCE_SECRET", "evidence-ingest-secret-with-at-least-32-bytes")
	brokerURL := startEmbeddedBroker(t)
	siteAddr := loopbackAddr(t)
	cfg := validConfig()
	cfg.Gateway.BrokerURL = brokerURL
	cfg.Gateway.DeviceIDs = []string{"dev-01"}
	cfg.Gateway.Auth = config.GatewayAuthConfig{SharedSecretEnv: "GATEWAY_ENVELOPE"}
	cfg.Gateway.StateDirectory = filepath.Join(t.TempDir(), "gateway-state")
	cfg.Gateway.Custody = config.GatewayCustodyConfig{SecretEnv: "GATEWAY_CUSTODY"}
	cfg.SiteHealth = config.SiteHealthConfig{Enabled: true, ListenAddr: siteAddr}
	cfg.Evidence = config.EvidenceConfig{
		Enabled: true, QueueDirectory: filepath.Join(t.TempDir(), "outbound"),
		ReturnQueueDirectory: filepath.Join(t.TempDir(), "returned"), MaxItems: 10,
		MaxBytes: 8 << 20, RetryIntervalS: 60, BackoffBaseS: 60, BackoffMaxS: 60, StoreProbeIntervalS: 900,
		EndpointEnv: "EVIDENCE_ENDPOINT", ClientIDEnv: "EVIDENCE_CLIENT", SecretEnv: "EVIDENCE_SECRET",
		DeviceCarriage:  map[string]string{"dev-01": config.CarriageEvidenceCarriageV1},
		FirmwareDevices: map[string]string{wiringFirmware: "dev-01"},
	}
	deps := baseDeps(t, cfg, newFakeBroker(), &fakeProvider{healthy: true}, newFakeHeartbeat())
	evidenceDevices := make(chan []string, 1)
	deps.newBroker = func(opts broker.Options) (brokerClient, error) {
		if opts.ClientID == defaultEvidenceClientID {
			evidenceDevices <- slices.Clone(opts.Devices)
		}
		return broker.New(opts)
	}
	deps.newRuntimeClient = func(brokerClient, ...runtimeclient.MQTTClientOption) (runtimeclient.Client, error) {
		return &runtimeclient.FakeClient{}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, "gateway.yaml", deps) }()
	t.Cleanup(func() { cancel(); <-done })
	waitUntil(t, "site health", func() bool { ingress, _ := siteIngress(t, siteAddr); return ingress != nil })
	// The evidence client's ingress gate holds the firmware device as its own
	// device; the run below is the behavioural check through that gate.
	if devices := <-evidenceDevices; !slices.Contains(devices, wiringFirmware) {
		t.Fatalf("evidence client ingress devices %v, want %s among them", devices, wiringFirmware)
	}

	ackTopic := "ori/" + wiringFirmware + "/evidence/outbound/ack"
	peer := newRuntimePeer(t, brokerURL, ackTopic)
	registration := fmt.Sprintf(`{"v":1,"device_id":%q,"anchor_epoch_id":"sha256:%064x","capability_manifest":{"manifest":{},"manifest_hash":"h","signature":"s"},"commissioning_digest":"sha256:%064x"}`, wiringFirmware, 1, 1)
	raw, _ := json.Marshal(map[string]string{
		"device_id": wiringFirmware, "artifact_type": "firmware_anchor_registration",
		"artifact_b64": base64.StdEncoding.EncodeToString([]byte(registration)),
	})
	// The registration follows the flood on the same connection with no wait
	// between them. The shared allowance refills at 20 a second, so it stays
	// exhausted at the registration only while that gap is under one refill
	// period; the device list check above is what decides the binding.
	for i := range 600 {
		peer.publish(t, fmt.Sprintf("ori/unconfigured-%d/evidence/outbound", i), []byte("{}"))
	}
	peer.publish(t, "ori/"+wiringFirmware+"/evidence/outbound", raw)
	waitUntil(t, "the firmware carriage acknowledgement", func() bool { return len(peer.received(ackTopic)) > 0 })
	ingress, _ := siteIngress(t, siteAddr)
	if dropped, _ := ingress[contracts.FamilyEvidenceOutbound]["volume_dropped"].(float64); dropped < 300 {
		t.Fatalf("the flood was not dropped for volume (%v), so the shared allowance was never exhausted", dropped)
	}
	var ack struct {
		Outcome string `json:"outcome"`
	}
	if err := json.Unmarshal(peer.received(ackTopic)[0], &ack); err != nil || ack.Outcome != "queued" {
		t.Fatalf("acknowledgement %s, %v; want queued", peer.received(ackTopic)[0], err)
	}
}
