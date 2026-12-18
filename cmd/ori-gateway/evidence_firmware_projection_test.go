// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/evidence/courier"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// validateFirmwareFragment applies gateway-evidence-carriage/v2's firmware
// rules for evidence_delivery to a projection fragment, written from the
// contract's Firmware devices and Site Health sections independently of the
// code under test: every device_id names a configured runtime or a mapped
// firmware device; a held head's type is in the closed outbound vocabulary
// and a registration of either type exactly in the registration lane; and no
// mapped firmware device holds stopped custody. Under Courier opacity a
// firmware_anchor_registration a runtime publishes on its own topic heads that
// runtime's registration lane, so the projection reports it there.
func validateFirmwareFragment(runtimes []string, firmware map[string]string, p map[string]any) error {
	known := map[string]bool{}
	for _, device := range runtimes {
		known[device] = true
	}
	for device := range firmware {
		known[device] = true
	}
	typed := func(device, kind string) error {
		if !known[device] {
			return refuse("device_id", "device_id %q is neither a runtime nor a mapped firmware device", device)
		}
		if !projectionTypes[kind] {
			return refuse("artifact_type", "artifact_type %q", kind)
		}
		return nil
	}
	devices, _ := p["devices"].([]any)
	for _, raw := range devices {
		entry, _ := raw.(map[string]any)
		device, _ := entry["device_id"].(string)
		lane, _ := entry["lane"].(string)
		if !known[device] {
			return refuse("device_id", "device_id %q is neither a runtime nor a mapped firmware device", device)
		}
		held, ok := entry["held"].(map[string]any)
		if !ok {
			continue
		}
		kind, _ := held["artifact_type"].(string)
		if err := typed(device, kind); err != nil {
			return err
		}
		if (lane == "registration") != projectionRegistrations[kind] {
			return refuse("lane", "%s cannot head the %s lane", kind, lane)
		}
	}
	incidents, _ := p["incidents"].([]any)
	for _, raw := range incidents {
		entry, _ := raw.(map[string]any)
		device, _ := entry["device_id"].(string)
		kind, _ := entry["artifact_type"].(string)
		if err := typed(device, kind); err != nil {
			return err
		}
	}
	stopped, _ := p["stopped_custody"].([]any)
	for _, raw := range stopped {
		entry, _ := raw.(map[string]any)
		device, _ := entry["device_id"].(string)
		if !known[device] {
			return refuse("device_id", "device_id %q is neither a runtime nor a mapped firmware device", device)
		}
		if firmware[device] != "" {
			return refuse("stopped_firmware", "mapped firmware device %q holds stopped custody", device)
		}
	}
	return nil
}

// TestFirmwareProjectionOracleAgreesWithTheVectors holds the firmware oracle
// to gateway-evidence-carriage/v2's firmware site-health corpus: every
// accepted fragment passes, every refused one fails for the rule it names.
func TestFirmwareProjectionOracleAgreesWithTheVectors(t *testing.T) {
	raw, err := specvectors.Read("gateway-evidence-carriage/vectors/site-health-firmware-v2.json")
	if err != nil {
		t.Fatalf("the firmware site-health vectors are required: %v", err)
	}
	var doc struct {
		Contract string `json:"contract"`
		Comment  string `json:"comment"`
		Cases    []struct {
			Name          string `json:"name"`
			Note          string `json:"note"`
			Configuration struct {
				DeviceIDs       []string          `json:"device_ids"`
				FirmwareDevices map[string]string `json:"firmware_devices"`
			} `json:"configuration"`
			Projection json.RawMessage `json:"projection"`
			Valid      bool            `json:"valid"`
			Rule       string          `json:"rule"`
		} `json:"cases"`
	}
	if err := strictDecode(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Contract != "gateway-evidence-carriage/v2" || len(doc.Cases) == 0 {
		t.Fatalf("corpus %q with %d cases", doc.Contract, len(doc.Cases))
	}
	for _, tc := range doc.Cases {
		err := validateFirmwareFragment(tc.Configuration.DeviceIDs, tc.Configuration.FirmwareDevices, decodeProjection(t, tc.Projection))
		refusal, _ := err.(*projectionRefusal)
		switch {
		case tc.Valid && err != nil:
			t.Errorf("%s: declared valid, refused: %v", tc.Name, err)
		case !tc.Valid && err == nil:
			t.Errorf("%s: declared invalid for %s, accepted", tc.Name, tc.Rule)
		case !tc.Valid && refusal.rule != tc.Rule:
			t.Errorf("%s: refused for %s, vector names %s", tc.Name, refusal.rule, tc.Rule)
		}
	}
}

func strictDecode(raw []byte, out any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	return decoder.Decode(out)
}

// TestRealProjectionOfAHeldFirmwareRegistration drives the real courier: a
// firmware registration the authority refuses is reported held at the head of
// the firmware device's registration lane, under its own device_id and type,
// and the whole projection satisfies v2 and its firmware rules.
func TestRealProjectionOfAHeldFirmwareRegistration(t *testing.T) {
	const runtime, firmware = "site-a-edge-01", "ori-fw-7c9f2b3a"
	q, err := courier.OpenDurableQueue(courier.QueueOptions{
		Directory: filepath.Join(t.TempDir(), "queue"), MaxItems: 100, MaxBytes: 1 << 26,
		Devices: []string{runtime}, ReserveDeviceShares: true,
		VersionedDevices: []string{firmware, runtime}, FirmwareDevices: []string{firmware},
	})
	if err != nil {
		t.Fatal(err)
	}
	registration := fmt.Appendf(nil, `{"v":1,"device_id":%q,"anchor_epoch_id":"sha256:%064x","capability_manifest":{"manifest":{},"manifest_hash":"h","signature":"s"},"commissioning_digest":"sha256:%064x"}`, firmware, 1, 1)
	if _, err := q.Enqueue(courier.ArtifactFirmwareAnchorRegistration, registration); err != nil {
		t.Fatal(err)
	}
	authority := &projectionAuthority{answer: map[string][3]any{firmware + ":registration": {422, "refused", "bad_authenticator"}}}
	channel, err := courier.NewHTTPChannel(courier.HTTPChannelOptions{
		Endpoint: "https://authority.invalid/v1/evidence/artifacts", ClientID: "site-a-gateway",
		Secret: "evidence-ingest-secret-with-at-least-32-bytes", HTTPClient: &http.Client{Transport: authority},
	})
	if err != nil {
		t.Fatal(err)
	}
	worker, err := courier.NewDeliveryWorker(q, channel, nil, courier.DeliveryWorkerOptions{
		RetryInterval: time.Hour, Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- worker.Run(ctx) }()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(eventBound)
	for !worker.Status().Blocked && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	raw, _ := json.Marshal(evidenceDeliveryView(worker))
	projection := decodeProjection(t, raw)
	if err := validateProjection(projection); err != nil {
		t.Fatalf("projection breaks the contract: %v\n%s", err, raw)
	}
	if err := validateFirmwareFragment([]string{runtime}, map[string]string{firmware: runtime}, projection); err != nil {
		t.Fatalf("projection breaks a firmware rule: %v\n%s", err, raw)
	}
	devices, _ := projection["devices"].([]any)
	if len(devices) != 1 {
		t.Fatalf("projection = %s", raw)
	}
	entry := devices[0].(map[string]any)
	held, _ := entry["held"].(map[string]any)
	if entry["device_id"] != firmware || entry["lane"] != "registration" || held["artifact_type"] != "firmware_anchor_registration" {
		t.Fatalf("projection = %s", raw)
	}
}

// The device_id rule holds for incidents too: an incident under a device that
// is neither a configured runtime nor a mapped firmware device is refused.
// The firmware corpus has no such incident case, so this holds the oracle to
// the rule directly.
func TestTheFirmwareOracleRefusesAnIncidentUnderAnUnknownDevice(t *testing.T) {
	err := validateFirmwareFragment([]string{"site-a-edge-01"}, map[string]string{"ori-fw-7c9f2b3a": "site-a-edge-01"},
		decodeProjection(t, []byte(`{"incidents":[{"device_id":"ori-fw-99999999","artifact_type":"firmware_anchor_registration"}]}`)))
	if refusal, ok := err.(*projectionRefusal); !ok || refusal.rule != "device_id" {
		t.Fatalf("an incident under an unknown device = %v, want device_id", err)
	}
}
