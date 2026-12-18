// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"slices"
	"strings"
	"testing"
)

// TestFirmwareDevicesAreAMapOfStringsAsWritten: while the courier is enabled,
// evidence.firmware_devices is judged on the document as written, so no value
// is coerced into a string: a number, boolean, null, list or nested map, as a
// key or a value, is refused naming the key and never the value.
func TestFirmwareDevicesAreAMapOfStringsAsWritten(t *testing.T) {
	for _, value := range []string{
		"null", "[ori-fw-01]", "{ori-fw-01: 7}", "{ori-fw-01: true}", "{ori-fw-01: ~}",
		"{7: dev-01}", "{ori-fw-01: [dev-01]}", "{ori-fw-01: {a: dev-01}}", `"ori-fw-01"`,
	} {
		_, err := loadDocument(t, enabledEvidence+"  firmware_devices: "+value+"\n")
		if err == nil || !strings.Contains(err.Error(), "evidence.firmware_devices") {
			t.Fatalf("firmware_devices %s: Load = %v", value, err)
		}
	}
	// A disabled courier judges none of its keys.
	cfg, err := loadDocument(t, "evidence:\n  enabled: false\n  firmware_devices: [x]\n")
	if err != nil || cfg.Evidence.FirmwareDevices != nil {
		t.Fatalf("disabled courier: %v, %v", err, cfg.Evidence.FirmwareDevices)
	}
}

// TestFirmwareDeviceDeclarationIsItsManagers: a mapped firmware device is
// listed among the versioned devices exactly when its managing runtime
// declares gateway-evidence-carriage/v1, and never in device_carriage.
func TestFirmwareDeviceDeclarationIsItsManagers(t *testing.T) {
	c := EvidenceConfig{
		DeviceCarriage:  map[string]string{"dev-01": CarriageEvidenceCarriageV1, "dev-02": CarriageGatewayAPIV1},
		FirmwareDevices: map[string]string{"fw-b": "dev-02", "fw-a": "dev-01"},
	}
	if got := c.VersionedDevices(); !slices.Equal(got, []string{"dev-01", "fw-a"}) {
		t.Fatalf("versioned = %v", got)
	}
	if got := c.FirmwareDeviceIDs(); !slices.Equal(got, []string{"fw-a", "fw-b"}) {
		t.Fatalf("firmware = %v", got)
	}
	cfg, err := loadDocument(t, enabledEvidence+"  device_carriage: {dev-01: gateway-evidence-carriage/v1}\n  store_probe_interval_s: 300\n  firmware_devices: {ori-fw-01: dev-01}\n")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cfg.Evidence.DeviceCarriage["ori-fw-01"]; ok {
		t.Fatal("device_carriage names a firmware device")
	}
}

// A firmware key is a device segment on the evidence topics, so it carries no
// "|", the MQTT auth delimiter gateway.device_ids refuses too: refused at load,
// never at the start's subscription.
func TestAFirmwareDeviceIDWithAnAuthDelimiterIsRefused(t *testing.T) {
	_, err := loadDocument(t, enabledEvidence+"  firmware_devices: {\"ori-fw|01\": dev-01}\n")
	if err == nil || !strings.Contains(err.Error(), "evidence.firmware_devices") {
		t.Fatalf("Load = %v", err)
	}
}
