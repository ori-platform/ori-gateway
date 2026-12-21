// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"strings"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/config"
)

// twoDeviceConfig is a configuration of two runtime devices, each naming its
// own secret variables (gateway-config/v3 gateway.auth.devices).
func twoDeviceConfig() config.Config {
	cfg := config.Config{}
	cfg.Gateway.DeviceIDs = []string{"dev-01", "dev-02"}
	cfg.Gateway.Auth.Devices = map[string]config.DeviceSecretEnvs{
		"dev-01": {SecretEnv: "START_TEST_DEV_01", PreviousSecretEnv: "START_TEST_DEV_01_PREVIOUS"},
		"dev-02": {SecretEnv: "START_TEST_DEV_02"},
	}
	return cfg
}

const (
	startSecret01 = "start-test-secret-dev-01-0123456789abcdef"
	startSecret02 = "start-test-secret-dev-02-0123456789abcdef"
)

func setOrUnset(t *testing.T, name, value string, unset bool) {
	t.Helper()
	t.Setenv(name, value)
	if unset {
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
}

// TestADevicesMissingSecretRefusesTheStart: gateway-config/v3 gateway.auth
// Startup. A device whose current variable is unset, empty or only
// whitespace refuses the start; the error names the variable and the
// device, never a value.
func TestADevicesMissingSecretRefusesTheStart(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value string
		unset bool
	}{
		{name: "unset", unset: true},
		{name: "empty"},
		{name: "whitespace", value: " \t\n "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("START_TEST_DEV_01", startSecret01)
			t.Setenv("START_TEST_DEV_01_PREVIOUS", "")
			setOrUnset(t, "START_TEST_DEV_02", tc.value, tc.unset)
			_, err := gatewayCredentialsFromConfig(twoDeviceConfig())
			if err == nil {
				t.Fatal("the start was not refused")
			}
			if !strings.Contains(err.Error(), "START_TEST_DEV_02") || !strings.Contains(err.Error(), "dev-02") {
				t.Fatalf("the refusal %v names neither the variable nor the device", err)
			}
			if strings.Contains(err.Error(), startSecret01) {
				t.Fatalf("the refusal carries a secret value: %v", err)
			}
		})
	}
}

// TestTwoDevicesHoldingOneSecretRefuseTheStart: a secret of one device,
// current or previous, equal to one of another's once trimmed refuses the
// start, and the refusal carries no value.
func TestTwoDevicesHoldingOneSecretRefuseTheStart(t *testing.T) {
	for _, tc := range []struct {
		name              string
		one, onePrev, two string
	}{
		{name: "current equals current", one: startSecret01, two: startSecret01},
		{name: "equal once trimmed", one: startSecret01, two: "  " + startSecret01 + "\n"},
		{name: "previous equals another's current", one: startSecret01, onePrev: startSecret02, two: startSecret02},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("START_TEST_DEV_01", tc.one)
			t.Setenv("START_TEST_DEV_01_PREVIOUS", tc.onePrev)
			t.Setenv("START_TEST_DEV_02", tc.two)
			_, err := gatewayCredentialsFromConfig(twoDeviceConfig())
			if err == nil {
				t.Fatal("two devices holding one secret started")
			}
			if strings.Contains(err.Error(), startSecret01) || strings.Contains(err.Error(), startSecret02) {
				t.Fatalf("the refusal carries a secret value: %v", err)
			}
		})
	}
}

// TestAnEmptyPreviousSecretMeansNone: gateway-config/v3 refuses nothing else
// for a device's secret names or values, so an unset or empty previous
// variable starts the gateway with no previous secret for that device.
func TestAnEmptyPreviousSecretMeansNone(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value string
		unset bool
	}{
		{name: "unset", unset: true},
		{name: "empty"},
		{name: "whitespace", value: "   "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("START_TEST_DEV_01", startSecret01)
			setOrUnset(t, "START_TEST_DEV_01_PREVIOUS", tc.value, tc.unset)
			t.Setenv("START_TEST_DEV_02", startSecret02)
			creds, err := gatewayCredentialsFromConfig(twoDeviceConfig())
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			if got := creds.Devices(); len(got) != 2 {
				t.Fatalf("devices %v, want both", got)
			}
			if creds.Holds("") {
				t.Fatal("an empty previous secret is held")
			}
		})
	}
}

// TestTheEncryptionFloorHoldsForEveryDevice: with gateway.encryption enabled,
// any device's current or previous secret under the export floor refuses
// the start, naming no value; a disabled section checks nothing.
func TestTheEncryptionFloorHoldsForEveryDevice(t *testing.T) {
	const short = "short-secret"
	for _, tc := range []struct {
		name              string
		one, onePrev, two string
	}{
		{name: "the second device's current", one: startSecret01, two: short},
		{name: "the first device's previous", one: startSecret01, onePrev: short, two: startSecret02},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("START_TEST_DEV_01", tc.one)
			t.Setenv("START_TEST_DEV_01_PREVIOUS", tc.onePrev)
			t.Setenv("START_TEST_DEV_02", tc.two)
			creds, err := gatewayCredentialsFromConfig(twoDeviceConfig())
			if err != nil {
				t.Fatalf("credentials refused before the floor: %v", err)
			}
			err = checkExportEncryptionSecrets(config.GatewayEncryptionConfig{Enabled: true}, creds)
			if err == nil {
				t.Fatal("a secret under the floor keyed export encryption")
			}
			if strings.Contains(err.Error(), short) {
				t.Fatalf("the refusal carries a secret value: %v", err)
			}
			if err := checkExportEncryptionSecrets(config.GatewayEncryptionConfig{}, creds); err != nil {
				t.Fatalf("a disabled section refused: %v", err)
			}
		})
	}
	t.Setenv("START_TEST_DEV_01", startSecret01)
	t.Setenv("START_TEST_DEV_01_PREVIOUS", "")
	t.Setenv("START_TEST_DEV_02", startSecret02)
	creds, err := gatewayCredentialsFromConfig(twoDeviceConfig())
	if err != nil {
		t.Fatal(err)
	}
	if err := checkExportEncryptionSecrets(config.GatewayEncryptionConfig{Enabled: true}, creds); err != nil {
		t.Fatalf("secrets over the floor refused: %v", err)
	}
}
