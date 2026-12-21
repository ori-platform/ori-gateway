// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
)

var nonEnvName = regexp.MustCompile(`[^A-Za-z0-9]`)

// deviceSecretEnv names the variable that holds device's secret in the tests.
func deviceSecretEnv(device string) string {
	return "ORI_TEST_GATEWAY_SECRET_" + strings.ToUpper(nonEnvName.ReplaceAllString(device, "_"))
}

// deviceSecretValue is the secret a test device holds when a test names base:
// base itself for dev-01, a distinct one for every other device, since no two
// runtime devices share a secret.
func deviceSecretValue(base, device string) string {
	if device == "dev-01" || base == "" {
		return base
	}
	return base + "-of-" + device
}

// setDeviceSecrets names a secret variable for each of cfg's runtime devices
// under gateway.auth.devices and sets each, from base, for the test.
func setDeviceSecrets(t testing.TB, cfg *config.Config, base string) {
	t.Helper()
	devices := make(map[string]config.DeviceSecretEnvs, len(cfg.Gateway.DeviceIDs))
	for _, device := range cfg.Gateway.DeviceIDs {
		name := deviceSecretEnv(device)
		devices[device] = config.DeviceSecretEnvs{SecretEnv: name}
		if strings.TrimSpace(os.Getenv(name)) == "" {
			t.Setenv(name, deviceSecretValue(base, device))
		}
		setSecretKey(cfg, "gateway.auth.devices."+device+".secret_env", name)
	}
	cfg.Gateway.Auth = config.GatewayAuthConfig{Devices: devices}
}

// testCredentials holds base's secrets for each of cfg's runtime devices, as a
// gateway started by setDeviceSecrets does.
func testCredentials(t testing.TB, cfg config.Config, base, previousBase string) *mqttauth.Credentials {
	t.Helper()
	secrets := map[string]mqttauth.DeviceSecret{}
	for _, device := range cfg.Gateway.DeviceIDs {
		secrets[device] = mqttauth.DeviceSecret{Current: deviceSecretValue(base, device), Previous: deviceSecretValue(previousBase, device)}
	}
	creds, err := mqttauth.NewCredentials(secrets, cfg.Evidence.FirmwareDevices)
	if err != nil {
		t.Fatal(err)
	}
	return creds
}

// verifyDevices are the runtime devices the tests verify envelopes for.
var verifyDevices = []string{"dev-01", "dev-02", "dev-a", "dev-b", "site-a", "site-a-edge-01", "site-a-edge-02", "edge-01", "edge-02"}

// verifyCreds holds each of verifyDevices under secrets derived from base and
// previousBase, as setDeviceSecrets derives a started gateway's.
func verifyCreds(t testing.TB, base, previousBase string) *mqttauth.Credentials {
	t.Helper()
	secrets := map[string]mqttauth.DeviceSecret{}
	for _, device := range verifyDevices {
		secrets[device] = mqttauth.DeviceSecret{Current: deviceSecretValue(base, device), Previous: deviceSecretValue(previousBase, device)}
	}
	creds, err := mqttauth.NewCredentials(secrets, nil)
	if err != nil {
		t.Fatal(err)
	}
	return creds
}
