// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"strings"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/mqttauth"
)

// envDevices are the runtime devices the courier tests hold credentials for.
var envDevices = []string{
	"dev-a", "dev-b", "dev-c", "dev-x", "dev-xaa", "site-a-edge-01", "site-a-edge-02", "site-b-edge-01",
	"site-b-edge-02", "site-b-edge-09", "site-c-edge-03", "site-z-edge-99", strings.Repeat("a", 128),
	"device-a", "device-a-replacement", "device-b", "device-c", "device-d", "device-e",
	"site-\ufffd", "site-\ufffdA", "site-\U0001F600",
}

// deviceSecret is the secret a runtime device holds when a test names base:
// distinct for every device, since no two runtime devices share a secret.
func deviceSecret(base, device string) string {
	if base == "" {
		return ""
	}
	return base + "-of-" + device
}

// envCreds holds every test device's secrets, derived from the current and
// previous secret a test names.
func envCreds(t testing.TB, current, previous string) *mqttauth.Credentials {
	t.Helper()
	secrets := map[string]mqttauth.DeviceSecret{}
	for _, d := range envDevices {
		secrets[d] = mqttauth.DeviceSecret{Current: deviceSecret(current, d), Previous: deviceSecret(previous, d)}
	}
	creds, err := mqttauth.NewCredentials(secrets, nil)
	if err != nil {
		t.Fatal(err)
	}
	return creds
}
