// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package runtimeclient

import (
	"testing"

	"github.com/ori-platform/ori-gateway/internal/mqttauth"
)

// testDevices are the runtime devices the tests hold credentials for.
var testDevices = []string{"site-a-edge-01", "ori-runtime-configured", "edge-1", "edge-2", "dev-01", "dev-02", "dev-03"}

// deviceSecretFor is the secret a test device holds when its tests name
// base: base itself for edge-1, a distinct one for every other device, since
// no two runtime devices share a secret.
func deviceSecretFor(base, device string) string {
	if device == "edge-1" || base == "" {
		return base
	}
	return base + "-of-" + device
}

// testCreds holds every test device's secrets, derived from the current and
// previous secret a test names.
func testCreds(t testing.TB, current, previous string) *mqttauth.Credentials {
	t.Helper()
	creds, err := buildCreds(current, previous)
	if err != nil {
		t.Fatal(err)
	}
	return creds
}

func buildCreds(current, previous string) (*mqttauth.Credentials, error) {
	secrets := map[string]mqttauth.DeviceSecret{}
	for _, d := range testDevices {
		secrets[d] = mqttauth.DeviceSecret{Current: deviceSecretFor(current, d), Previous: deviceSecretFor(previous, d)}
	}
	return mqttauth.NewCredentials(secrets, nil)
}
