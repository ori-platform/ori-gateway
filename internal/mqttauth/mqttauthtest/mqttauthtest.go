// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package mqttauthtest builds device credentials for tests. Only tests import
// it.
package mqttauthtest

import (
	"testing"

	"github.com/ori-platform/ori-gateway/internal/mqttauth"
)

// One holds a current secret, and a previous one unless it is empty, for one
// runtime device.
func One(t testing.TB, device, current, previous string) *mqttauth.Credentials {
	t.Helper()
	return Devices(t, map[string]mqttauth.DeviceSecret{device: {Current: current, Previous: previous}}, nil)
}

// Devices holds each runtime device's secrets and maps each firmware device
// to its managing runtime.
func Devices(t testing.TB, secrets map[string]mqttauth.DeviceSecret, firmware map[string]string) *mqttauth.Credentials {
	t.Helper()
	creds, err := mqttauth.NewCredentials(secrets, firmware)
	if err != nil {
		t.Fatal(err)
	}
	return creds
}
