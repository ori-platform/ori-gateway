// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package mqttauth

import "testing"

// testCredentials holds current and, unless empty, previous for dev-01, the
// device these tests sign for.
func testCredentials(t testing.TB, current, previous string) *Credentials {
	t.Helper()
	creds, err := NewCredentials(map[string]DeviceSecret{"dev-01": {Current: current, Previous: previous}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return creds
}

// exportOpener is the opener for one device holding current and, unless
// empty, previous: credentials first, as the gateway builds them, then the
// opener's own floor.
func exportOpener(device, current, previous string) (*ExportOpener, error) {
	creds, err := NewCredentials(map[string]DeviceSecret{device: {Current: current, Previous: previous}}, nil)
	if err != nil {
		return nil, err
	}
	return NewExportOpener(creds)
}
