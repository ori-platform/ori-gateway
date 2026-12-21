// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"strings"
	"testing"
)

// TestDeviceSecretShapeRefusals holds the gateway.auth refusals the
// device-credentials corpus does not carry: v2's two keys, the shapes rule
// wrong_type refuses (a JSON corpus cannot write a key that is not a string),
// and an entry key rule unknown_gateway_key refuses, judged before any type.
func TestDeviceSecretShapeRefusals(t *testing.T) {
	cases := []struct {
		name, auth, rule string
	}{
		{"v2 shared_secret_env", "shared_secret_env: GATEWAY_SHARED_SECRET", RuleUnknownGatewayKey},
		{"v2 previous_shared_secret_env", "previous_shared_secret_env: OLD\n    devices: {dev-01: {secret_env: A}}", RuleUnknownGatewayKey},
		{"devices a list", "devices: [dev-01]", RuleWrongType},
		{"devices a string", "devices: dev-01", RuleWrongType},
		{"devices null", "devices: null", RuleWrongType},
		{"a key that is an integer", "devices: {1: {secret_env: A}}", RuleWrongType},
		{"a key that is a boolean", "devices: {true: {secret_env: A}}", RuleWrongType},
		{"a key that is null", "devices: {null: {secret_env: A}}", RuleWrongType},
		{"a merge key", "devices:\n      <<: {dev-01: {secret_env: A}}", RuleWrongType},
		{"an entry a string", "devices: {dev-01: A}", RuleWrongType},
		{"an entry null", "devices: {dev-01: null}", RuleWrongType},
		{"secret_env an integer", "devices: {dev-01: {secret_env: 1}}", RuleWrongType},
		{"secret_env null", "devices: {dev-01: {secret_env: null}}", RuleWrongType},
		{"previous_secret_env a boolean", "devices: {dev-01: {secret_env: A, previous_secret_env: true}}", RuleWrongType},
		{"an unknown entry key", "devices: {dev-01: {secret_env: A, secret: x}}", RuleUnknownGatewayKey},
		{"an entry key that is not a string", "devices: {dev-01: {secret_env: A, 1: x}}", RuleUnknownGatewayKey},
		{"an unknown key before a type", "devices: {1: {secret_env: A}, dev-01: {secret_env: A, secret: x}}", RuleUnknownGatewayKey},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
  auth:
    `+tc.auth+`
provider:
  name: echo
`))
			var refusal *BrokerRuleError
			if !errors.As(err, &refusal) || refusal.Rule != tc.rule {
				t.Fatalf("Load = %v, want refused %s", err, tc.rule)
			}
			if strings.Contains(err.Error(), "GATEWAY_SHARED_SECRET") || strings.Contains(err.Error(), "OLD") {
				t.Fatalf("the refusal repeats a variable name: %v", err)
			}
		})
	}
}

// TestDeviceSecretNamesReachEveryReuseRule holds that each device's names
// count where gateway-config/v3 widens a reuse rule to them: broker rule
// password_env_shared, the custody distinctness rule and alert_delivery
// rule 8's names.
func TestDeviceSecretNamesReachEveryReuseRule(t *testing.T) {
	two := `
  device_ids: ["dev-01", "dev-02"]
  auth:
    devices:
      dev-01: {secret_env: SECRET_A}
      dev-02: {secret_env: SECRET_B, previous_secret_env: " OLD_B "}
`
	for _, tc := range []struct{ name, extra string }{
		{"broker password", "  broker_username: gw\n  broker_password_env: OLD_B\n"},
		{"custody", "  custody: {secret_env: SECRET_B}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(writeConfig(t, "gateway:\n  broker_url: \"tcp://localhost:1883\"\n  state_directory: \"/var/lib/ori-gateway/state\"\n"+tc.extra+two+"provider:\n  name: echo\n"))
			if err == nil {
				t.Fatal("a device's name was reused and the configuration loaded")
			}
		})
	}
	cfg, err := Load(writeConfig(t, "gateway:\n  broker_url: \"tcp://localhost:1883\"\n  state_directory: \"/var/lib/ori-gateway/state\"\n"+two+"provider:\n  name: echo\n"))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, env := range cfg.AlertDeliveryCredentialEnvs() {
		got[env] = true
	}
	for _, want := range []string{"SECRET_A", "SECRET_B", "OLD_B"} {
		if !got[want] {
			t.Errorf("alert_delivery rule 8 does not compare against %s", want)
		}
	}
}
