// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"strings"
	"testing"
)

const authTestBase = `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
AUTH
provider:
  name: echo
`

func loadWithAuth(t *testing.T, auth string) error {
	t.Helper()
	_, err := Load(writeConfig(t, strings.Replace(authTestBase, "AUTH", auth, 1)))
	return err
}

// TestDisabledAuthIsRefused: gateway.auth.enabled: false is refused
// auth_disabled, in every form YAML writes false, whatever else the section
// holds (gateway-config/v3 gateway.auth).
func TestDisabledAuthIsRefused(t *testing.T) {
	for name, auth := range map[string]string{
		"false":               "  auth:\n    enabled: false\n    devices:\n      dev-01: {secret_env: ORI_GATEWAY_SECRET_DEV_01}",
		"False":               "  auth:\n    enabled: False\n    devices:\n      dev-01: {secret_env: ORI_GATEWAY_SECRET_DEV_01}",
		"with a secret named": "  auth:\n    enabled: false\n    devices:\n      dev-01: {secret_env: GATEWAY_SHARED_SECRET}",
		"flow mapping":        "  auth: {enabled: false, devices: {dev-01: {secret_env: ORI_GATEWAY_SECRET_DEV_01}}}",
		"through an alias":    "  auth:\n    enabled: &off false\n    devices:\n      dev-01: {secret_env: ORI_GATEWAY_SECRET_DEV_01}",
		"explicit tag":        "  auth:\n    enabled: !!bool false\n    devices:\n      dev-01: {secret_env: ORI_GATEWAY_SECRET_DEV_01}",
	} {
		t.Run(name, func(t *testing.T) {
			var refusal *BrokerRuleError
			if err := loadWithAuth(t, auth); !errors.As(err, &refusal) || refusal.Rule != RuleAuthDisabled {
				t.Fatalf("Load = %v, want %s", err, RuleAuthDisabled)
			}
		})
	}
}

// TestAuthEnabledThatIsNotABooleanIsRefused: a value of enabled that is not a
// boolean, null included, is refused wrong_type, never read as false or true.
func TestAuthEnabledThatIsNotABooleanIsRefused(t *testing.T) {
	for name, auth := range map[string]string{
		"null":         "  auth:\n    enabled:\n    devices:\n      dev-01: {secret_env: ORI_GATEWAY_SECRET_DEV_01}",
		"tilde":        "  auth:\n    enabled: ~\n    devices:\n      dev-01: {secret_env: ORI_GATEWAY_SECRET_DEV_01}",
		"string false": "  auth:\n    enabled: \"false\"",
		"string true":  "  auth:\n    enabled: \"true\"",
		"zero":         "  auth:\n    enabled: 0\n    devices:\n      dev-01: {secret_env: ORI_GATEWAY_SECRET_DEV_01}",
		"one":          "  auth:\n    enabled: 1\n    devices:\n      dev-01: {secret_env: ORI_GATEWAY_SECRET_DEV_01}",
		"list":         "  auth:\n    enabled: [true]\n    devices:\n      dev-01: {secret_env: ORI_GATEWAY_SECRET_DEV_01}",
		"mapping":      "  auth:\n    enabled: {}\n    devices:\n      dev-01: {secret_env: ORI_GATEWAY_SECRET_DEV_01}",
		"yaml 1.1 no":  "  auth:\n    enabled: no\n    devices:\n      dev-01: {secret_env: ORI_GATEWAY_SECRET_DEV_01}",
		"yaml 1.1 off": "  auth:\n    enabled: off\n    devices:\n      dev-01: {secret_env: ORI_GATEWAY_SECRET_DEV_01}",
	} {
		t.Run(name, func(t *testing.T) {
			var refusal *BrokerRuleError
			if err := loadWithAuth(t, auth); !errors.As(err, &refusal) || refusal.Rule != RuleWrongType {
				t.Fatalf("Load = %v, want %s", err, RuleWrongType)
			}
		})
	}
}

// TestAuthIsOnWhereverItIsNotWrittenOff: an absent gateway.auth, an empty
// section, an absent enabled and enabled: true all load.
func TestAuthIsOnWhereverItIsNotWrittenOff(t *testing.T) {
	for name, auth := range map[string]string{
		"section absent": "  auth:\n    devices:\n      dev-01: {secret_env: ORI_GATEWAY_SECRET_DEV_01}",
		"section empty":  "  auth: {devices: {dev-01: {secret_env: ORI_GATEWAY_SECRET_DEV_01}}}",
		"enabled absent": "  auth:\n    devices:\n      dev-01: {secret_env: CUSTOM_SECRET}",
		"enabled true":   "  auth:\n    enabled: true\n    devices:\n      dev-01: {secret_env: ORI_GATEWAY_SECRET_DEV_01}",
		"enabled True":   "  auth:\n    enabled: True\n    devices:\n      dev-01: {secret_env: ORI_GATEWAY_SECRET_DEV_01}",
	} {
		t.Run(name, func(t *testing.T) {
			if err := loadWithAuth(t, auth); err != nil {
				t.Fatalf("Load = %v, want loaded", err)
			}
		})
	}
}
