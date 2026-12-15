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
		"false":               "  auth:\n    enabled: false",
		"False":               "  auth:\n    enabled: False",
		"with a secret named": "  auth:\n    enabled: false\n    shared_secret_env: \"GATEWAY_SHARED_SECRET\"",
		"flow mapping":        "  auth: {enabled: false}",
		"through an alias":    "  auth:\n    enabled: &off false",
		"explicit tag":        "  auth:\n    enabled: !!bool false",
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
		"null":         "  auth:\n    enabled:",
		"tilde":        "  auth:\n    enabled: ~",
		"string false": "  auth:\n    enabled: \"false\"",
		"string true":  "  auth:\n    enabled: \"true\"",
		"zero":         "  auth:\n    enabled: 0",
		"one":          "  auth:\n    enabled: 1",
		"list":         "  auth:\n    enabled: [true]",
		"mapping":      "  auth:\n    enabled: {}",
		"yaml 1.1 no":  "  auth:\n    enabled: no",
		"yaml 1.1 off": "  auth:\n    enabled: off",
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
		"section absent": "",
		"section empty":  "  auth: {}",
		"enabled absent": "  auth:\n    shared_secret_env: \"CUSTOM_SECRET\"",
		"enabled true":   "  auth:\n    enabled: true",
		"enabled True":   "  auth:\n    enabled: True",
	} {
		t.Run(name, func(t *testing.T) {
			if err := loadWithAuth(t, auth); err != nil {
				t.Fatalf("Load = %v, want loaded", err)
			}
		})
	}
}
