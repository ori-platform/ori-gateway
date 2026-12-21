// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// brokerPostureDocument is a loopback configuration whose gateway section
// ends with block, written as YAML lines indented under gateway.
func brokerPostureDocument(block string) string {
	return "gateway:\n  broker_url: tcp://localhost:1883\n  device_ids: [site-a-edge-01]\n  auth: {devices: {site-a-edge-01: {secret_env: ORI_GATEWAY_SECRET_SITE_A_EDGE_01}}}\n  state_directory: /var/lib/ori-gateway/state\n" + block + "provider:\n  name: echo\n"
}

// TestBrokerPostureLoadsAsWritten drives gateway.broker_posture through Load
// as YAML is written by hand, beyond the corpus's machine-written documents:
// plain scalars, tags, anchors and merges are judged as the decoder reads them.
func TestBrokerPostureLoadsAsWritten(t *testing.T) {
	attested := BrokerPosture{AnonymousAccess: "disabled", RequireCredentials: true, ACLPolicy: "per_device_required"}
	for _, tc := range []struct {
		name, block string
		want        BrokerPosture
	}{
		{"absent", "", defaultBrokerPosture()},
		{"plain scalars", "  broker_posture:\n    anonymous_access: disabled\n    require_credentials: true\n    acl_policy: per_device_required\n", attested},
		{"require_credentials false", "  broker_posture:\n    require_credentials: false\n", defaultBrokerPosture()},
		{"an anchored section", "  broker_posture: &p {anonymous_access: disabled, require_credentials: true, acl_policy: per_device_required}\n", attested},
		{"explicit string and bool tags", "  broker_posture:\n    anonymous_access: !!str disabled\n    require_credentials: !!bool true\n    acl_policy: !!str per_device_required\n", attested},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Load(writeConfig(t, brokerPostureDocument(tc.block)))
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.Gateway.BrokerPosture != tc.want {
				t.Fatalf("broker_posture = %+v, want %+v", cfg.Gateway.BrokerPosture, tc.want)
			}
		})
	}
	// A gateway section a root merge key supplies carries its broker_posture
	// as decoded, and one written in the file wins over it.
	merged := "base: &b\n  gateway: {broker_url: tcp://localhost:1883, device_ids: [d1], auth: {devices: {d1: {secret_env: ORI_GATEWAY_SECRET_D1}}}, state_directory: /var/lib/ori-gateway/state, broker_posture: {anonymous_access: disabled, require_credentials: true, acl_policy: per_device_required}}\n<<: *b\nprovider:\n  name: echo\n"
	cfg, err := Load(writeConfig(t, merged))
	if err != nil || cfg.Gateway.BrokerPosture != attested {
		t.Fatalf("merged gateway: posture = %+v, err = %v; want %+v", cfg.Gateway.BrokerPosture, err, attested)
	}
	merged = "base: &b\n  gateway: {broker_posture: {acl_policy: per-device-canary}}\n<<: *b\n" + brokerPostureDocument("  broker_posture: {acl_policy: per_device_required}\n")
	cfg, err = Load(writeConfig(t, merged))
	if err != nil || cfg.Gateway.BrokerPosture.ACLPolicy != "per_device_required" {
		t.Fatalf("a written gateway section lost to a merged one: posture = %+v, err = %v", cfg.Gateway.BrokerPosture, err)
	}
	// Each value written as an alias of a valid scalar is read as that scalar.
	aliased := "defs: {d: &d disabled, r: &r true, p: &p per_device_required}\n" + brokerPostureDocument("  broker_posture:\n    anonymous_access: *d\n    require_credentials: *r\n    acl_policy: *p\n")
	cfg, err = Load(writeConfig(t, aliased))
	if err != nil || cfg.Gateway.BrokerPosture != attested {
		t.Fatalf("aliased values: posture = %+v, err = %v; want %+v", cfg.Gateway.BrokerPosture, err, attested)
	}
	// A repeated key in the section is refused when the file is parsed.
	if _, err := Load(writeConfig(t, brokerPostureDocument("  broker_posture:\n    acl_policy: unknown\n    acl_policy: per_device_required\n"))); err == nil || !strings.Contains(err.Error(), "repeats a key") {
		t.Fatalf("err = %v, want a parse refusal of the repeated key", err)
	}
}

// TestBrokerPostureRefusalsAsWritten: values outside each set, written as a
// person writes them, are refused under malformed_broker_posture, and the
// refusal names the key, never the value.
func TestBrokerPostureRefusalsAsWritten(t *testing.T) {
	for _, tc := range []struct{ name, block, rule string }{
		{"the YAML 1.1 boolean yes", "  broker_posture:\n    require_credentials: yes\n", RuleMalformedBrokerPosture},
		{"a quoted boolean", "  broker_posture:\n    require_credentials: \"false\"\n", RuleMalformedBrokerPosture},
		{"a bool tag on a string value", "  broker_posture:\n    acl_policy: !!bool true\n", RuleMalformedBrokerPosture},
		{"a bare null", "  broker_posture:\n    anonymous_access:\n", RuleMalformedBrokerPosture},
		{"a tilde null", "  broker_posture:\n    acl_policy: ~\n", RuleMalformedBrokerPosture},
		{"a mapping value", "  broker_posture:\n    anonymous_access: {value: disabled}\n", RuleMalformedBrokerPosture},
		{"a value under another local tag", "  broker_posture:\n    anonymous_access: !custom disabled\n", RuleMalformedBrokerPosture},
		{"a boolean under another local tag", "  broker_posture:\n    require_credentials: !custom true\n", RuleMalformedBrokerPosture},
		{"a mapping tagged as a string", "  broker_posture:\n    anonymous_access: !!str {a: disabled}\n", RuleMalformedBrokerPosture},
		{"acl_policy holding anonymous_access's value", "  broker_posture:\n    acl_policy: disabled\n", RuleMalformedBrokerPosture},
		{"anonymous_access holding acl_policy's value", "  broker_posture:\n    anonymous_access: per_device_required\n", RuleMalformedBrokerPosture},
		{"an acl_policy value that must not be repeated", "  broker_posture:\n    acl_policy: per-device-canary\n", RuleMalformedBrokerPosture},
		{"an integer", "  broker_posture:\n    acl_policy: 1\n", RuleMalformedBrokerPosture},
		{"a malformed value carried by an alias", "  broker_posture:\n    acl_policy: &v per-device-required-canary\n    anonymous_access: *v\n", RuleMalformedBrokerPosture},
		// A merge key inside a nested gateway section is no key this version
		// defines, as for every other nested section.
		{"a merge key inside the section", "  broker_posture:\n    <<: {acl_policy: per_device_required}\n", RuleUnknownGatewayKey},
		{"a section that is null", "  broker_posture: ~\n", RuleWrongType},
		{"a section that is an integer", "  broker_posture: 3\n", RuleWrongType},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(writeConfig(t, brokerPostureDocument(tc.block)))
			var refusal *BrokerRuleError
			if !errors.As(err, &refusal) || refusal.Rule != tc.rule {
				t.Fatalf("err = %v, want refused for %s", err, tc.rule)
			}
			if strings.Contains(err.Error(), "canary") {
				t.Fatalf("the refusal repeats the value: %v", err)
			}
		})
	}
}

// TestBrokerPostureChangesNothingElse: the attestation is representable, not
// enforced. A configuration that attests the posture in full loads to exactly
// the configuration that omits it, apart from the attested values themselves,
// for a loopback and a remote broker alike.
func TestBrokerPostureChangesNothingElse(t *testing.T) {
	full := "  broker_posture:\n    anonymous_access: disabled\n    require_credentials: true\n    acl_policy: per_device_required\n"
	for name, head := range map[string]string{
		"loopback": "gateway:\n  broker_url: tcp://localhost:1883\n",
		"remote":   "gateway:\n  broker_url: mqtts://broker.site.example:8883\n  broker_username: ori-gateway\n  broker_password_env: ORI_GATEWAY_BROKER_PASSWORD\n",
	} {
		t.Run(name, func(t *testing.T) {
			rest := "  device_ids: [site-a-edge-01]\n  auth: {devices: {site-a-edge-01: {secret_env: ORI_GATEWAY_SECRET_SITE_A_EDGE_01}}}\n  state_directory: /var/lib/ori-gateway/state\n"
			tail := "provider:\n  name: echo\n"
			without, err := Load(writeConfig(t, head+rest+tail))
			if err != nil {
				t.Fatal(err)
			}
			with, err := Load(writeConfig(t, head+rest+full+tail))
			if err != nil {
				t.Fatal(err)
			}
			if without.Gateway.BrokerPosture != defaultBrokerPosture() {
				t.Fatalf("absent block = %+v, want the defaults", without.Gateway.BrokerPosture)
			}
			with.Gateway.BrokerPosture = without.Gateway.BrokerPosture
			if !reflect.DeepEqual(with, without) {
				t.Fatalf("the attestation changed the loaded configuration:\nwith    %+v\nwithout %+v", with, without)
			}
		})
	}
}
