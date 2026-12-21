// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"strings"
	"testing"
)

// TestRemovedSectionsAreRefused: a top-level sim or fleet key, or a
// weekly_report key in reporting or cloud_hop, is refused under its rule
// whatever its value, before any other load rule judges the
// file (gateway-config/v3 Removed sections).
func TestRemovedSectionsAreRefused(t *testing.T) {
	const valid = `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
  auth:
    devices:
      dev-01: {secret_env: ORI_GATEWAY_SECRET_DEV_01}
provider:
  name: echo
`
	cases := []struct {
		name, doc, rule string
	}{
		{"sim disabled", valid + "sim:\n  enabled: false\n  modem_path: \"/dev/ttyUSB0\"\n", RuleSIMRemoved},
		{"sim enabled", valid + "sim:\n  enabled: true\n", RuleSIMRemoved},
		{"sim false", valid + "sim: false\n", RuleSIMRemoved},
		{"sim null", valid + "sim:\n", RuleSIMRemoved},
		{"sim empty mapping", valid + "sim: {}\n", RuleSIMRemoved},
		{"fleet disabled", valid + "fleet:\n  enabled: false\n  cloud_url: \"\"\n", RuleFleetRemoved},
		{"fleet false", valid + "fleet: false\n", RuleFleetRemoved},
		{"fleet null", valid + "fleet: ~\n", RuleFleetRemoved},
		{"fleet empty mapping", valid + "fleet: {}\n", RuleFleetRemoved},
		{"fleet through a merge key", "base: &base\n  fleet: {}\n<<: *base\n" + valid, RuleFleetRemoved},
		{"weekly_report disabled", valid + "reporting:\n  weekly_report:\n    enabled: false\n", RuleWeeklyReportRemoved},
		{"weekly_report null", valid + "reporting:\n  weekly_report:\n", RuleWeeklyReportRemoved},
		{"weekly_report through an alias", valid + "base: &r\n  weekly_report: {}\nreporting: *r\n", RuleWeeklyReportRemoved},
		{"cloud_hop weekly_report false", valid + "cloud_hop:\n  weekly_report: false\n", RuleWeeklyReportRemoved},
		{"cloud_hop weekly_report with the hop absent", valid + "cloud_hop:\n  enabled: false\n  weekly_report: null\n", RuleWeeklyReportRemoved},
		{"tier_c_enrichment enabled", valid + "reporting:\n  provider: echo\n  tier_c_enrichment:\n    enabled: true\n", RuleTierCEnrichmentRemoved},
		{"tier_c_enrichment disabled", valid + "reporting:\n  tier_c_enrichment:\n    enabled: false\n", RuleTierCEnrichmentRemoved},
		{"tier_c_enrichment false", valid + "reporting:\n  tier_c_enrichment: false\n", RuleTierCEnrichmentRemoved},
		{"tier_c_enrichment null", valid + "reporting:\n  tier_c_enrichment:\n", RuleTierCEnrichmentRemoved},
		{"tier_c_enrichment empty mapping", valid + "reporting:\n  tier_c_enrichment: {}\n", RuleTierCEnrichmentRemoved},
		{"tier_c_enrichment through an alias", valid + "base: &r\n  tier_c_enrichment: {}\nreporting: *r\n", RuleTierCEnrichmentRemoved},
		// Judged before every other load rule: the gateway section here
		// breaks one.
		{"before the gateway shape", "gateway:\n  broker_url: 7\nsim: {}\n", RuleSIMRemoved},
		{"before evidence types", valid + "evidence:\n  enabled: \"yes\"\nfleet: {}\n", RuleFleetRemoved},
		{"beside an unknown reporting provider", valid + "reporting:\n  provider: bogus\n  weekly_report: {}\n", RuleWeeklyReportRemoved},
		{"tier_c_enrichment before the gateway shape", "gateway:\n  broker_url: 7\nreporting:\n  tier_c_enrichment: {}\n", RuleTierCEnrichmentRemoved},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(writeConfig(t, tc.doc))
			var refusal *RemovedSectionError
			if !errors.As(err, &refusal) || refusal.Rule != tc.rule {
				t.Fatalf("Load = %v, want %s", err, tc.rule)
			}
		})
	}
}

// TestReportingKeysAreAcceptedAndUnused: gateway-config/v3 reporting holds no
// feature, and no rule reads reporting.provider or reporting.gemini, so any
// value of either loads.
func TestReportingKeysAreAcceptedAndUnused(t *testing.T) {
	const valid = `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
  auth:
    devices:
      dev-01: {secret_env: ORI_GATEWAY_SECRET_DEV_01}
provider:
  name: echo
`
	for name, reporting := range map[string]string{
		"echo alone":              "reporting:\n  provider: echo\n",
		"gemini without a key":    "reporting:\n  provider: gemini\n",
		"gemini with its section": "reporting:\n  provider: gemini\n  gemini:\n    api_key_env: GEMINI_API_KEY\n    model: gemini-2.5-flash\n",
		"an unknown provider":     "reporting:\n  provider: bogus\n",
		"gemini section alone":    "reporting:\n  gemini:\n    model: \"\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("ORI_GATEWAY_SECRET_DEV_01", "dev-01-secret-0123456789abcdef0123")
			if _, err := Load(writeConfig(t, valid+reporting)); err != nil {
				t.Fatalf("Load = %v, want the reporting keys accepted", err)
			}
		})
	}
}

// TestAParseFailureIsRefusedBeforeARemovedSection: a repeated key, in the
// removed section or elsewhere, fails the parse before sim_removed or
// fleet_removed is judged.
func TestAParseFailureIsRefusedBeforeARemovedSection(t *testing.T) {
	for name, doc := range map[string]string{
		"repeated sim":         "gateway:\n  broker_url: \"tcp://localhost:1883\"\nsim: {}\nsim: {}\n",
		"repeated provider":    "gateway:\n  broker_url: \"tcp://localhost:1883\"\nprovider: {}\nprovider: {}\nfleet: {}\n",
		"repeated gateway key": "gateway:\n  broker_url: \"tcp://localhost:1883\"\n  broker_url: \"tcp://localhost:1883\"\nsim: {}\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(writeConfig(t, doc))
			if _, ok := errors.AsType[*RemovedSectionError](err); ok || err == nil || !strings.Contains(err.Error(), "parse config") {
				t.Fatalf("Load = %v, want a parse failure", err)
			}
		})
	}
}

// TestANonMappingRootIsNoRemovedSection: a document whose root is not a
// mapping holds no sim or fleet section.
func TestANonMappingRootIsNoRemovedSection(t *testing.T) {
	for name, doc := range map[string]string{
		"empty":  "",
		"scalar": "sim\n",
		"list":   "- sim\n- fleet\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(writeConfig(t, doc))
			if _, ok := errors.AsType[*RemovedSectionError](err); ok {
				t.Fatalf("Load = %v, want no removed-section refusal", err)
			}
		})
	}
}

// TestRemovedSectionRefusalNamesNoValue: the refusal names the rule and the
// section, never what the section held.
func TestRemovedSectionRefusalNamesNoValue(t *testing.T) {
	_, err := Load(writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
fleet:
  enabled: true
  cloud_url: "https://user:hunter2@fleet.example"
`))
	var refusal *RemovedSectionError
	if !errors.As(err, &refusal) || refusal.Rule != RuleFleetRemoved {
		t.Fatalf("Load = %v, want %s", err, RuleFleetRemoved)
	}
	if strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "fleet.example") {
		t.Fatalf("the refusal repeats a value: %v", err)
	}
}

// TestNestedSimOrFleetKeyIsNotARemovedSection: only the top-level sections
// are removed.
func TestNestedSimOrFleetKeyIsNotARemovedSection(t *testing.T) {
	_, err := Load(writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
  auth:
    devices:
      dev-01: {secret_env: ORI_GATEWAY_SECRET_DEV_01}
provider:
  name: echo
site_notes:
  sim: {}
  fleet: {}
`))
	if _, ok := errors.AsType[*RemovedSectionError](err); ok {
		t.Fatalf("Load = %v, want no removed-section refusal", err)
	}
}
