// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadDocument(t *testing.T, body string) (Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gateway.yaml")
	doc := "gateway:\n  broker_url: tcp://localhost:1883\n  device_ids: [dev-01]\n  auth: {devices: {dev-01: {secret_env: ORI_GATEWAY_SECRET_DEV_01}}}\n  state_directory: /var/lib/ori-gateway\nprovider:\n  name: echo\n" + body
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

const enabledEvidence = `evidence:
  enabled: true
  queue_directory: /var/lib/ori-gateway-evidence/out
  return_queue_directory: /var/lib/ori-gateway-evidence/back
  max_items: 1000
  max_bytes: 10485760
  retry_interval_s: 30
  endpoint_env: EV_ENDPOINT
  client_id_env: EV_CLIENT
  secret_env: EV_SECRET
`

// TestEvidenceTypeRule: with the section present, enabled is judged; while it
// is true, every courier key of another type, an explicit null included, is
// refused type_mismatch, naming the key and never its value.
func TestEvidenceTypeRule(t *testing.T) {
	for _, tc := range []struct{ name, key, value string }{
		{"enabled a number", "enabled", "1"},
		{"enabled a string", "enabled", `"true"`},
		{"enabled a YAML 1.1 spelling", "enabled", "yes"},
		{"enabled null", "enabled", "null"},
		{"queue_directory a number", "queue_directory", "613"},
		{"return_queue_directory a list", "return_queue_directory", "[a]"},
		{"endpoint_env a boolean", "endpoint_env", "true"},
		{"client_id_env null", "client_id_env", "null"},
		{"secret_env a number", "secret_env", "613"},
		{"authority_ca_file a mapping", "authority_ca_file", "{a: 1}"},
		{"max_items a string", "max_items", `"1000"`},
		{"max_bytes null", "max_bytes", "~"},
		{"retry_interval_s a float", "retry_interval_s", "30.5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines := strings.Split(enabledEvidence, "\n")
			replaced := false
			for i, line := range lines {
				if strings.HasPrefix(line, "  "+tc.key+":") {
					lines[i] = "  " + tc.key + ": " + tc.value
					replaced = true
				}
			}
			if !replaced {
				lines = append(lines[:len(lines)-1], "  "+tc.key+": "+tc.value, "")
			}
			_, err := loadDocument(t, strings.Join(lines, "\n"))
			var refusal *EvidenceRuleError
			if !errors.As(err, &refusal) || refusal.Rule != EvidenceRuleTypeMismatch || !strings.Contains(err.Error(), "evidence."+tc.key) {
				t.Fatalf("Load = %v, want type_mismatch naming evidence.%s", err, tc.key)
			}
			if strings.Contains(refusal.Detail, tc.value) {
				t.Fatalf("the refusal names the value: %v", err)
			}
		})
	}
	if _, err := loadDocument(t, enabledEvidence); err != nil {
		t.Fatalf("a well-typed enabled courier: %v", err)
	}
	if _, err := loadDocument(t, "evidence: [1]\n"); !errors.As(err, new(*EvidenceRuleError)) {
		t.Fatalf("a section that is not a mapping: %v", err)
	}
}

// TestADisabledCourierJudgesNoKey: with enabled false or absent, a courier
// key of another type is not judged, and the load succeeds.
func TestADisabledCourierJudgesNoKey(t *testing.T) {
	for _, enabled := range []string{"  enabled: false\n", ""} {
		cfg, err := loadDocument(t, "evidence:\n"+enabled+"  max_items: \"abc\"\n  secret_env: 613\n  queue_directory: [1]\n  backoff_base_s: x\n")
		if err != nil {
			t.Fatalf("enabled %q: %v", enabled, err)
		}
		if cfg.Evidence.Enabled {
			t.Fatal("the courier reads enabled")
		}
	}
	if _, err := loadDocument(t, "evidence: null\n"); err != nil {
		t.Fatalf("a null section: %v", err)
	}
}

// TestANonStringNameNamesNothing: a secret key whose value is not a string
// names nothing in rule password_env_shared's names or alert_delivery rule
// 8; written as a string, the same name counts.
func TestANonStringNameNamesNothing(t *testing.T) {
	const alert = "alert_delivery:\n  enabled: true\n  queue_directory: /var/lib/ori-gateway-alerts\n  endpoint_env: AD_ENDPOINT\n  client_id_env: AD_CLIENT\n  secret_env: \"613\"\n"
	cfg, err := loadDocument(t, "evidence:\n  enabled: false\n  secret_env: 613\nprovider_extra: 1\n"+alert)
	if err != nil {
		t.Fatalf("a numeric evidence.secret_env was compared as a name: %v", err)
	}
	if env := cfg.SecretEnv("evidence.secret_env"); env != "" {
		t.Fatalf("evidence.secret_env names %q", env)
	}
	_, err = loadDocument(t, "evidence:\n  enabled: false\n  secret_env: \"613\"\n"+alert)
	var refusal *AlertDeliveryRuleError
	if !errors.As(err, &refusal) || refusal.Rule != AlertRuleSecretEnvShared {
		t.Fatalf("a string evidence.secret_env equal to the forwarding secret's name: %v", err)
	}
	cfg, err = loadDocument(t, "reporting:\n  gemini:\n    api_key_env: 613\n")
	if err != nil {
		t.Fatal(err)
	}
	if env := cfg.SecretEnv("reporting.gemini.api_key_env"); env != "" {
		t.Fatalf("a numeric reporting.gemini.api_key_env names %q", env)
	}
}
