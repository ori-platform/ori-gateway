// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "gateway.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadValidConfig(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
  heartbeat_interval_s: 30
provider:
  name: echo
  timeout_ms: 10000
sim:
  enabled: false
fleet:
  enabled: false
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Gateway.BrokerURL != "tcp://localhost:1883" {
		t.Fatalf("unexpected broker_url: %q", cfg.Gateway.BrokerURL)
	}
	if cfg.Provider.Name != ProviderEcho {
		t.Fatalf("unexpected provider: %q", cfg.Provider.Name)
	}
}

func TestLoadMissingBrokerURL(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: ""
  state_directory: "/var/lib/ori-gateway/state"
provider:
  name: echo
`)

	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for empty broker_url")
	}
	if !strings.Contains(err.Error(), "broker_url") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadUnknownProvider(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: bogus
`)

	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for unknown provider")
	}
	if !strings.Contains(err.Error(), "unknown") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestEvidenceBackoffRequiresBoundAtLeastBaseAtLeastInterval holds the rule
// bound >= base >= delivery interval at load for a site that declares
// gateway-evidence-carriage/v1, and applies no ordering to a site that
// declares nothing (gateway-config/v2).
func TestEvidenceBackoffRequiresBoundAtLeastBaseAtLeastInterval(t *testing.T) {
	base := `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01", "dev-02"]
provider:
  name: echo
evidence:
  enabled: true
  queue_directory: /var/lib/ori/evidence-out
  return_queue_directory: /var/lib/ori/evidence-return
  endpoint_env: ORI_EVIDENCE_ENDPOINT
  client_id_env: ORI_EVIDENCE_CLIENT_ID
  secret_env: ORI_EVIDENCE_INGEST_SECRET
%s%s`
	for _, tc := range []struct {
		name              string
		extra             string
		wantError         bool
		wantBase, wantMax int
	}{
		{"defaults", "", false, 5, 300},
		{"interval above the default bound", "  retry_interval_s: 600\n", false, 600, 600},
		{"explicit and ordered", "  retry_interval_s: 5\n  backoff_base_s: 10\n  backoff_max_s: 60\n", false, 10, 60},
		{"all equal", "  retry_interval_s: 30\n  backoff_base_s: 30\n  backoff_max_s: 30\n", false, 30, 30},
		{"base below the interval", "  retry_interval_s: 30\n  backoff_base_s: 10\n  backoff_max_s: 60\n", true, 0, 0},
		{"bound below the base", "  backoff_base_s: 60\n  backoff_max_s: 30\n", true, 0, 0},
		{"bound below the interval", "  retry_interval_s: 30\n  backoff_max_s: 10\n", true, 0, 0},
	} {
		for _, declared := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/declared=%v", tc.name, declared), func(t *testing.T) {
				carriage := ""
				if declared {
					carriage = "  device_carriage:\n    dev-01: gateway-evidence-carriage/v1\n"
				}
				cfg, err := Load(writeConfig(t, fmt.Sprintf(base, tc.extra, carriage)))
				if tc.wantError && declared {
					if err == nil || !strings.Contains(err.Error(), "backoff_max_s >= backoff_base_s >= retry_interval_s") {
						t.Fatalf("load = %v, want the back-off ordering refusal", err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if !tc.wantError && (cfg.Evidence.BackoffBaseS != tc.wantBase || cfg.Evidence.BackoffMaxS != tc.wantMax) {
					t.Fatalf("base %d bound %d, want %d and %d", cfg.Evidence.BackoffBaseS, cfg.Evidence.BackoffMaxS, tc.wantBase, tc.wantMax)
				}
			})
		}
	}
}

// TestEvidenceStoreProbeIntervalIsBoundedAtLoad holds the range of 300 through
// 900 seconds, defaulting to 900, for a site that declares
// gateway-evidence-carriage/v1; a site that declares nothing is not held to it
// (gateway-config/v2).
func TestEvidenceStoreProbeIntervalIsBoundedAtLoad(t *testing.T) {
	base := `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
evidence:
  enabled: true
  queue_directory: /var/lib/ori/evidence-out
  return_queue_directory: /var/lib/ori/evidence-return
  endpoint_env: ORI_EVIDENCE_ENDPOINT
  client_id_env: ORI_EVIDENCE_CLIENT_ID
  secret_env: ORI_EVIDENCE_INGEST_SECRET
%s%s`
	for _, tc := range []struct {
		name  string
		extra string
		want  int // 0 means refused
	}{
		{"default", "", 900},
		{"lower bound", "  store_probe_interval_s: 300\n", 300},
		{"upper bound", "  store_probe_interval_s: 900\n", 900},
		{"below the range", "  store_probe_interval_s: 299\n", 0},
		{"above the range", "  store_probe_interval_s: 901\n", 0},
		{"explicit zero", "  store_probe_interval_s: 0\n", 0},
		{"negative", "  store_probe_interval_s: -1\n", 0},
	} {
		for _, declared := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/declared=%v", tc.name, declared), func(t *testing.T) {
				carriage := ""
				if declared {
					carriage = "  device_carriage:\n    dev-01: gateway-evidence-carriage/v1\n"
				}
				cfg, err := Load(writeConfig(t, fmt.Sprintf(base, tc.extra, carriage)))
				if tc.want == 0 && declared {
					if err == nil || !strings.Contains(err.Error(), "store_probe_interval_s must be 300 through 900") {
						t.Fatalf("load = %v, want the probe interval refusal", err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if tc.want != 0 && cfg.Evidence.StoreProbeIntervalS != tc.want {
					t.Fatalf("store_probe_interval_s = %d, want %d", cfg.Evidence.StoreProbeIntervalS, tc.want)
				}
			})
		}
	}
}

func TestEvidenceConfigRequiresSeparatedAbsoluteQueuesAndCredentialEnvNames(t *testing.T) {
	base := `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
evidence:
  enabled: true
  queue_directory: %q
  return_queue_directory: %q
  endpoint_env: ORI_EVIDENCE_ENDPOINT
  client_id_env: ORI_EVIDENCE_CLIENT_ID
  secret_env: ORI_EVIDENCE_INGEST_SECRET
`
	for _, tc := range []struct {
		name      string
		outbound  string
		returned  string
		wantError bool
	}{
		{"separate absolute", "/var/lib/ori/evidence-out", "/var/lib/ori/evidence-return", false},
		{"relative", "evidence-out", "/var/lib/ori/evidence-return", true},
		{"same", "/var/lib/ori/evidence", "/var/lib/ori/evidence", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Load(writeConfig(t, fmt.Sprintf(base, tc.outbound, tc.returned)))
			if tc.wantError {
				if err == nil {
					t.Fatal("unsafe evidence config was accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Evidence.MaxItems != DefaultEvidenceMaxItems || cfg.Evidence.MaxBytes != DefaultEvidenceMaxBytes {
				t.Fatalf("evidence defaults = %#v", cfg.Evidence)
			}
		})
	}
}

func TestEvidenceAuthorityCAFileMustBeAbsoluteAndClean(t *testing.T) {
	base := `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
evidence:
  enabled: true
  queue_directory: /var/lib/ori/evidence-out
  return_queue_directory: /var/lib/ori/evidence-return
  endpoint_env: ORI_EVIDENCE_ENDPOINT
  client_id_env: ORI_EVIDENCE_CLIENT_ID
  secret_env: ORI_EVIDENCE_INGEST_SECRET
  authority_ca_file: %q
`
	for _, tc := range []struct {
		name      string
		path      string
		wantError bool
	}{
		{"unset", "", false},
		{"absolute", "/etc/ori-gateway/authority-ca.pem", false},
		{"relative", "authority-ca.pem", true},
		{"dot relative", "./authority-ca.pem", true},
		{"trailing space", "/etc/ori-gateway/authority-ca.pem ", true},
		{"unclean", "/etc/ori-gateway/../ori-gateway/authority-ca.pem", true},
		{"double slash", "/etc//ori-gateway/authority-ca.pem", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Load(writeConfig(t, fmt.Sprintf(base, tc.path)))
			if tc.wantError {
				if err == nil || !strings.Contains(err.Error(), "authority_ca_file") {
					t.Fatalf("authority_ca_file %q was not refused: %v", tc.path, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Evidence.AuthorityCAFile != tc.path {
				t.Fatalf("authority_ca_file = %q, want %q", cfg.Evidence.AuthorityCAFile, tc.path)
			}
		})
	}
}

func TestLlamaCppProviderRequiresURLWhenSelected(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: llama_cpp
  llama_cpp:
    url: ""
`)

	_, err := Load(path)
	if err == nil {
		t.Fatal("expected llama_cpp provider to require url")
	}
	if !strings.Contains(err.Error(), "provider.llama_cpp.url") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLlamaCppProviderLoadsWithURL(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: llama_cpp
  timeout_ms: 5000
  llama_cpp:
    url: "http://localhost:8080/completion"
    model: "local-model.gguf"
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Provider.Name != ProviderLlamaCpp {
		t.Fatalf("unexpected reasoning provider: %q", cfg.Provider.Name)
	}
	if cfg.Provider.LlamaCpp.URL != "http://localhost:8080/completion" {
		t.Fatalf("unexpected llama.cpp url: %q", cfg.Provider.LlamaCpp.URL)
	}
	if cfg.Provider.LlamaCpp.Model != "local-model.gguf" {
		t.Fatalf("unexpected llama.cpp model fallback: %q", cfg.Provider.LlamaCpp.Model)
	}
}

func TestDefaults(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Gateway.HeartbeatIntervalS != DefaultHeartbeatIntervalS {
		t.Fatalf("heartbeat default: got %d want %d", cfg.Gateway.HeartbeatIntervalS, DefaultHeartbeatIntervalS)
	}
	if cfg.Provider.TimeoutMS != DefaultProviderTimeoutMS {
		t.Fatalf("timeout default: got %d want %d", cfg.Provider.TimeoutMS, DefaultProviderTimeoutMS)
	}
	if cfg.Gateway.Auth.Enabled {
		t.Fatal("gateway auth should default disabled")
	}
	if cfg.Gateway.Auth.SharedSecretEnv != DefaultGatewayAuthSecretEnv {
		t.Fatalf("auth env default: got %q want %q", cfg.Gateway.Auth.SharedSecretEnv, DefaultGatewayAuthSecretEnv)
	}
}

func TestLoadMissingFile(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "missing.yaml"))
	if err == nil {
		t.Fatal("expected error for missing file")
	}
	if !strings.Contains(err.Error(), "read config") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadMalformedYAML(t *testing.T) {
	path := writeConfig(t, "gateway:\n  broker_url: [\n")

	_, err := Load(path)
	if err == nil {
		t.Fatal("expected parse error")
	}
	if !strings.Contains(err.Error(), "parse config") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestGatewayAuthConfigLoads(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  device_ids: ["dev-01"]
  state_directory: "/var/lib/ori-gateway/state"
  auth:
    enabled: true
    shared_secret_env: "CUSTOM_GATEWAY_SECRET"
provider:
  name: echo
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Gateway.Auth.Enabled {
		t.Fatal("expected gateway auth enabled")
	}
	if cfg.Gateway.Auth.SharedSecretEnv != "CUSTOM_GATEWAY_SECRET" {
		t.Fatalf("unexpected shared_secret_env: %q", cfg.Gateway.Auth.SharedSecretEnv)
	}
}

func TestGatewayAuthSecretEnvRejectsWhitespace(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
  auth:
    enabled: true
    shared_secret_env: "BAD SECRET"
provider:
  name: echo
`)

	_, err := Load(path)
	if err == nil {
		t.Fatal("expected shared_secret_env validation error")
	}
	if !strings.Contains(err.Error(), "gateway.auth.shared_secret_env") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadInvalidHeartbeatInterval(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{
			name: "zero",
			content: `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
  heartbeat_interval_s: 0
provider:
  name: echo
  timeout_ms: 10000
`,
		},
		{
			name: "negative",
			content: `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
  heartbeat_interval_s: -1
provider:
  name: echo
  timeout_ms: 10000
`,
		},
	}

	for _, value := range []string{"31", "60", "1000"} {
		cases = append(cases, struct {
			name    string
			content string
		}{
			name: "outside 1 to 30: " + value,
			content: `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
  heartbeat_interval_s: ` + value + `
provider:
  name: echo
  timeout_ms: 10000
`,
		})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfig(t, tc.content)
			_, err := Load(path)
			if err == nil {
				t.Fatal("expected validation error")
			}
			if !strings.Contains(err.Error(), "heartbeat_interval_s") {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

// TestLoadHeartbeatIntervalBounds loads both ends of gateway-config/v2's 1 to
// 30 range unchanged, and the default when the key is absent.
func TestLoadHeartbeatIntervalBounds(t *testing.T) {
	for _, tc := range []struct {
		line string
		want int
	}{
		{"  heartbeat_interval_s: 1\n", 1},
		{"  heartbeat_interval_s: 30\n", 30},
		{"", DefaultHeartbeatIntervalS},
	} {
		cfg, err := Load(writeConfig(t, "gateway:\n  broker_url: \"tcp://localhost:1883\"\n  state_directory: \"/var/lib/ori-gateway/state\"\n  device_ids: [\"dev-01\"]\n"+tc.line+"provider:\n  name: echo\n  timeout_ms: 10000\n"))
		if err != nil {
			t.Fatalf("%q: %v", tc.line, err)
		}
		if cfg.Gateway.HeartbeatIntervalS != tc.want {
			t.Fatalf("%q: interval %d, want %d", tc.line, cfg.Gateway.HeartbeatIntervalS, tc.want)
		}
	}
}

func TestLoadInvalidProviderTimeout(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
  timeout_ms: -1
`)

	_, err := Load(path)
	if err == nil {
		t.Fatal("expected validation error")
	}
	if !strings.Contains(err.Error(), "timeout_ms") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestSIMDisabledNoModemRequired(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
sim:
  enabled: false
  modem_path: ""
`)

	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
}

func TestFleetDisabledNoCloudURL(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
fleet:
  enabled: false
  cloud_url: ""
`)

	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
}

func TestSIMEnabledRequiresModemPath(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
sim:
  enabled: true
  modem_path: ""
`)

	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for enabled SIM without modem_path")
	}
	if !strings.Contains(err.Error(), "modem_path") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestFleetEnabledRequiresCloudURL(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
fleet:
  enabled: true
  cloud_url: ""
`)

	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for enabled fleet without cloud_url")
	}
	if !strings.Contains(err.Error(), "cloud_url") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestUnknownTopLevelKeyIgnored(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
future_feature:
  enabled: true
`)

	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
}

func TestLoadExampleShape(t *testing.T) {
	path := filepath.Join("..", "..", "gateway.yaml.example")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Gateway.BrokerURL == "" {
		t.Fatal("expected broker_url from example config")
	}
	if cfg.Provider.Name != ProviderEcho {
		t.Fatalf("unexpected example provider: %q", cfg.Provider.Name)
	}
}

func TestReportingConfigDefaultsDisabled(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
reporting:
  weekly_report:
    enabled: false
  tier_c_enrichment:
    enabled: false
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Reporting.WeeklyReport.Enabled {
		t.Fatal("expected weekly report disabled")
	}
	if cfg.Reporting.TierCEnrichment.Enabled {
		t.Fatal("expected tier C enrichment disabled")
	}
	if cfg.Reporting.Provider != "" {
		t.Fatalf("expected no reporting provider requirement when disabled, got %q", cfg.Reporting.Provider)
	}
}

func TestWeeklyReportRequiresProviderConfigWhenEnabled(t *testing.T) {
	base := `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
reporting:
  weekly_report:
    enabled: true
    day: monday
    time: "08:00"
    timezone: Africa/Lagos
`
	path := writeConfig(t, base)
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected enabled weekly report to require provider")
	}
	if !strings.Contains(err.Error(), "reporting.provider") {
		t.Fatalf("unexpected error: %v", err)
	}

	path = writeConfig(t, base+`  provider: gemini
  gemini:
    api_key_env: GEMINI_API_KEY
`)
	_, err = Load(path)
	if err == nil {
		t.Fatal("expected enabled weekly report to require model")
	}
	if !strings.Contains(err.Error(), "model") {
		t.Fatalf("unexpected error: %v", err)
	}

	path = writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
reporting:
  provider: gemini
  gemini:
    api_key_env: GEMINI_API_KEY
    model: gemini-2.5-flash
  weekly_report:
    enabled: true
    day: monday
    time: "08:00"
    timezone: Africa/Lagos
    device_id: dev-01
    sensor_ids: [current-main]
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Reporting.Provider != ReportingProviderGemini {
		t.Fatalf("unexpected reporting provider: %q", cfg.Reporting.Provider)
	}
}

func TestTierCEnrichmentRequiresProviderConfigWhenEnabled(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
reporting:
  provider: gemini
  gemini:
    model: gemini-2.5-flash
  tier_c_enrichment:
    enabled: true
`)

	_, err := Load(path)
	if err == nil {
		t.Fatal("expected enabled tier C enrichment to require api_key_env")
	}
	if !strings.Contains(err.Error(), "api_key_env") {
		t.Fatalf("unexpected error: %v", err)
	}

	path = writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
reporting:
  provider: gemini
  gemini:
    api_key_env: GEMINI_API_KEY
    model: gemini-2.5-flash
  tier_c_enrichment:
    enabled: true
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Reporting.TierCEnrichment.Enabled {
		t.Fatal("expected tier C enrichment enabled")
	}
}

func TestReportingProviderDoesNotAffectReasoningProvider(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
reporting:
  provider: gemini
  gemini:
    api_key_env: GEMINI_API_KEY
    model: gemini-2.5-flash
  weekly_report:
    enabled: true
    day: monday
    time: "08:00"
    timezone: Africa/Lagos
    device_id: dev-01
    sensor_ids: [current-main]
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Provider.Name != ProviderEcho {
		t.Fatalf("reasoning provider changed: %q", cfg.Provider.Name)
	}
	if cfg.Reporting.Provider != ReportingProviderGemini {
		t.Fatalf("reporting provider not loaded: %q", cfg.Reporting.Provider)
	}
}

func TestWeeklyReportRequiresReportScope(t *testing.T) {
	base := `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
reporting:
  provider: gemini
  gemini:
    api_key_env: GEMINI_API_KEY
    model: gemini-2.5-flash
  weekly_report:
    enabled: true
    day: monday
    time: "08:00"
    timezone: Africa/Lagos
`

	cases := []struct {
		name    string
		content string
		want    string
	}{
		{name: "missing device", content: base + `    sensor_ids: [current-main]
`, want: "device_id"},
		{name: "invalid device", content: base + `    device_id: dev/01
    sensor_ids: [current-main]
`, want: "device_id"},
		{name: "missing sensors", content: base + `    device_id: dev-01
`, want: "sensor_ids"},
		{name: "blank sensor", content: base + `    device_id: dev-01
    sensor_ids: [""]
`, want: "sensor_ids"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfig(t, tc.content)
			_, err := Load(path)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestWeeklyReportRejectsInvalidSchedule(t *testing.T) {
	cases := []struct {
		name    string
		field   string
		content string
	}{
		{
			name:  "missing day",
			field: "day",
			content: `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
reporting:
  provider: gemini
  gemini:
    api_key_env: GEMINI_API_KEY
    model: gemini-2.5-flash
  weekly_report:
    enabled: true
    time: "08:00"
    timezone: Africa/Lagos
`,
		},
		{
			name:  "invalid time",
			field: "time",
			content: `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
reporting:
  provider: gemini
  gemini:
    api_key_env: GEMINI_API_KEY
    model: gemini-2.5-flash
  weekly_report:
    enabled: true
    day: monday
    time: "8am"
    timezone: Africa/Lagos
`,
		},
		{
			name:  "invalid timezone",
			field: "timezone",
			content: `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
reporting:
  provider: gemini
  gemini:
    api_key_env: GEMINI_API_KEY
    model: gemini-2.5-flash
  weekly_report:
    enabled: true
    day: monday
    time: "08:00"
    timezone: Not/AZone
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfig(t, tc.content)
			_, err := Load(path)
			if err == nil {
				t.Fatal("expected schedule validation error")
			}
			if !strings.Contains(err.Error(), tc.field) {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestReportingRejectsUnknownProviderEvenWhenDisabled(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
reporting:
  provider: bogus
  weekly_report:
    enabled: false
  tier_c_enrichment:
    enabled: false
`)

	_, err := Load(path)
	if err == nil {
		t.Fatal("expected unknown reporting provider to fail")
	}
	if !strings.Contains(err.Error(), "reporting.provider") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestCloudLLMProviderRequiresProviderConfigWhenSelected(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: cloud_llm
  cloud_llm:
    vendor: claude
    model: claude-sonnet-4-5
`)

	_, err := Load(path)
	if err == nil {
		t.Fatal("expected cloud_llm provider to require api_key_env")
	}
	if !strings.Contains(err.Error(), "provider.cloud_llm.api_key_env") {
		t.Fatalf("unexpected error: %v", err)
	}

	path = writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: cloud_llm
  cloud_llm:
    vendor: claude
    api_key_env: ANTHROPIC_API_KEY
    model: claude-sonnet-4-5
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Provider.Name != ProviderCloudLLM {
		t.Fatalf("unexpected reasoning provider: %q", cfg.Provider.Name)
	}
	if cfg.Provider.CloudLLM.Vendor != CloudVendorClaude {
		t.Fatalf("unexpected cloud vendor: %q", cfg.Provider.CloudLLM.Vendor)
	}
}

func TestCloudLLMProviderSupportsSwappableVendors(t *testing.T) {
	vendors := []string{
		CloudVendorClaude,
		CloudVendorOpenAI,
		CloudVendorGemini,
		CloudVendorDeepSeek,
	}

	for _, vendor := range vendors {
		t.Run(vendor, func(t *testing.T) {
			path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: cloud_llm
  cloud_llm:
    vendor: `+vendor+`
    api_key_env: CLOUD_LLM_API_KEY
    model: default-model
`)
			cfg, err := Load(path)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Provider.CloudLLM.Vendor != vendor {
				t.Fatalf("unexpected vendor: %q", cfg.Provider.CloudLLM.Vendor)
			}
		})
	}
}

func TestCloudLLMOpenAICompatibleRequiresBaseURL(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: cloud_llm
  cloud_llm:
    vendor: openai_compatible
    api_key_env: CLOUD_LLM_API_KEY
    model: default-model
`)

	_, err := Load(path)
	if err == nil {
		t.Fatal("expected openai_compatible vendor to require base_url")
	}
	if !strings.Contains(err.Error(), "base_url") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestCloudLLMRejectsUnknownVendor(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: cloud_llm
  cloud_llm:
    vendor: bogus
    api_key_env: CLOUD_LLM_API_KEY
    model: default-model
`)

	_, err := Load(path)
	if err == nil {
		t.Fatal("expected unknown cloud_llm vendor to fail")
	}
	if !strings.Contains(err.Error(), "vendor") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestCloudLLMAPIKeyEnvMustBeEnvVarName(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: cloud_llm
  cloud_llm:
    vendor: claude
    api_key_env: "not a valid env var name"
    model: claude-sonnet-4-5
`)

	_, err := Load(path)
	if err == nil {
		t.Fatal("expected invalid cloud api_key_env to fail")
	}
	if !strings.Contains(err.Error(), "provider.cloud_llm.api_key_env") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestReportingAPIKeyEnvMustBeEnvVarName(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
reporting:
  provider: gemini
  gemini:
    api_key_env: "not a valid env var name"
    model: gemini-2.5-flash
  tier_c_enrichment:
    enabled: true
`)

	_, err := Load(path)
	if err == nil {
		t.Fatal("expected invalid api_key_env to fail")
	}
	if !strings.Contains(err.Error(), "api_key_env") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestGatewayDeviceIDsRequired(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
provider:
  name: echo
`)

	_, err := Load(path)
	if err == nil {
		t.Fatal("expected gateway.device_ids validation error")
	}
	if !strings.Contains(err.Error(), "gateway.device_ids") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestGatewayDeviceIDsRejectMQTTAndAuthDelimiters(t *testing.T) {
	cases := []string{"dev/01", "dev+01", "dev#01", "dev|01", " dev-01"}
	for _, deviceID := range cases {
		t.Run(deviceID, func(t *testing.T) {
			path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["`+deviceID+`"]
provider:
  name: echo
`)

			_, err := Load(path)
			if err == nil {
				t.Fatal("expected gateway.device_ids validation error")
			}
			if !strings.Contains(err.Error(), "gateway.device_ids") {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestCloudLLMProviderIgnoresReportingConfig(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: cloud_llm
  timeout_ms: 5000
  cloud_llm:
    vendor: claude
    api_key_env: ANTHROPIC_API_KEY
    model: claude-sonnet-4-5
    base_url: "https://api.anthropic.com/v1/messages"
reporting:
  provider: gemini
  gemini:
    api_key_env: GEMINI_API_KEY
    model: gemini-2.5-flash
  weekly_report:
    enabled: true
    day: monday
    time: "08:00"
    timezone: Africa/Lagos
    device_id: dev-01
    sensor_ids: [current-main]
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Provider.Name != ProviderCloudLLM || cfg.Provider.CloudLLM.Vendor != CloudVendorClaude || cfg.Provider.CloudLLM.APIKeyEnv != "ANTHROPIC_API_KEY" {
		t.Fatalf("unexpected cloud provider config: %#v", cfg.Provider)
	}
	if cfg.Reporting.Provider != ReportingProviderGemini || cfg.Reporting.Gemini.APIKeyEnv != "GEMINI_API_KEY" {
		t.Fatalf("unexpected reporting config: %#v", cfg.Reporting)
	}
}

func TestWebhookBridgeDefaultsDisabled(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.WebhookBridge.Enabled {
		t.Fatal("webhook bridge should default disabled")
	}
	if cfg.WebhookBridge.ListenAddr != DefaultWebhookBridgeListenAddr {
		t.Fatalf("listen addr = %q", cfg.WebhookBridge.ListenAddr)
	}
	if cfg.WebhookBridge.Path != DefaultWebhookBridgePath {
		t.Fatalf("path = %q", cfg.WebhookBridge.Path)
	}
}

func TestWebhookBridgeLoadsWhenEnabled(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
webhook_bridge:
  enabled: true
  listen_addr: "127.0.0.1:8090"
  path: "/webhooks/sms/africastalking"
  target_url: "http://127.0.0.1:8080/webhooks/sms/africastalking"
  runtime_token_env: "ORI_SMS_WEBHOOK_TOKEN"
  hmac_secret_env: "ORI_SMS_WEBHOOK_HMAC_SECRET"
  request_timeout_ms: 3000
  max_body_bytes: 65536
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.WebhookBridge.Enabled {
		t.Fatal("expected webhook bridge enabled")
	}
	if cfg.WebhookBridge.TargetURL == "" || cfg.WebhookBridge.RuntimeTokenEnv == "" || cfg.WebhookBridge.HMACSecretEnv == "" {
		t.Fatalf("unexpected bridge config: %#v", cfg.WebhookBridge)
	}
	b := cfg.WebhookBridge
	if b.SenderPerMinute != DefaultWebhookBridgeSenderPerMinute || b.SenderBurst != DefaultWebhookBridgeSenderBurst ||
		b.GlobalPerMinute != DefaultWebhookBridgeGlobalPerMinute || b.GlobalBurst != DefaultWebhookBridgeGlobalBurst ||
		b.MaxSenders != DefaultWebhookBridgeMaxSenders {
		t.Fatalf("rate limit defaults not applied: %#v", b)
	}
}

// TestWebhookBridgeSecretEnvKeysTakeTheirDefaults loads a bridge whose secret
// variable keys are absent or blank: each resolves to the gateway-config/v2
// default name, and a written name is kept.
func TestWebhookBridgeSecretEnvKeysTakeTheirDefaults(t *testing.T) {
	const bridge = `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
webhook_bridge:
  enabled: true
  target_url: "http://127.0.0.1:8080/webhooks/sms/africastalking"
`
	cases := []struct {
		name, keys, token, hmac string
	}{
		{"absent", "", DefaultWebhookBridgeRuntimeTokenEnv, DefaultWebhookBridgeHMACSecretEnv},
		{"blank", "  runtime_token_env: \" \"\n  hmac_secret_env: \"\"\n", DefaultWebhookBridgeRuntimeTokenEnv, DefaultWebhookBridgeHMACSecretEnv},
		{"written", "  runtime_token_env: \"SITE_TOKEN\"\n  hmac_secret_env: \" SITE_HMAC \"\n", "SITE_TOKEN", "SITE_HMAC"},
		{"one written", "  hmac_secret_env: \"SITE_HMAC\"\n", DefaultWebhookBridgeRuntimeTokenEnv, "SITE_HMAC"},
		{"null and tab", "  runtime_token_env:\n  hmac_secret_env: \"\\t\\n\"\n", DefaultWebhookBridgeRuntimeTokenEnv, DefaultWebhookBridgeHMACSecretEnv},
		{"disabled", "  enabled: false\n", DefaultWebhookBridgeRuntimeTokenEnv, DefaultWebhookBridgeHMACSecretEnv},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			content := bridge + tc.keys
			if tc.name == "disabled" {
				// A disabled bridge without either key still loads.
				content = strings.Replace(bridge, "  enabled: true\n", tc.keys, 1)
			}
			cfg, err := Load(writeConfig(t, content))
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.WebhookBridge; got.RuntimeTokenEnv != tc.token || got.HMACSecretEnv != tc.hmac {
				t.Fatalf("runtime_token_env %q, hmac_secret_env %q; want %q, %q", got.RuntimeTokenEnv, got.HMACSecretEnv, tc.token, tc.hmac)
			}
		})
	}
}

func TestWebhookBridgeRejectsInvalidConfig(t *testing.T) {
	base := `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
webhook_bridge:
  enabled: true
  listen_addr: "127.0.0.1:8090"
  path: "/webhooks/sms/africastalking"
  target_url: "http://127.0.0.1:8080/webhooks/sms/africastalking"
  runtime_token_env: "ORI_SMS_WEBHOOK_TOKEN"
  hmac_secret_env: "ORI_SMS_WEBHOOK_HMAC_SECRET"
  request_timeout_ms: 3000
  max_body_bytes: 65536
`
	cases := []struct {
		name    string
		content string
		field   string
	}{
		{
			name: "missing target url",
			content: strings.Replace(base, `  target_url: "http://127.0.0.1:8080/webhooks/sms/africastalking"
`, `  target_url: ""
`, 1),
			field: "target_url",
		},
		{
			name: "bad path",
			content: strings.Replace(base, `  path: "/webhooks/sms/africastalking"
`, `  path: "webhooks/sms/africastalking"
`, 1),
			field: "path",
		},
		{
			name: "literal secret env",
			content: strings.Replace(base, `  hmac_secret_env: "ORI_SMS_WEBHOOK_HMAC_SECRET"
`, `  hmac_secret_env: "bad secret"
`, 1),
			field: "hmac_secret_env",
		},
		{
			name: "env name with equals rejected",
			content: strings.Replace(base, `  runtime_token_env: "ORI_SMS_WEBHOOK_TOKEN"
`, `  runtime_token_env: "ORI_SMS_WEBHOOK_TOKEN=value"
`, 1),
			field: "runtime_token_env",
		},
		{
			name: "non loopback requires source cidrs",
			content: strings.Replace(base, `  listen_addr: "127.0.0.1:8090"
`, `  listen_addr: "0.0.0.0:8090"
`, 1),
			field: "provider_source_cidrs",
		},
		{
			name: "catch all cidr rejected",
			content: base + `  provider_source_cidrs:
    - "0.0.0.0/0"
`,
			field: "catch-all",
		},
		{
			name: "too broad ipv4 cidr rejected",
			content: base + `  provider_source_cidrs:
    - "0.0.0.0/1"
`,
			field: "too broad",
		},
		{
			name:    "sender rate tighter than the runtime's rejected",
			content: base + "  sender_per_minute: 9\n",
			field:   "sender_per_minute",
		},
		{
			name:    "sender burst tighter than the runtime's rejected",
			content: base + "  sender_burst: 4\n",
			field:   "sender_burst",
		},
		{
			name:    "global ceiling below the sender rate rejected",
			content: base + "  sender_per_minute: 30\n  global_per_minute: 20\n",
			field:   "global_per_minute",
		},
		{
			name:    "global burst below the sender burst rejected",
			content: base + "  sender_burst: 10\n  global_burst: 5\n",
			field:   "global_burst",
		},
		{
			name:    "no tracked senders rejected",
			content: base + "  max_senders: 0\n",
			field:   "max_senders",
		},
		{
			name:    "unbounded tracked senders rejected",
			content: base + "  max_senders: 65537\n",
			field:   "max_senders",
		},
		{
			name: "oversized max body rejected",
			content: strings.Replace(base, `  max_body_bytes: 65536
`, `  max_body_bytes: 1048577
`, 1),
			field: "max_body_bytes",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfig(t, tc.content)
			_, err := Load(path)
			if err == nil {
				t.Fatal("expected validation error")
			}
			if !strings.Contains(err.Error(), tc.field) {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestWebhookBridgeNonLoopbackAcceptsProviderCIDR(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
webhook_bridge:
  enabled: true
  listen_addr: "0.0.0.0:8090"
  path: "/webhooks/sms/africastalking"
  target_url: "http://127.0.0.1:8080/webhooks/sms/africastalking"
  provider_source_cidrs:
    - "127.0.0.1/32"
  runtime_token_env: "ORI_SMS_WEBHOOK_TOKEN"
  hmac_secret_env: "ORI_SMS_WEBHOOK_HMAC_SECRET"
`)
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
}

func TestGatewayAuthPreviousSecretAndEncryptionLoad(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  device_ids: ["dev-01"]
  state_directory: "/var/lib/ori-gateway/state"
  auth:
    enabled: true
    shared_secret_env: "GATEWAY_SECRET_CURRENT"
    previous_shared_secret_env: "GATEWAY_SECRET_PREVIOUS"
  encryption:
    enabled: true
provider:
  name: echo
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Gateway.Auth.Enabled || cfg.Gateway.Auth.SharedSecretEnv != "GATEWAY_SECRET_CURRENT" {
		t.Fatalf("unexpected auth config: %#v", cfg.Gateway.Auth)
	}
	if cfg.Gateway.Auth.PreviousSharedSecretEnv != "GATEWAY_SECRET_PREVIOUS" {
		t.Fatalf("unexpected previous secret env: %#v", cfg.Gateway.Auth)
	}
	if !cfg.Gateway.Encryption.Enabled {
		t.Fatal("expected gateway encryption enabled")
	}
}

func TestGatewayEncryptionRequiresAuth(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
  encryption:
    enabled: true
provider:
  name: echo
`)

	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "gateway.encryption.enabled requires gateway.auth.enabled") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestGatewayPreviousSecretEnvRejectsWhitespace(t *testing.T) {
	path := writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
  auth:
    enabled: true
    previous_shared_secret_env: "BAD SECRET"
provider:
  name: echo
`)

	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "gateway.auth.previous_shared_secret_env") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestDeviceIDsMustBeInTheEvidenceRoutingDomain: while evidence is enabled,
// every gateway.device_ids entry is held to the evidence routing domain, 1 to
// 128 Unicode scalar values with no control character (Cc), no White_Space
// character, "/", "+" or "#", whatever carriage it or any other device
// declares (gateway-config/v2). With evidence disabled a device is held to
// gateway.device_ids' own rule alone: no MQTT separator, wildcard or auth
// delimiter.
func TestDeviceIDsMustBeInTheEvidenceRoutingDomain(t *testing.T) {
	for _, tc := range []struct {
		name  string
		id    string // a YAML double-quoted scalar body
		valid bool
	}{
		{"ascii", "dev-01", true},
		{"128 multibyte scalar values", strings.Repeat("é", 128), true},
		{"non-Latin", "設備-01", true},
		{"129 scalar values", strings.Repeat("é", 129), false},
		{"129 ascii", strings.Repeat("a", 129), false},
		{"inner space", "dev 01", false},
		{"inner tab", `dev\t01`, false},
		{"no-break space", `dev 01`, false},
		{"ideographic space", `dev　01`, false},
		{"line separator", `dev 01`, false},
		{"next line", `dev\u008501`, false},
		{"slash", "site/dev", false},
		{"plus", "dev+1", false},
		{"hash", "dev#1", false},
		{"NUL", "dev\\x0001", false},
		{"information separator", "dev\\x1c01", false},
		{"DEL", "dev\\x7f01", false},
		{"C1 control", "dev\\x9f01", false},
		{"zero-width space, not White_Space", "dev\\u200b01", true},
	} {
		for _, mode := range []string{"disabled", "legacy", "subject declares", "other declares"} {
			t.Run(fmt.Sprintf("%s/%s", tc.name, mode), func(t *testing.T) {
				enabled := mode != "disabled"
				carriage := ""
				switch mode {
				case "subject declares":
					// A raw line or paragraph separator ends a block key's line
					// in YAML; its escape decodes to the same identifier.
					key := strings.NewReplacer("\u2028", `\L`, "\u2029", `\P`).Replace(tc.id)
					carriage = fmt.Sprintf("  device_carriage:\n    \"%s\": gateway-evidence-carriage/v1\n", key)
				case "other declares":
					carriage = "  device_carriage:\n    dev-00: gateway-evidence-carriage/v1\n"
				}
				path := writeConfig(t, fmt.Sprintf(`
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-00", "%s"]
provider:
  name: echo
evidence:
  enabled: %v
  queue_directory: /var/lib/ori/evidence-out
  return_queue_directory: /var/lib/ori/evidence-return
  endpoint_env: ORI_EVIDENCE_ENDPOINT
  client_id_env: ORI_EVIDENCE_CLIENT_ID
  secret_env: ORI_EVIDENCE_INGEST_SECRET
%s`, tc.id, enabled, carriage))
				cfg, err := Load(path)
				mqtt := strings.ContainsAny(tc.id, "/+#")
				refused := mqtt || (enabled && !tc.valid)
				if !refused {
					if err != nil {
						t.Fatalf("refused: %v", err)
					}
					if len(cfg.Gateway.DeviceIDs) != 2 {
						t.Fatalf("device_ids = %q", cfg.Gateway.DeviceIDs)
					}
					return
				}
				if err == nil || !strings.Contains(err.Error(), "gateway.device_ids") {
					t.Fatalf("accepted or unclear: %v", err)
				}
			})
		}
	}
}

// TestGatewayStateDirectoryRules requires a state directory whenever the
// gateway signs, holds it to an absolute path, and keeps it apart from the
// evidence queue directories.
func TestGatewayStateDirectoryRules(t *testing.T) {
	base := `
gateway:
  broker_url: "tcp://localhost:1883"
  device_ids: ["dev-01"]
  STATE
  auth:
    enabled: true
provider:
  name: echo
`
	evidence := `
evidence:
  enabled: true
  queue_directory: "/var/lib/ori-gateway/evidence-outbound"
  return_queue_directory: "/var/lib/ori-gateway/evidence-returned"
  max_items: 10
  max_bytes: 8388608
  retry_interval_s: 60
  endpoint_env: "EVIDENCE_ENDPOINT"
  client_id_env: "EVIDENCE_CLIENT"
  secret_env: "EVIDENCE_SECRET"
`
	for _, c := range []struct {
		name, state, extra, wantErr string
	}{
		{"required when signing", "", "", "gateway.state_directory is required when gateway.auth.enabled is true"},
		{"absolute", `state_directory: "state"`, "", "must be an absolute path"},
		{"the outbound queue itself", `state_directory: "/var/lib/ori-gateway/evidence-outbound"`, evidence, "separate from the evidence queue"},
		{"inside the return queue", `state_directory: "/var/lib/ori-gateway/evidence-returned/state"`, evidence, "separate from the evidence queue"},
		{"containing a queue", `state_directory: "/var/lib/ori-gateway"`, evidence, "separate from the evidence queue"},
		{"its own directory", `state_directory: "/var/lib/ori-gateway/state"`, evidence, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			content := strings.Replace(base, "STATE", c.state, 1) + c.extra
			cfg, err := Load(writeConfig(t, content))
			if c.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				if cfg.Gateway.StateDirectory != "/var/lib/ori-gateway/state" {
					t.Fatalf("state directory = %q", cfg.Gateway.StateDirectory)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("Load = %v, want %q", err, c.wantErr)
			}
		})
	}
}

// TestWebhookBridgeForwardTarget: plain http reaches only a loopback host,
// read strictly; https reaches any host, under gateway.webhook_forward; a
// target carrying userinfo is refused under either scheme. Each refusal names
// the key.
func TestWebhookBridgeForwardTarget(t *testing.T) {
	config := func(target string) string {
		return `
gateway:
  broker_url: "tcp://localhost:1883"
  state_directory: "/var/lib/ori-gateway/state"
  device_ids: ["dev-01"]
provider:
  name: echo
webhook_bridge:
  enabled: true
  target_url: "` + target + `"
`
	}
	for _, tc := range []struct {
		target string
		ok     bool
	}{
		{"http://127.0.0.1:8080/webhooks/sms", true},
		{"http://127.9.9.9:8080/webhooks/sms", true},
		{"http://localhost:8080/webhooks/sms", true},
		{"http://LOCALHOST:8080/webhooks/sms", true},
		{"http://[::1]:8080/webhooks/sms", true},
		{"https://127.0.0.1:8443/webhooks/sms", true},
		{"https://runtime-b.site.lan:8443/webhooks/sms", true},
		{"https://192.168.1.20/webhooks/sms", true},
		{"http://192.168.1.20:8080/webhooks/sms", false},
		{"http://runtime-b.site.lan:8080/webhooks/sms", false},
		{"http://localhost.:8080/webhooks/sms", false},
		{"http://127.1:8080/webhooks/sms", false},
		{"http://0x7f.0.0.1:8080/webhooks/sms", false},
		{"http://2130706433:8080/webhooks/sms", false},
		{"http://[::ffff:127.0.0.1]:8080/webhooks/sms", false},
		{"http://[::2]:8080/webhooks/sms", false},
		{"http://localhost.evil.example:8080/webhooks/sms", false},
		{"http://127.0.0.1.evil.example:8080/webhooks/sms", false},
		{"http://user@127.0.0.1:8080/webhooks/sms", false},
		{"https://user:pass@runtime-b.site.lan/webhooks/sms", false},
		{"http://127.0.0.1:8080@evil.example/webhooks/sms", false},
	} {
		t.Run(tc.target, func(t *testing.T) {
			_, err := Load(writeConfig(t, config(tc.target)))
			switch {
			case tc.ok && err != nil:
				t.Fatalf("refused: %v", err)
			case !tc.ok && err == nil:
				t.Fatal("accepted")
			case !tc.ok && !strings.Contains(err.Error(), "webhook_bridge.target_url"):
				t.Fatalf("the refusal does not name the key: %v", err)
			}
		})
	}
}
