// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// judgeCloudHopDocument applies, to a document as written, the rules the
// corpus judges and in Load's order: the removed weekly-report cloud key,
// then cloud_hop rules 1 to 5.
func judgeCloudHopDocument(t *testing.T, document string) (CloudHopConfig, error) {
	t.Helper()
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(document), &doc); err != nil {
		t.Fatal(err)
	}
	if err := checkWeeklyReportCloudRemoved(&doc); err != nil {
		return CloudHopConfig{}, err
	}
	return readCloudHop(&doc)
}

// TestCloudHopConfigVectors judges every gateway-cloud-hop/v1 config case. A
// document is written as JSON, which is YAML, so every value keeps the type
// the corpus gives it. The corpus judges the cloud_hop rules and the removed
// key alone, never another section's, so each case runs through the same
// functions Load calls for them.
func TestCloudHopConfigVectors(t *testing.T) {
	raw, err := specvectors.Read("gateway-cloud-hop/vectors/gateway-cloud-hop-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Config []struct {
			Name     string          `json:"name"`
			Document json.RawMessage `json:"document"`
			Valid    bool            `json:"valid"`
			Rule     string          `json:"rule"`
			Enabled  *bool           `json:"enabled"`
			Kinds    []string        `json:"kinds"`
		} `json:"config"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&corpus); err != nil {
		t.Fatal(err)
	}
	if len(corpus.Config) == 0 {
		t.Fatal("the corpus has no config cases")
	}
	rules := map[string]bool{}
	for _, tc := range corpus.Config {
		t.Run(tc.Name, func(t *testing.T) {
			cfg, err := judgeCloudHopDocument(t, string(tc.Document))
			var refusal *CloudHopRuleError
			switch {
			case tc.Valid && err != nil:
				t.Fatalf("refused, the corpus accepts it: %v", err)
			case !tc.Valid && err == nil:
				t.Fatalf("accepted, the corpus refuses it under %s", tc.Rule)
			case !tc.Valid && !errors.As(err, &refusal):
				t.Fatalf("refused outside the cloud_hop rules: %v", err)
			case !tc.Valid && refusal.Rule != tc.Rule:
				t.Fatalf("refused under %s, want %s", refusal.Rule, tc.Rule)
			case !tc.Valid:
				rules[tc.Rule] = true
				if strings.Contains(err.Error(), "ORI_") {
					t.Fatalf("the refusal names a variable: %v", err)
				}
				return
			}
			if tc.Enabled == nil || cfg.Enabled != *tc.Enabled {
				t.Fatalf("enabled %t, corpus %v", cfg.Enabled, tc.Enabled)
			}
			var kinds []string
			for _, k := range []struct {
				on   bool
				name string
			}{
				{cfg.SiteHealth, "site_health"}, {cfg.WeeklyReport, "weekly_report"},
				{cfg.TierCDecisions, "tier_c_decisions"}, {cfg.NodeState, "node_state"},
			} {
				if k.on {
					kinds = append(kinds, k.name)
				}
			}
			if !slices.Equal(kinds, tc.Kinds) && !(len(kinds) == 0 && len(tc.Kinds) == 0) {
				t.Fatalf("kinds %v, corpus %v", kinds, tc.Kinds)
			}
		})
	}
	for _, rule := range []string{
		CloudHopRuleTypeMismatch, CloudHopRuleIncomplete, CloudHopRuleEnvNameMalformed,
		CloudHopRuleNoKindEnabled, CloudHopRuleSecretEnvShared, RuleWeeklyReportCloudRemoved,
	} {
		if !rules[rule] {
			t.Errorf("no corpus case exercises %s", rule)
		}
	}
}

// TestWeeklyReportCloudIsRefusedBeforeEveryOtherLoadRule loads, through Load,
// a document that sets the removed key and breaks the gateway section's own
// rules: the removed key is the refusal. A repeated key still precedes it.
func TestWeeklyReportCloudIsRefusedBeforeEveryOtherLoadRule(t *testing.T) {
	_, err := Load(writeConfig(t, `
gateway:
  broker_url: "mqtt://user:pass@broker.example:1883"
  unknown_key: true
reporting:
  weekly_report:
    delivery:
      cloud: null
`))
	var refusal *CloudHopRuleError
	if !errors.As(err, &refusal) || refusal.Rule != RuleWeeklyReportCloudRemoved {
		t.Fatalf("Load = %v, want %s", err, RuleWeeklyReportCloudRemoved)
	}
	if strings.Contains(err.Error(), "pass") {
		t.Fatalf("the refusal repeats the broker URL: %v", err)
	}
	_, err = Load(writeConfig(t, `
gateway:
  broker_url: "tcp://localhost:1883"
reporting:
  weekly_report:
    delivery:
      cloud: {}
fleet: {}
fleet: {}
`))
	if err == nil || errors.As(err, &refusal) || !strings.Contains(err.Error(), "parse config") {
		t.Fatalf("Load = %v, want a parse failure for the repeated key", err)
	}
}

// TestCloudHopLoadsThroughLoad: an enabled section in a complete
// configuration reaches Config, and a disabled one leaves every kind off.
func TestCloudHopLoadsThroughLoad(t *testing.T) {
	base := `
gateway:
  broker_url: "tcp://localhost:1883"
  device_ids: ["site-a-edge-01"]
  state_directory: /var/lib/ori-gateway/state
provider:
  name: echo
`
	cfg, err := Load(writeConfig(t, base+`
cloud_hop:
  enabled: true
  endpoint_env: ORI_CLOUD_HOP_ENDPOINT
  client_id_env: ORI_CLOUD_HOP_CLIENT_ID
  secret_env: ORI_CLOUD_HOP_SECRET
  weekly_report: false
`))
	if err != nil {
		t.Fatal(err)
	}
	want := CloudHopConfig{
		Enabled: true, EndpointEnv: "ORI_CLOUD_HOP_ENDPOINT", ClientIDEnv: "ORI_CLOUD_HOP_CLIENT_ID",
		SecretEnv: "ORI_CLOUD_HOP_SECRET", SiteHealth: true, TierCDecisions: true, NodeState: true,
		OtherSecretEnvs: []string{DefaultGatewayAuthSecretEnv},
	}
	if !reflect.DeepEqual(cfg.CloudHop, want) {
		t.Fatalf("cloud_hop = %+v, want %+v", cfg.CloudHop, want)
	}
	if !slices.Contains(cfg.SecretKeys, SecretKey{Key: "cloud_hop.secret_env", Env: "ORI_CLOUD_HOP_SECRET"}) {
		t.Fatalf("secret keys %v lack cloud_hop.secret_env", cfg.SecretKeys)
	}
	cfg, err = Load(writeConfig(t, base+`
cloud_hop:
  enabled: false
  secret_env: ORI_CLOUD_HOP_SECRET
`))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg.CloudHop, CloudHopConfig{}) {
		t.Fatalf("a disabled hop = %+v, want every key off", cfg.CloudHop)
	}
	// Disabled, its secret name still counts for the broker password's
	// separation (gateway-config/v3 Broker connection rule 8).
	if !slices.Contains(cfg.SecretKeys, SecretKey{Key: "cloud_hop.secret_env", Env: "ORI_CLOUD_HOP_SECRET"}) {
		t.Fatalf("secret keys %v lack the disabled hop's secret_env", cfg.SecretKeys)
	}
	// Rule 5's other names are carried as rule 5 reads them: a key holding
	// no string names nothing, whether or not its section is enabled.
	cfg, err = Load(writeConfig(t, base+`
evidence:
  enabled: false
  secret_env: 613
alert_delivery:
  enabled: false
  secret_env: ORI_ALERT_SECRET
cloud_hop:
  enabled: true
  endpoint_env: ORI_CLOUD_HOP_ENDPOINT
  client_id_env: ORI_CLOUD_HOP_CLIENT_ID
  secret_env: ORI_CLOUD_HOP_SECRET
`))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{DefaultGatewayAuthSecretEnv, "ORI_ALERT_SECRET"}; !reflect.DeepEqual(cfg.CloudHop.OtherSecretEnvs, want) {
		t.Fatalf("rule 5's other names %v, want %v", cfg.CloudHop.OtherSecretEnvs, want)
	}
}
