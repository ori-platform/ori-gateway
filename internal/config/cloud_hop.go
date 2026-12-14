// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

// Load rules of gateway-config/v3 cloud_hop, in their order, and the refusal
// of the removed reporting.weekly_report.delivery.cloud key.
const (
	CloudHopRuleTypeMismatch     = "type_mismatch"
	CloudHopRuleIncomplete       = "cloud_hop_incomplete"
	CloudHopRuleEnvNameMalformed = "env_name_malformed"
	CloudHopRuleNoKindEnabled    = "no_kind_enabled"
	CloudHopRuleSecretEnvShared  = "secret_env_shared"
	RuleWeeklyReportCloudRemoved = "weekly_report_cloud_removed"
)

// CloudHopConfig is gateway-config/v3 cloud_hop: the gateway's sending of
// site state to ori-cloud under gateway-cloud-hop/v1. Disabled, nothing else
// in it is read or validated, and every kind is off.
type CloudHopConfig struct {
	Enabled bool `yaml:"-"`
	// EndpointEnv, ClientIDEnv and SecretEnv are the variable names, as
	// written.
	EndpointEnv string `yaml:"-"`
	ClientIDEnv string `yaml:"-"`
	SecretEnv   string `yaml:"-"`
	// OtherSecretEnvs are the other credentials' names rule 5 compares
	// secret_env against, as read from the document: a key with no default
	// that is absent, or that holds no string, names nothing and is left
	// out. The start compares the values of these, and of EndpointEnv and
	// ClientIDEnv, with the secret's.
	OtherSecretEnvs []string `yaml:"-"`
	// The kind switches, each true by default while the hop is enabled.
	SiteHealth     bool `yaml:"-"`
	WeeklyReport   bool `yaml:"-"`
	TierCDecisions bool `yaml:"-"`
	NodeState      bool `yaml:"-"`
}

// CloudHopRuleError refuses a configuration under one cloud_hop load rule,
// or the removed weekly-report cloud key. It names the rule and the key,
// never a value.
type CloudHopRuleError struct {
	Rule   string
	Detail string
}

func (e *CloudHopRuleError) Error() string {
	return fmt.Sprintf("cloud_hop: %s: %s", e.Rule, e.Detail)
}

func cloudHopRefusal(rule, detail string) error {
	return &CloudHopRuleError{Rule: rule, Detail: detail}
}

// checkWeeklyReportCloudRemoved refuses a document that sets
// reporting.weekly_report.delivery.cloud, with any value, null included
// (gateway-config/v3 reporting.weekly_report.delivery).
func checkWeeklyReportCloudRemoved(doc *yaml.Node) error {
	node := documentRoot(doc)
	for _, key := range []string{"reporting", "weekly_report", "delivery", "cloud"} {
		node = resolveAlias(mappingValue(node, key))
		if node == nil {
			return nil
		}
	}
	return cloudHopRefusal(RuleWeeklyReportCloudRemoved,
		"reporting.weekly_report.delivery.cloud is removed; the weekly report reaches ori-cloud over cloud_hop")
}

// checkRepeatedKeys refuses a mapping anywhere in the document that writes
// one scalar key twice, as the decoder would, before any load rule judges a
// value. Each node is visited once, so an alias costs nothing more.
func checkRepeatedKeys(doc *yaml.Node) error {
	visited := map[*yaml.Node]bool{}
	var walk func(n *yaml.Node) error
	walk = func(n *yaml.Node) error {
		n = resolveAlias(n)
		if n == nil || visited[n] {
			return nil
		}
		visited[n] = true
		if n.Kind == yaml.MappingNode {
			seen := map[[2]string]bool{}
			for i := 0; i+1 < len(n.Content); i += 2 {
				key := resolveAlias(n.Content[i])
				if key.Kind != yaml.ScalarNode || key.Value == "<<" && key.ShortTag() == "!!merge" {
					continue
				}
				id := [2]string{key.ShortTag(), key.Value}
				if seen[id] {
					return fmt.Errorf("the document repeats a key (line %d)", n.Content[i].Line)
				}
				seen[id] = true
			}
		}
		for _, child := range n.Content {
			if err := walk(child); err != nil {
				return err
			}
		}
		return nil
	}
	return walk(doc)
}

// isNull reports whether node is an explicit YAML null.
func isNull(node *yaml.Node) bool {
	return node != nil && node.Kind == yaml.ScalarNode && node.ShortTag() == "!!null"
}

// cloudHopSection returns the cloud_hop section as written, and nil when it
// is absent or null, which is absent.
func cloudHopSection(doc *yaml.Node) *yaml.Node {
	section := resolveAlias(mappingValue(documentRoot(doc), "cloud_hop"))
	if section == nil || isNull(section) {
		return nil
	}
	return section
}

// cloudHopSecretEnv is cloud_hop.secret_env as written when it holds a
// string, whether or not the hop is enabled, for rule password_env_shared.
func cloudHopSecretEnv(doc *yaml.Node) string {
	value := resolveAlias(mappingValue(cloudHopSection(doc), "secret_env"))
	if !scalarOf(value, "!!str") {
		return ""
	}
	return value.Value
}

// writtenName is the name the secret key at the dotted path holds: its
// string, trimmed, and "" when it holds no string. Absent, it is fallback.
func writtenName(doc *yaml.Node, fallback string, path ...string) string {
	node := documentRoot(doc)
	for _, key := range path {
		node = resolveAlias(mappingValue(node, key))
	}
	switch {
	case node == nil:
		return fallback
	case !scalarOf(node, "!!str"):
		return ""
	case strings.TrimSpace(node.Value) == "":
		// Written empty, the loader reads the key as absent.
		return fallback
	}
	return strings.TrimSpace(node.Value)
}

// readCloudHop applies the cloud_hop load rules 1 to 5 to the document as
// written, in order. Rule 5's other names are read from the document too, each
// as the name in force after defaults; a key that is absent, or holds no
// string, names nothing, and each counts whether or not its section is
// enabled.
func readCloudHop(doc *yaml.Node) (CloudHopConfig, error) {
	var cfg CloudHopConfig
	section := cloudHopSection(doc)
	if section == nil {
		return cfg, nil
	}
	if section.Kind != yaml.MappingNode {
		return cfg, cloudHopRefusal(CloudHopRuleTypeMismatch, "cloud_hop must be a mapping")
	}
	key := func(name string) *yaml.Node { return resolveAlias(mappingValue(section, name)) }
	readBool := func(name string, out *bool) error {
		node := key(name)
		if node == nil {
			return nil
		}
		if !scalarOf(node, "!!bool") {
			return cloudHopRefusal(CloudHopRuleTypeMismatch, "cloud_hop."+name+" must be a boolean")
		}
		value, err := strconv.ParseBool(node.Value)
		if err != nil {
			return cloudHopRefusal(CloudHopRuleTypeMismatch, "cloud_hop."+name+" must be a boolean")
		}
		*out = value
		return nil
	}
	// 1. type_mismatch: enabled whenever the section is present, the others
	// only while it is true.
	if err := readBool("enabled", &cfg.Enabled); err != nil {
		return CloudHopConfig{}, err
	}
	if !cfg.Enabled {
		return CloudHopConfig{}, nil
	}
	cfg.SiteHealth, cfg.WeeklyReport, cfg.TierCDecisions, cfg.NodeState = true, true, true, true
	for _, b := range []struct {
		name string
		out  *bool
	}{
		{"site_health", &cfg.SiteHealth}, {"weekly_report", &cfg.WeeklyReport},
		{"tier_c_decisions", &cfg.TierCDecisions}, {"node_state", &cfg.NodeState},
	} {
		if err := readBool(b.name, b.out); err != nil {
			return CloudHopConfig{}, err
		}
	}
	names := []struct {
		name string
		out  *string
	}{
		{"endpoint_env", &cfg.EndpointEnv}, {"client_id_env", &cfg.ClientIDEnv}, {"secret_env", &cfg.SecretEnv},
	}
	for _, s := range names {
		node := key(s.name)
		if node == nil {
			continue
		}
		if !scalarOf(node, "!!str") {
			return CloudHopConfig{}, cloudHopRefusal(CloudHopRuleTypeMismatch, "cloud_hop."+s.name+" must be a string")
		}
		*s.out = node.Value
	}
	// 2. cloud_hop_incomplete.
	for _, s := range names {
		if *s.out == "" {
			return CloudHopConfig{}, cloudHopRefusal(CloudHopRuleIncomplete, "cloud_hop.endpoint_env, client_id_env and secret_env are required")
		}
	}
	// 3. env_name_malformed: no White_Space character and no "=".
	for _, s := range names {
		if strings.IndexFunc(*s.out, unicode.IsSpace) >= 0 || strings.Contains(*s.out, "=") {
			return CloudHopConfig{}, cloudHopRefusal(CloudHopRuleEnvNameMalformed, "cloud_hop's keys must each be an environment variable name")
		}
	}
	// 4. no_kind_enabled.
	if !cfg.SiteHealth && !cfg.WeeklyReport && !cfg.TierCDecisions && !cfg.NodeState {
		return CloudHopConfig{}, cloudHopRefusal(CloudHopRuleNoKindEnabled, "cloud_hop enables no kind")
	}
	// 5. secret_env_shared, by name only.
	for _, other := range []string{
		writtenName(doc, DefaultGatewayAuthSecretEnv, "gateway", "auth", "shared_secret_env"),
		writtenName(doc, "", "gateway", "auth", "previous_shared_secret_env"),
		writtenName(doc, "", "gateway", "custody", "secret_env"),
		writtenName(doc, "", "evidence", "secret_env"),
		writtenName(doc, "", "alert_delivery", "secret_env"),
	} {
		if other != "" {
			cfg.OtherSecretEnvs = append(cfg.OtherSecretEnvs, other)
		}
	}
	if slices.Contains(append([]string{cfg.EndpointEnv, cfg.ClientIDEnv}, cfg.OtherSecretEnvs...), cfg.SecretEnv) {
		return CloudHopConfig{}, cloudHopRefusal(CloudHopRuleSecretEnvShared, "cloud_hop.secret_env must name a variable of its own")
	}
	return cfg, nil
}
