// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

// Load rules of gateway-config/v2 alert_delivery, in their order.
const (
	AlertRuleTypeMismatch           = "type_mismatch"
	AlertRuleQueueRequired          = "queue_directory_required"
	AlertRuleQueueAbsolute          = "queue_directory_absolute"
	AlertRuleQueueSeparate          = "queue_directory_separate"
	AlertRuleMaxRecordsRange        = "max_records_per_device_range"
	AlertRuleForwardingIncomplete   = "forwarding_incomplete"
	AlertRuleEnvNameMalformed       = "env_name_malformed"
	AlertRuleSecretEnvShared        = "secret_env_shared"
	DefaultAlertMaxRecordsPerDevice = 4096
	maxAlertRecordsPerDevice        = 65536
)

// AlertDeliveryConfig is gateway-config/v2 alert_delivery: the gateway's
// custody of runtime alert-delivery records (alert-delivery/v1 Carriage and
// custody). Disabled, nothing else in it is read or validated.
type AlertDeliveryConfig struct {
	Enabled bool `yaml:"-"`
	// QueueDirectory is the queue directory with surrounding White_Space
	// removed.
	QueueDirectory      string `yaml:"-"`
	MaxRecordsPerDevice int    `yaml:"-"`
	// EndpointEnv, ClientIDEnv and SecretEnv are the forwarding keys'
	// variable names, as written: all three, or none.
	EndpointEnv string `yaml:"-"`
	ClientIDEnv string `yaml:"-"`
	SecretEnv   string `yaml:"-"`
}

// Forwarding reports whether forwarding to a report receiver is configured.
func (c AlertDeliveryConfig) Forwarding() bool { return c.SecretEnv != "" }

// AlertDeliveryRuleError refuses a configuration under one alert_delivery
// load rule. It names the rule and the key, never a value.
type AlertDeliveryRuleError struct {
	Rule   string
	Detail string
}

func (e *AlertDeliveryRuleError) Error() string {
	return fmt.Sprintf("alert_delivery: %s: %s", e.Rule, e.Detail)
}

func alertRefusal(rule, detail string) error {
	return &AlertDeliveryRuleError{Rule: rule, Detail: detail}
}

// alertDeliveryNodes is the section as written: each key's node, or nil when
// the key is absent.
type alertDeliveryNodes struct {
	present                                                                  bool
	section                                                                  *yaml.Node
	enabled, queueDirectory, maxRecords, endpointEnv, clientIDEnv, secretEnv *yaml.Node
}

func readAlertDeliveryNodes(doc *yaml.Node) alertDeliveryNodes {
	section := resolveAlias(mappingValue(documentRoot(doc), "alert_delivery"))
	if section == nil {
		return alertDeliveryNodes{}
	}
	key := func(name string) *yaml.Node { return resolveAlias(mappingValue(section, name)) }
	return alertDeliveryNodes{
		present: true, section: section,
		enabled: key("enabled"), queueDirectory: key("queue_directory"), maxRecords: key("max_records_per_device"),
		endpointEnv: key("endpoint_env"), clientIDEnv: key("client_id_env"), secretEnv: key("secret_env"),
	}
}

// scalarOf reports whether node is a scalar of tag, as the document itself
// types it: a value is never coerced, and an explicit null is no value of any
// type.
func scalarOf(node *yaml.Node, tag string) bool {
	return node != nil && node.Kind == yaml.ScalarNode && node.ShortTag() == tag
}

// yamlCoreInteger is YAML 1.2's core-schema integer forms.
var yamlCoreInteger = regexp.MustCompile(`^(?:[-+]?[0-9]+|0o[0-7]+|0x[0-9a-fA-F]+)$`)

// integerOf reports whether the document gives node the integer type. The
// decoder tags a plain integer too wide for 64 bits !!float, or !!str in hex;
// written plain in an integer form with no tag of its own, it is still an
// integer. A quoted or tagged value keeps its own type.
func integerOf(node *yaml.Node) bool {
	if scalarOf(node, "!!int") {
		return true
	}
	return node != nil && node.Kind == yaml.ScalarNode && node.Style == 0 && yamlCoreInteger.MatchString(node.Value)
}

// readAlertDelivery applies rule 1, type_mismatch, to the section as written,
// and returns its values: enabled is judged whenever the section is present,
// every other key only while enabled is true. A section that is not a mapping
// has no enabled of any type.
func readAlertDelivery(n alertDeliveryNodes) (AlertDeliveryConfig, error) {
	cfg := AlertDeliveryConfig{MaxRecordsPerDevice: DefaultAlertMaxRecordsPerDevice}
	if !n.present {
		return cfg, nil
	}
	if n.section.Kind != yaml.MappingNode {
		return cfg, alertRefusal(AlertRuleTypeMismatch, "alert_delivery must be a mapping")
	}
	if n.enabled != nil {
		if !scalarOf(n.enabled, "!!bool") {
			return cfg, alertRefusal(AlertRuleTypeMismatch, "alert_delivery.enabled must be a boolean")
		}
		enabled, err := strconv.ParseBool(n.enabled.Value)
		if err != nil {
			// YAML 1.1 spellings such as "yes" carry the bool tag only under
			// another schema; yaml.v3 tags them as strings.
			return cfg, alertRefusal(AlertRuleTypeMismatch, "alert_delivery.enabled must be a boolean")
		}
		cfg.Enabled = enabled
	}
	if !cfg.Enabled {
		return cfg, nil
	}
	for _, s := range []struct {
		node *yaml.Node
		key  string
		out  *string
	}{
		{n.queueDirectory, "queue_directory", &cfg.QueueDirectory},
		{n.endpointEnv, "endpoint_env", &cfg.EndpointEnv},
		{n.clientIDEnv, "client_id_env", &cfg.ClientIDEnv},
		{n.secretEnv, "secret_env", &cfg.SecretEnv},
	} {
		if s.node == nil {
			continue
		}
		if !scalarOf(s.node, "!!str") {
			return cfg, alertRefusal(AlertRuleTypeMismatch, "alert_delivery."+s.key+" must be a string")
		}
		*s.out = s.node.Value
	}
	if n.maxRecords != nil {
		if !integerOf(n.maxRecords) {
			return cfg, alertRefusal(AlertRuleTypeMismatch, "alert_delivery.max_records_per_device must be an integer")
		}
		// Parsed as 32-bit: every value beyond it is above the rule's
		// maximum, so it is out of range either way, and int holds the rest.
		value, err := strconv.ParseInt(n.maxRecords.Value, 0, 32)
		switch {
		case err != nil && errors.Is(err, strconv.ErrRange):
			// An integer beyond any int32, however wide, is out of range, not
			// mistyped.
			cfg.MaxRecordsPerDevice = 0
		case err != nil:
			return cfg, alertRefusal(AlertRuleTypeMismatch, "alert_delivery.max_records_per_device must be an integer")
		case value < 1 || value > maxAlertRecordsPerDevice:
			// Rule 5 judges it; 0 stands for every value outside the range.
			cfg.MaxRecordsPerDevice = 0
		default:
			cfg.MaxRecordsPerDevice = int(value)
		}
	}
	return cfg, nil
}

// validateAlertDelivery applies rules 2 to 8 to an enabled section, in order,
// against the rest of the configuration as loaded.
func validateAlertDelivery(c *AlertDeliveryConfig, cfg Config) error {
	if !c.Enabled {
		return nil
	}
	// strings.TrimSpace removes exactly the White_Space characters.
	c.QueueDirectory = strings.TrimSpace(c.QueueDirectory)
	if c.QueueDirectory == "" {
		return alertRefusal(AlertRuleQueueRequired, "alert_delivery.queue_directory is required")
	}
	if !strings.HasPrefix(c.QueueDirectory, "/") {
		return alertRefusal(AlertRuleQueueAbsolute, "alert_delivery.queue_directory must be an absolute path")
	}
	queue := filepath.Clean(c.QueueDirectory)
	others := []string{}
	if cfg.Gateway.StateDirectory != "" {
		others = append(others, cfg.Gateway.StateDirectory)
	}
	if cfg.Evidence.Enabled {
		others = append(others, cfg.Evidence.QueueDirectory, cfg.Evidence.ReturnQueueDirectory)
	}
	for _, other := range others {
		if other != "" && pathsOverlap(queue, filepath.Clean(other)) {
			return alertRefusal(AlertRuleQueueSeparate, "alert_delivery.queue_directory must be separate from the state directory and the evidence queue directories")
		}
	}
	if c.MaxRecordsPerDevice < 1 {
		return alertRefusal(AlertRuleMaxRecordsRange, "alert_delivery.max_records_per_device must be from 1 to 65536")
	}
	names := []string{c.EndpointEnv, c.ClientIDEnv, c.SecretEnv}
	given := 0
	for _, name := range names {
		if name != "" {
			given++
		}
	}
	if given != 0 && given != len(names) {
		return alertRefusal(AlertRuleForwardingIncomplete, "alert_delivery.endpoint_env, client_id_env and secret_env are given together or not at all")
	}
	if given == 0 {
		return nil
	}
	for _, name := range names {
		if strings.IndexFunc(name, unicode.IsSpace) >= 0 || strings.Contains(name, "=") {
			return alertRefusal(AlertRuleEnvNameMalformed, "alert_delivery's forwarding keys must each be an environment variable name")
		}
	}
	// The credentials' names as written: one whose value is not a string
	// names nothing (gateway-config/v3 alert_delivery rule 8).
	for _, other := range append([]string{c.EndpointEnv, c.ClientIDEnv}, cfg.AlertDeliveryCredentialEnvs()...) {
		if other != "" && other == c.SecretEnv {
			return alertRefusal(AlertRuleSecretEnvShared, "alert_delivery.secret_env must name a variable of its own")
		}
	}
	return nil
}
