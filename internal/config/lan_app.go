// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/ori-platform/ori-gateway/internal/posture"
)

// Load rules of gateway-config/v3 lan_app, in their order.
const (
	LanAppRuleTypeMismatch    = "type_mismatch"
	LanAppRuleIncomplete      = "lan_app_incomplete"
	LanAppRuleUnknownDevice   = "unknown_device"
	LanAppRuleNotAbsolute     = "not_absolute"
	LanAppRuleMalformedKey    = "malformed_key"
	LanAppRuleInadmissibleKey = "inadmissible_key"
	LanAppRuleDuplicateKey    = "duplicate_key"
)

// LanAppAnchor is an installed signing anchor of lan-app-api/v1: the
// signing_key_id a document must carry and the Ed25519 key it verifies under.
type LanAppAnchor struct {
	KeyID     string
	PublicKey posture.Key
}

// LanAppConfig is gateway-config/v3 lan_app: the gateway's identity, server
// key and listener for the LAN application surface. Disabled, nothing else in
// it is read or validated, and the gateway opens no socket for it.
type LanAppConfig struct {
	Enabled         bool
	ListenAddr      string
	SiteID          string
	GatewayID       string
	DeviceID        string
	CertificateFile string
	PrivateKeyFile  string
	// PairingGrantKey and TimeAssertionKey are the two anchors, each nil
	// when absent.
	PairingGrantKey  *LanAppAnchor
	TimeAssertionKey *LanAppAnchor
}

// LanAppRuleError refuses a configuration under one lan_app load rule. It
// names the rule and the key, never a value.
type LanAppRuleError struct {
	Rule   string
	Detail string
}

func (e *LanAppRuleError) Error() string {
	return fmt.Sprintf("lan_app: %s: %s", e.Rule, e.Detail)
}

func lanAppRefusal(rule, detail string) error {
	return &LanAppRuleError{Rule: rule, Detail: detail}
}

// lanAppNodes is the section as written: each key's node, or nil when the key
// is absent.
type lanAppNodes struct {
	present bool
	section *yaml.Node
	enabled *yaml.Node
	strings map[string]*yaml.Node
	anchors map[string]*yaml.Node
}

// lanAppStringKeys are the string keys rule 1 types and rule 2 requires, in
// the contract's order.
var lanAppStringKeys = []string{"listen_addr", "site_id", "gateway_id", "device_id", "certificate_file", "private_key_file"}

// lanAppAnchorKeys are the two anchor keys, in the contract's order.
var lanAppAnchorKeys = []string{"pairing_grant_key", "time_assertion_key"}

func readLanAppNodes(doc *yaml.Node) lanAppNodes {
	section := resolveAlias(mappingValue(documentRoot(doc), "lan_app"))
	// A lan_app that is null is absent.
	if section == nil || (section.Kind == yaml.ScalarNode && section.ShortTag() == "!!null") {
		return lanAppNodes{}
	}
	n := lanAppNodes{present: true, section: section, strings: map[string]*yaml.Node{}, anchors: map[string]*yaml.Node{}}
	if section.Kind != yaml.MappingNode {
		return n
	}
	n.enabled = resolveAlias(mappingValue(section, "enabled"))
	for _, key := range lanAppStringKeys {
		n.strings[key] = resolveAlias(mappingValue(section, key))
	}
	for _, key := range lanAppAnchorKeys {
		// An explicit null is kept: it is not absent under rule 5.
		n.anchors[key] = resolveAlias(mappingValue(section, key))
	}
	return n
}

// readLanApp applies rule 1, type_mismatch, to the section as written, and
// returns its string values: enabled is judged whenever the section is
// present, every other key only while enabled is true.
func readLanApp(n lanAppNodes) (LanAppConfig, map[string]*yaml.Node, error) {
	var cfg LanAppConfig
	if !n.present {
		return cfg, nil, nil
	}
	if n.section.Kind != yaml.MappingNode {
		return cfg, nil, lanAppRefusal(LanAppRuleTypeMismatch, "lan_app must be a mapping")
	}
	if n.enabled != nil {
		if !scalarOf(n.enabled, "!!bool") {
			return cfg, nil, lanAppRefusal(LanAppRuleTypeMismatch, "lan_app.enabled must be a boolean")
		}
		enabled, err := strconv.ParseBool(n.enabled.Value)
		if err != nil {
			return cfg, nil, lanAppRefusal(LanAppRuleTypeMismatch, "lan_app.enabled must be a boolean")
		}
		cfg.Enabled = enabled
	}
	if !cfg.Enabled {
		return cfg, nil, nil
	}
	out := map[string]*string{
		"listen_addr": &cfg.ListenAddr, "site_id": &cfg.SiteID, "gateway_id": &cfg.GatewayID,
		"device_id": &cfg.DeviceID, "certificate_file": &cfg.CertificateFile, "private_key_file": &cfg.PrivateKeyFile,
	}
	for _, key := range lanAppStringKeys {
		node := n.strings[key]
		if node == nil {
			continue
		}
		if !scalarOf(node, "!!str") {
			return cfg, nil, lanAppRefusal(LanAppRuleTypeMismatch, "lan_app."+key+" must be a string")
		}
		*out[key] = node.Value
	}
	return cfg, n.anchors, nil
}

// validateLanApp applies rules 2 to 7 to an enabled section, in order,
// against the rest of the configuration as loaded. Nothing is trimmed: an
// identifier compares byte for byte with the documents it binds.
func validateLanApp(c *LanAppConfig, anchors map[string]*yaml.Node, cfg Config) error {
	if !c.Enabled {
		return nil
	}
	values := map[string]string{
		"listen_addr": c.ListenAddr, "site_id": c.SiteID, "gateway_id": c.GatewayID,
		"device_id": c.DeviceID, "certificate_file": c.CertificateFile, "private_key_file": c.PrivateKeyFile,
	}
	for _, key := range lanAppStringKeys {
		if values[key] == "" {
			return lanAppRefusal(LanAppRuleIncomplete, "lan_app."+key+" is required")
		}
	}
	if !slices.Contains(cfg.Gateway.DeviceIDs, c.DeviceID) {
		return lanAppRefusal(LanAppRuleUnknownDevice, "lan_app.device_id must be one of gateway.device_ids")
	}
	for _, key := range []string{"certificate_file", "private_key_file"} {
		if !strings.HasPrefix(values[key], "/") {
			return lanAppRefusal(LanAppRuleNotAbsolute, "lan_app."+key+" must be an absolute path")
		}
	}
	// Rule 5 over both anchors, then rule 6 over both: a malformed anchor is
	// refused as malformed even when the other is only inadmissible.
	parsed := map[string]*LanAppAnchor{}
	inadmissible := ""
	for _, key := range lanAppAnchorKeys {
		node := anchors[key]
		if node == nil {
			continue
		}
		anchor, rule := parseLanAppAnchor(node)
		switch rule {
		case LanAppRuleMalformedKey:
			return lanAppRefusal(LanAppRuleMalformedKey, "lan_app."+key+" must be exactly key_id and an ed25519: public_key")
		case LanAppRuleInadmissibleKey:
			if inadmissible == "" {
				inadmissible = key
			}
		}
		parsed[key] = anchor
	}
	if inadmissible != "" {
		return lanAppRefusal(LanAppRuleInadmissibleKey, "lan_app."+inadmissible+".public_key fails ed25519-key-admission/v1")
	}
	c.PairingGrantKey = parsed["pairing_grant_key"]
	c.TimeAssertionKey = parsed["time_assertion_key"]
	if c.PairingGrantKey != nil && c.TimeAssertionKey != nil &&
		c.PairingGrantKey.PublicKey.Recognised() == c.TimeAssertionKey.PublicKey.Recognised() {
		return lanAppRefusal(LanAppRuleDuplicateKey, "lan_app's two anchors must be different keys")
	}
	for _, key := range lanAppAnchorKeys {
		anchor := parsed[key]
		if anchor == nil {
			continue
		}
		for _, pinned := range cfg.Posture.RuntimeKeys {
			if pinned.Recognised() == anchor.PublicKey.Recognised() {
				return lanAppRefusal(LanAppRuleDuplicateKey, "lan_app."+key+" must differ from every posture.runtime_keys value")
			}
		}
	}
	return nil
}

// parseLanAppAnchor reads one anchor as written: a mapping of exactly key_id,
// a nonempty string, and public_key, ed25519: and canonical padded Base64 of
// 32 bytes. It returns the rule the anchor breaks, or none.
func parseLanAppAnchor(node *yaml.Node) (*LanAppAnchor, string) {
	if node.Kind != yaml.MappingNode || len(node.Content) != 4 {
		return nil, LanAppRuleMalformedKey
	}
	keyID := resolveAlias(mappingValue(node, "key_id"))
	publicKey := resolveAlias(mappingValue(node, "public_key"))
	if !scalarOf(keyID, "!!str") || keyID.Value == "" || !scalarOf(publicKey, "!!str") {
		return nil, LanAppRuleMalformedKey
	}
	key, rule := posture.ParsePin(publicKey.Value)
	switch rule {
	case posture.RuleMalformedKey:
		return nil, LanAppRuleMalformedKey
	case posture.RuleInadmissibleKey:
		return nil, LanAppRuleInadmissibleKey
	}
	return &LanAppAnchor{KeyID: keyID.Value, PublicKey: key}, ""
}
