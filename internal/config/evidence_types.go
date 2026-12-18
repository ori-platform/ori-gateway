// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"strconv"

	"gopkg.in/yaml.v3"
)

// EvidenceRuleTypeMismatch is gateway-config/v3's refusal of an evidence
// courier key given as a value of another type.
const EvidenceRuleTypeMismatch = "type_mismatch"

// EvidenceRuleError is a refusal under the evidence section's type rule. It
// names the key, never its value.
type EvidenceRuleError struct {
	Rule   string
	Detail string
}

func (e *EvidenceRuleError) Error() string {
	return fmt.Sprintf("evidence: %s: %s", e.Rule, e.Detail)
}

func evidenceTypeMismatch(detail string) error {
	return &EvidenceRuleError{Rule: EvidenceRuleTypeMismatch, Detail: detail}
}

// evidenceCourierStrings and evidenceCourierIntegers are the courier keys the
// loader consumes, besides enabled, by the type their rows give.
var (
	evidenceCourierStrings  = []string{"queue_directory", "return_queue_directory", "endpoint_env", "client_id_env", "secret_env", "authority_ca_file"}
	evidenceCourierIntegers = []string{"max_items", "max_bytes", "retry_interval_s"}
)

// checkEvidenceTypes applies the evidence section's type rule to the document
// as written, before decoding could coerce a value (gateway-config/v3): with
// the section present, enabled is judged; while it is true, each courier key
// is of the type its row gives. No value is coerced, and an explicit null is
// no value of any type. It reports whether the courier is enabled.
func checkEvidenceTypes(doc *yaml.Node) (bool, error) {
	section := resolveAlias(mappingValue(documentRoot(doc), "evidence"))
	if section == nil || scalarOf(section, "!!null") {
		return false, nil
	}
	if section.Kind != yaml.MappingNode {
		return false, evidenceTypeMismatch("evidence must be a mapping")
	}
	enabled := false
	if node := resolveAlias(mappingValue(section, "enabled")); node != nil {
		parsed, err := strconv.ParseBool(node.Value)
		if !scalarOf(node, "!!bool") || err != nil {
			return false, evidenceTypeMismatch("evidence.enabled must be a boolean")
		}
		enabled = parsed
	}
	if !enabled {
		return false, nil
	}
	for _, key := range evidenceCourierStrings {
		if node := resolveAlias(mappingValue(section, key)); node != nil && !scalarOf(node, "!!str") {
			return true, evidenceTypeMismatch("evidence." + key + " must be a string")
		}
	}
	for _, key := range evidenceCourierIntegers {
		if node := resolveAlias(mappingValue(section, key)); node != nil && !integerOf(node) {
			return true, evidenceTypeMismatch("evidence." + key + " must be an integer")
		}
	}
	if node := resolveAlias(mappingValue(section, "firmware_devices")); node != nil && !stringMapOf(node) {
		return true, fmt.Errorf("evidence.firmware_devices must be a map from firmware device IDs to runtime device IDs, each a string")
	}
	return true, nil
}

// stringMapOf reports whether the document gives node a mapping whose keys
// and values are all strings, as written: an explicit null is no map.
func stringMapOf(node *yaml.Node) bool {
	if node.Kind != yaml.MappingNode {
		return false
	}
	for _, entry := range node.Content {
		if !scalarOf(resolveAlias(entry), "!!str") {
			return false
		}
	}
	return true
}

// withDisabledEvidence returns the tree to decode for a document whose
// evidence courier is disabled: a parse of data in which the evidence section
// holds enabled alone, so the decoder judges none of a disabled courier's
// keys. The tree every load rule reads is never changed.
func withDisabledEvidence(data []byte) (*yaml.Node, error) {
	var view yaml.Node
	if err := yaml.Unmarshal(data, &view); err != nil {
		return nil, err
	}
	root := documentRoot(&view)
	section := resolveAlias(mappingValue(root, "evidence"))
	if root == nil || root.Kind != yaml.MappingNode || section == nil || section.Kind != yaml.MappingNode {
		return &view, nil
	}
	pruned := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	if enabled := mappingValue(section, "enabled"); enabled != nil {
		pruned.Content = []*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!str", Value: "enabled"}, enabled}
	}
	// A key written in the root wins over any merge, so the pruned section
	// replaces a direct key in place, or is added ahead of a merged one.
	for i := 0; i+1 < len(root.Content); i += 2 {
		if k := resolveAlias(root.Content[i]); k.Kind == yaml.ScalarNode && k.ShortTag() != "!!merge" && k.Value == "evidence" {
			root.Content[i+1] = pruned
			return &view, nil
		}
	}
	root.Content = append([]*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!str", Value: "evidence"}, pruned}, root.Content...)
	return &view, nil
}
