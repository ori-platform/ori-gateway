// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

// Load rules of gateway-config/v3 Removed sections.
const (
	RuleSIMRemoved   = "sim_removed"
	RuleFleetRemoved = "fleet_removed"
)

// RemovedSectionError refuses a configuration that carries a section
// gateway-config/v3 removed. It names the rule and the section, never a value.
type RemovedSectionError struct {
	Rule    string
	Section string
}

func (e *RemovedSectionError) Error() string {
	return fmt.Sprintf("%s: the %s section is removed; delete it", e.Rule, e.Section)
}

// checkRemovedSections refuses a document with a top-level sim or fleet key,
// whatever its value, false, null and an empty mapping included
// (gateway-config/v3 Removed sections).
func checkRemovedSections(doc *yaml.Node) error {
	root := documentRoot(doc)
	for _, removed := range []struct{ section, rule string }{
		{"sim", RuleSIMRemoved},
		{"fleet", RuleFleetRemoved},
	} {
		if mappingValue(root, removed.section) != nil {
			return &RemovedSectionError{Rule: removed.rule, Section: removed.section}
		}
	}
	return nil
}
