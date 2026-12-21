// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// Load rules of gateway-config/v3 Removed sections.
const (
	RuleSIMRemoved             = "sim_removed"
	RuleFleetRemoved           = "fleet_removed"
	RuleWeeklyReportRemoved    = "weekly_report_removed"
	RuleTierCEnrichmentRemoved = "tier_c_enrichment_removed"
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
// a weekly_report key in reporting or in cloud_hop, or a tier_c_enrichment
// key in reporting, whatever its value,
// false, null and an empty mapping included, and whatever cloud_hop.enabled
// is (gateway-config/v3 Removed sections).
func checkRemovedSections(doc *yaml.Node) error {
	root := documentRoot(doc)
	for _, removed := range []struct {
		path []string
		rule string
	}{
		{[]string{"sim"}, RuleSIMRemoved},
		{[]string{"fleet"}, RuleFleetRemoved},
		{[]string{"reporting", "weekly_report"}, RuleWeeklyReportRemoved},
		{[]string{"cloud_hop", "weekly_report"}, RuleWeeklyReportRemoved},
		{[]string{"reporting", "tier_c_enrichment"}, RuleTierCEnrichmentRemoved},
	} {
		node := root
		for _, key := range removed.path {
			node = mappingValue(node, key)
		}
		if node != nil {
			return &RemovedSectionError{Rule: removed.rule, Section: strings.Join(removed.path, ".")}
		}
	}
	return nil
}
