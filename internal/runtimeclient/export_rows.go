// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package runtimeclient

import "github.com/ori-platform/ori-gateway/internal/contracts"

// What an action_log row records, under gateway-api/v2's What a row records.
const (
	RecordKindDispatch          = "dispatch"
	RecordKindContributor       = "contributor"
	RecordKindContributorLegacy = "contributor_legacy"
)

// Verdicts of the action_log steps of gateway-api/v2's export row checks, in
// the order the checks are made.
const (
	VerdictRecordKindInvalid    = "record_kind_invalid"
	VerdictRecordKeyInvalid     = "record_key_invalid"
	VerdictContributedToInvalid = "contributed_to_invalid"
	VerdictActionTakenMismatch  = "action_taken_mismatch"
	VerdictContributorExecuted  = "contributor_executed"
	VerdictTierInvalid          = "tier_invalid"
)

const (
	actionTakenCoalesced          = "coalesced"
	actionTakenRefusedUnknownTier = "refused_unknown_tier"
	sensorTierRaw                 = "raw"
)

// readSensorTime reads what a sensor_history row's timestamp is, applying
// steps 1 and 2 of the export row checks: producer_time is one of the three
// when present, and an unbucketed raw row that is not_reported carries a
// receipt. A row that fails reads unknown, and so does one with no
// producer_time, which a runtime from before the member sent; it is never
// read as reported.
func readSensorTime(item map[string]any) (basis contracts.ProducerTime, verdict string) {
	value, present := item["producer_time"]
	tier, _ := item["tier"].(string)
	return contracts.CheckReading(value, present, tier == sensorTierRaw, receiptValue(item, "received_at_ms"))
}

// classifyActionRow applies the action_log steps of gateway-api/v2's export
// row checks to item, in order, and reads the row as the contract has a
// consumer read it. A row with no record_kind is from a runtime that predates
// the members: steps 3 to 7 pass it, and it reads contributor_legacy when its
// action_taken is coalesced and dispatch otherwise. A row that fails a check
// is classified by the first that fails, is no act and resolves nothing.
func classifyActionRow(item map[string]any) (entry ActionLogEntry) {
	// A row carries its record_key, once it is a usable string, whatever
	// check the row fails, its record_kind's included: a key two rows of a
	// traversal carry resolves nothing.
	if key, ok := item["record_key"].(string); ok && key != "" {
		entry.RecordKey = key
	}
	rawKind, hasKind := item["record_kind"]
	if hasKind {
		kind, ok := rawKind.(string)
		if !ok || (kind != RecordKindDispatch && kind != RecordKindContributor && kind != RecordKindContributorLegacy) {
			entry.Verdict = VerdictRecordKindInvalid
			return entry
		}
		entry.RecordKind = kind
		if verdict := checkContributorMembers(item, entry); verdict != "" {
			entry.RecordKind = ""
			entry.Verdict = verdict
			return entry
		}
		if entry.RecordKind == RecordKindContributor {
			entry.ContributedTo, _ = item["contributed_to"].(string)
		}
	}

	tier, ok := item["tier"].(string)
	if !ok {
		entry.RecordKind = ""
		entry.ContributedTo = ""
		entry.Verdict = VerdictTierInvalid
		return entry
	}
	actionTaken, _ := item["action_taken"].(string)
	if !hasKind {
		entry.RecordKind = RecordKindDispatch
		if actionTaken == actionTakenCoalesced {
			entry.RecordKind = RecordKindContributorLegacy
		}
	}
	entry.Tier = tier
	if !contracts.IsValidActionTier(tier) {
		// The tier domain: a refusal of an unknown tier that did not run is
		// disregarded, and any other row of another tier ran as Tier A.
		if executed, ok := item["executed"].(bool); ok && !executed && actionTaken == actionTakenRefusedUnknownTier {
			entry.RecordKind = ""
			entry.Disregarded = true
			return entry
		}
		entry.Tier = contracts.ActionTierA
	}
	return entry
}

// checkContributorMembers makes steps 4 to 7 for a row that carries
// record_kind, which entry.RecordKind holds, and returns the verdict of the
// first that fails.
func checkContributorMembers(item map[string]any, entry ActionLogEntry) string {
	// Step 4: record_key is null or a non-empty string, and present.
	key, keyPresent := item["record_key"]
	if !keyPresent {
		return VerdictRecordKeyInvalid
	}
	if key != nil {
		if s, ok := key.(string); !ok || s == "" {
			return VerdictRecordKeyInvalid
		}
	}
	// Step 5: contributed_to names a holder on a contributor and is null on
	// every other kind.
	holder, holderPresent := item["contributed_to"]
	if entry.RecordKind == RecordKindContributor {
		s, ok := holder.(string)
		if !holderPresent || !ok || s == "" || s == entry.RecordKey {
			return VerdictContributedToInvalid
		}
	} else if !holderPresent || holder != nil {
		return VerdictContributedToInvalid
	}
	// Step 6: a contributor, legacy or not, is recorded as coalesced, and a
	// dispatch is not.
	actionTaken, _ := item["action_taken"].(string)
	if (entry.RecordKind == RecordKindDispatch) == (actionTaken == actionTakenCoalesced) {
		return VerdictActionTakenMismatch
	}
	// Step 7: a contributor did not execute. A legacy contributor may have.
	if entry.RecordKind == RecordKindContributor {
		if executed, ok := item["executed"].(bool); !ok || executed {
			return VerdictContributorExecuted
		}
	}
	return ""
}

// ResolveContributors resolves each contributor row of rows, a complete
// traversal of an action_log export, to the row holding its act, as
// gateway-api/v2's Resolving a contributor requires. The result maps the
// index of a contributor to the index of its holder. A contributor is absent
// from it, unresolved, when its contributed_to names no row of the traversal,
// names a row that is not a dispatch (a contributor, a row that failed an
// export row check, or one the consumer disregards), or names a key more than
// one row of the traversal carries. Resolution is a fact about the traversal:
// a holder outside its window or tier filter cannot be seen.
func ResolveContributors(rows []ActionLogEntry) map[int]int {
	carriers := make(map[string][]int, len(rows))
	for i, row := range rows {
		if row.RecordKey != "" {
			carriers[row.RecordKey] = append(carriers[row.RecordKey], i)
		}
	}
	resolved := map[int]int{}
	for i, row := range rows {
		if row.RecordKind != RecordKindContributor {
			continue
		}
		holders := carriers[row.ContributedTo]
		if len(holders) == 1 && rows[holders[0]].IsAct() {
			resolved[i] = holders[0]
		}
	}
	return resolved
}
