// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package mqttauth

import (
	"math"

	"github.com/ori-platform/ori-gateway/internal/broker"
	"github.com/ori-platform/ori-gateway/internal/contracts"
)

// hmacFamilies are the families the gateway receives under the runtime–gateway
// HMAC, each from the device its topic names. broker.IngressRates bounds each
// per device.
var hmacFamilies = []string{
	contracts.FamilyRuntimeHeartbeat,
	contracts.FamilyReasoningRequest,
	contracts.FamilyEnrichmentRequest,
	contracts.FamilyExportResponse,
	contracts.FamilyEvidenceInboundAck,
	contracts.FamilyRuntimeAppNotice,
	contracts.FamilyLanProposal,
	contracts.FamilyLanDisclosureResponse,
}

// firmwareHMACFamilies are the hmacFamilies a mapped firmware device's topics
// carry: its evidence topics the gateway receives.
var firmwareHMACFamilies = []string{contracts.FamilyEvidenceInboundAck}

// keysWithin is the most keys the families' envelopes from one device can
// bring within holdMS at the gateway's own ingress rates: each family's burst
// and what its rate admits over that time.
func keysWithin(families []string, holdMS int64) int {
	n := 0
	for _, family := range families {
		rate := broker.IngressRates[family]
		n += rate.Burst + int(math.Ceil(rate.PerSecond*float64(holdMS)/1000))
	}
	return n
}

// holdMS is the longest a key is held from its receipt: until its envelope is
// stale, at most twice the skew past receipt for an envelope signed at the
// future bound, and at least the replay TTL.
func holdMS(skew, ttl int64) int64 {
	return max(2*skew+1, ttl)
}

// keyBound is the keys the verifier holds for one runtime device: every key
// that device's envelopes, and those of each firmware device mapped to it,
// can bring within their retention (gateway-api/v3 What the floor costs). A
// device at its bound evicts only its own keys.
func (v *Verifier) keyBound(owner string) int {
	if v.maxKeys > 0 {
		return v.maxKeys
	}
	hold := holdMS(v.maxSkew.Milliseconds(), v.replayTTL.Milliseconds())
	return keysWithin(hmacFamilies, hold) + v.creds.firmwareOf(owner)*keysWithin(firmwareHMACFamilies, hold)
}
