// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package operatorsocket

import (
	"errors"
	"testing"
)

// An incident key's artifact_type is exactly gateway-operator-socket/v2's
// domain, the closed outbound carriage vocabulary: each of its four types is
// read, and any other, an authority artifact type included, is refused as
// invalid arguments rather than looked up as an unknown incident.
func TestAKeysArtifactTypeIsTheClosedOutboundVocabulary(t *testing.T) {
	key := func(kind string) error {
		_, err := parseKey([]byte(`{"device_id":"site-a-edge-01","anchor_epoch_id":"","artifact_type":"` + kind + `","refusal_status":409,"reason":"conflict"}`))
		return err
	}
	for _, kind := range []string{"anchor_registration", "firmware_anchor_registration", "delivery_envelope", "checkpoint"} {
		if err := key(kind); err != nil {
			t.Fatalf("%s refused: %v", kind, err)
		}
	}
	for _, kind := range []string{"delivery_receipt", "evidence_disposition", "epoch_confirmation", "custody_acknowledgement", "commissioning_authorization", "Checkpoint", ""} {
		if err := key(kind); !errors.Is(err, errArguments) {
			t.Fatalf("%q = %v, want invalid arguments", kind, err)
		}
	}
}
