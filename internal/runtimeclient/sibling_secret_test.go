// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package runtimeclient

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

// TestASiblingsSecretNeverAnswersAnExport: gateway-api/v3 per-device
// credentials, through the client's entry point. An export response for
// edge-1, on edge-1's topic, signed under edge-2's own valid secret, is
// dropped and leaves the exchange waiting; edge-1's own answers it.
func TestASiblingsSecretNeverAnswersAnExport(t *testing.T) {
	now := time.UnixMilli(1787000003000)
	b := newFakeBroker()
	c, err := NewMQTTClient(b, WithRequestIDFunc(func() (string, error) { return "genuine", nil }),
		WithMessageAuth(testCreds(t, "current-secret", ""), func() time.Time { return now }),
		WithExportWait(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	siblings := deviceSecretFor("current-secret", "edge-2")
	pendingAfter := -1
	b.publishHook = func(_ string, payload []byte) {
		var req exportRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			t.Error(err)
			return
		}
		b.respondRaw(req.DeviceID, req.RequestID, signedExportPayload(t, healthItems(req.DeviceID, req.RequestID), siblings, now))
		pendingAfter = pendingCount(c)
		b.respondRaw(req.DeviceID, req.RequestID, signedExportPayload(t, healthItems(req.DeviceID, req.RequestID), "current-secret", now))
	}
	if _, err := c.Health(context.Background(), HealthRequest{DeviceID: "edge-1"}); err != nil {
		t.Fatalf("Health = %v, want completed by edge-1's own response", err)
	}
	if pendingAfter != 1 {
		t.Fatalf("a response under edge-2's secret ended edge-1's exchange: %d pending", pendingAfter)
	}
}
