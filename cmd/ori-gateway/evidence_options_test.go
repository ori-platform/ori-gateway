// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/evidence/courier"
	"github.com/ori-platform/ori-gateway/internal/evidence/faults"
)

// TestTheEvidenceStoresAreOpenedWithTheirConfiguration holds the gateway's
// wiring of the evidence stores to its configuration: the outbound queue
// enforces the configured stopped-custody bounds, and the return queue stages
// an evidence disposition for a device that declares
// gateway-evidence-carriage/v1 and none for one that does not.
func TestTheEvidenceStoresAreOpenedWithTheirConfiguration(t *testing.T) {
	const epoch = "sha256:7f1b65b8b24f69807441d80c8901207cf22657a9630b12901418a99efbd36f0a"
	dir := t.TempDir()
	var cfg config.Config
	cfg.Gateway.DeviceIDs = []string{"dev-a", "dev-b"}
	cfg.Evidence = config.EvidenceConfig{
		QueueDirectory: filepath.Join(dir, "outbound"), ReturnQueueDirectory: filepath.Join(dir, "return"),
		MaxItems: 100, MaxBytes: 1 << 26,
		StoppedMaxItems: 7, StoppedMaxBytes: 1 << 20, StoppedDeviceMaxItems: 1, StoppedDeviceMaxBytes: 1 << 19,
		DeviceCarriage: map[string]string{"dev-a": config.CarriageEvidenceCarriageV1},
	}
	recorder := faults.NewRecorder()

	opts := outboundQueueOptions(cfg, recorder, time.Now)
	if opts.StoppedMaxItems != 7 || opts.StoppedMaxBytes != 1<<20 || opts.StoppedDeviceMaxItems != 1 || opts.StoppedDeviceMaxBytes != 1<<19 {
		t.Fatalf("outbound stopped bounds = %+v", opts)
	}
	q, err := courier.OpenDurableQueue(opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.ApplyStop(courier.Stop{DeviceID: "dev-a", Scope: courier.StopScopeEpoch, AnchorEpochID: epoch}); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Enqueue(courier.ArtifactCheckpoint, checkpointFor("dev-a", 1)); err != nil {
		t.Fatal(err)
	}
	// The configured per-device bound of one stopped item refuses the second;
	// the default would admit it.
	if _, err := q.Enqueue(courier.ArtifactCheckpoint, checkpointFor("dev-a", 2)); !errors.Is(err, courier.ErrStoppedCustodyFull) {
		t.Fatalf("a second stopped admission under a one-item bound = %v", err)
	}

	sink, err := courier.OpenDurableAuthoritySink(returnQueueOptions(cfg, recorder, time.Now))
	if err != nil {
		t.Fatal(err)
	}
	disposition := func(device string) []byte {
		return fmt.Appendf(nil, `{"anchor_epoch_id":%q,"decided_at_ms":1787000003000,"device_id":%q,"key_id":"ed25519:authority","scope":"epoch","signature":"ed25519:authority","v":1}`, epoch, device)
	}
	ctx := context.Background()
	if err := sink.Store(ctx, courier.AuthorityArtifact{Type: courier.AuthorityEvidenceDisposition, DeviceID: "dev-a", Payload: disposition("dev-a")}); err != nil {
		t.Fatalf("a disposition for a gateway-evidence-carriage/v1 device = %v", err)
	}
	if err := sink.Store(ctx, courier.AuthorityArtifact{Type: courier.AuthorityEvidenceDisposition, DeviceID: "dev-b", Payload: disposition("dev-b")}); err == nil {
		t.Fatal("a disposition for a gateway-api/v1 device was staged")
	}
	if sink.Len() != 1 {
		t.Fatalf("staged %d, want 1", sink.Len())
	}
}
