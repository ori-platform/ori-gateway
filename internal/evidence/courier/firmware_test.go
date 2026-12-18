// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/evidence/faults"
)

const (
	fwRuntime = "site-a-edge-01"
	fwDevice  = "ori-fw-7c9f2b3a"
)

var (
	fwRegLane = LaneKey{Device: fwDevice, Lane: LaneRegistration}
	fwEvLane  = LaneKey{Device: fwDevice, Lane: LaneEvidence}
)

func firmwareRegistration(device string, n int) []byte {
	return fmt.Appendf(nil, `{"v":1,"device_id":%q,"anchor_epoch_id":"sha256:%064x","capability_manifest":{"manifest":{},"manifest_hash":"h","signature":"s"},"commissioning_digest":"sha256:%064x"}`, device, n, n)
}

func openFirmwareQueue(t *testing.T, dir string, maxItems int, maxBytes int64, firmware ...string) (*DurableQueue, error) {
	t.Helper()
	return OpenDurableQueue(QueueOptions{
		Directory: dir, MaxItems: maxItems, MaxBytes: maxBytes,
		Devices: []string{fwRuntime}, ReserveDeviceShares: true,
		VersionedDevices: append([]string{fwRuntime}, firmware...), FirmwareDevices: firmware,
	})
}

// A mapped firmware device's share is the registration reserve alone, taken
// before the runtimes' equal shares (gateway-config/v3, Its share): one
// registration of either type fits; a second, and any evidence entry under
// its identity, is refused queue_full, since evidence admission never takes
// the reserve (evidence-transport/v2, Delivery order).
func TestFirmwareShareIsTheRegistrationReserve(t *testing.T) {
	maxItems, maxBytes := 1+MinDeviceShareItems, firmwareShareBytes+MinDeviceShareBytes
	if _, err := openFirmwareQueue(t, filepath.Join(t.TempDir(), "q"), maxItems-1, maxBytes, fwDevice); err == nil {
		t.Fatal("a runtime share of one item opened beside a firmware reserve")
	}
	if _, err := openFirmwareQueue(t, filepath.Join(t.TempDir(), "q"), maxItems, maxBytes-1, fwDevice); err == nil {
		t.Fatal("a runtime share one byte short opened beside a firmware reserve")
	}
	q, err := openFirmwareQueue(t, filepath.Join(t.TempDir(), "q"), maxItems, maxBytes, fwDevice)
	if err != nil {
		t.Fatal(err)
	}
	var full *QueueFullError
	if _, err := q.Enqueue(ArtifactDeliveryEnvelope, deviceEnvelope(fwDevice, 1)); !errors.As(err, &full) {
		t.Fatalf("an envelope under the firmware identity = %v, want queue_full", err)
	}
	if _, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint(fwDevice, 1)); !errors.As(err, &full) {
		t.Fatalf("a checkpoint under the firmware identity = %v, want queue_full", err)
	}
	queued, err := q.Enqueue(ArtifactFirmwareAnchorRegistration, firmwareRegistration(fwDevice, 1))
	if err != nil {
		t.Fatalf("the firmware registration was refused: %v", err)
	}
	if queued.Type != ArtifactFirmwareAnchorRegistration || q.LenLane(fwRegLane) != 1 || q.LenLane(fwEvLane) != 0 {
		t.Fatalf("queued %s, lanes %d, %d", queued.Type, q.LenLane(fwRegLane), q.LenLane(fwEvLane))
	}
	if _, err := q.Enqueue(ArtifactFirmwareAnchorRegistration, firmwareRegistration(fwDevice, 2)); !errors.As(err, &full) {
		t.Fatalf("a second firmware registration = %v, want queue_full", err)
	}
	// The runtime keeps its own share of two: its registration reserve and one
	// evidence record.
	if _, err := q.Enqueue(ArtifactAnchorRegistration, deviceRegistration(fwRuntime, 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Enqueue(ArtifactDeliveryEnvelope, deviceEnvelope(fwRuntime, 1)); err != nil {
		t.Fatalf("the runtime's evidence record was refused: %v", err)
	}
	// A runtime registration is never a firmware device's: the type is not
	// judged against the topic (courier opacity), but the share still is.
	if _, err := q.Enqueue(ArtifactAnchorRegistration, deviceRegistration(fwDevice, 3)); !errors.As(err, &full) {
		t.Fatalf("a runtime-type registration past the firmware share = %v", err)
	}
}

// RuntimeShare takes every firmware reserve before dividing, as the loader's
// share rule and the queue's open both read it.
func TestRuntimeShareTakesEachFirmwareReserveFirst(t *testing.T) {
	items, bytes := RuntimeShare(10, 10*maxQueueRecordBytes, 2, 3)
	if items != 3 || bytes != 3*maxQueueRecordBytes+maxQueueRecordBytes/2 {
		t.Fatalf("share = %d items, %d bytes", items, bytes)
	}
	if items, bytes := RuntimeShare(2, 1<<30, 1, 3); items >= MinDeviceShareItems || bytes <= 0 {
		t.Fatalf("an over-reserved queue = %d items, %d bytes", items, bytes)
	}
	if items, bytes := RuntimeShare(100, 1<<30, 0, 1); items != 0 || bytes != 0 {
		t.Fatalf("no runtime = %d, %d", items, bytes)
	}
}

// A firmware registration travels its own device's registration lane, under
// its own type, and is reported held there under the firmware device_id with
// that type (gateway-evidence-carriage/v2, Site health). A 200 retires it.
func TestFirmwareRegistrationTravelsItsDevicesRegistrationLane(t *testing.T) {
	q, err := openFirmwareQueue(t, filepath.Join(t.TempDir(), "q"), 100, 1<<26, fwDevice)
	if err != nil {
		t.Fatal(err)
	}
	authority := newLaneAuthority()
	authority.set(fwRegLane, &fakeRefusal{status: http.StatusUnprocessableEntity, reason: "bad_authenticator"})
	if _, err := q.Enqueue(ArtifactFirmwareAnchorRegistration, firmwareRegistration(fwDevice, 1)); err != nil {
		t.Fatal(err)
	}
	worker := laneWorker(t, q, authority, nil, 50*time.Millisecond)
	startWorker(t, worker)
	waitFor(t, "the firmware registration held", func() bool {
		e, ok := laneEntry(worker, fwRegLane)
		return ok && e.State == DeviceHeld && e.Held != nil
	})
	entry, _ := laneEntry(worker, fwRegLane)
	if entry.Held.ArtifactType != ArtifactFirmwareAnchorRegistration || authority.count(fwRegLane) != 1 {
		t.Fatalf("held %q after %d attempts", entry.Held.ArtifactType, authority.count(fwRegLane))
	}
	if _, ok := laneEntry(worker, LaneKey{Device: fwRuntime, Lane: LaneRegistration}); ok {
		t.Fatal("the firmware registration was reported in its managing runtime's lane")
	}

	q2, err := openFirmwareQueue(t, filepath.Join(t.TempDir(), "q"), 100, 1<<26, fwDevice)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q2.Enqueue(ArtifactFirmwareAnchorRegistration, firmwareRegistration(fwDevice, 2)); err != nil {
		t.Fatal(err)
	}
	ok := newLaneAuthority()
	startWorker(t, laneWorker(t, q2, ok, nil, 50*time.Millisecond))
	waitFor(t, "the firmware registration retired", func() bool { return q2.LenLane(fwRegLane) == 0 })
	if ok.count(fwRegLane) != 1 {
		t.Fatalf("attempts = %d", ok.count(fwRegLane))
	}
}

// A firmware device removed from the mapping is a removed device: its
// carriage is refused as an unconfigured device's, and the entry it left is
// kept (gateway-evidence-carriage/v2, Removal).
func TestFirmwareDeviceRemovedFromTheMapIsARemovedDevice(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "q")
	q, err := openFirmwareQueue(t, dir, 100, 1<<26, fwDevice)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q.Enqueue(ArtifactFirmwareAnchorRegistration, firmwareRegistration(fwDevice, 1)); err != nil {
		t.Fatal(err)
	}
	removed, err := openFirmwareQueue(t, dir, 100, 1<<26)
	if err != nil {
		t.Fatal(err)
	}
	if removed.Configured(fwDevice) {
		t.Fatal("a firmware device removed from the map is still configured")
	}
	if _, err := removed.Enqueue(ArtifactFirmwareAnchorRegistration, firmwareRegistration(fwDevice, 2)); !errors.Is(err, faults.ErrUnconfiguredDevice) {
		t.Fatalf("a removed firmware device's carriage = %v", err)
	}
	if removed.LenLane(fwRegLane) != 1 {
		t.Fatalf("the removed device's entry was not kept: %d", removed.LenLane(fwRegLane))
	}
}

// A firmware device is never one of the runtimes, and needs them.
func TestFirmwareDeviceIsNeverAConfiguredRuntime(t *testing.T) {
	_, err := OpenDurableQueue(QueueOptions{
		Directory: filepath.Join(t.TempDir(), "q"), MaxItems: 100, MaxBytes: 1 << 26,
		Devices: []string{fwRuntime}, FirmwareDevices: []string{fwRuntime},
	})
	if err == nil || !strings.Contains(err.Error(), "firmware device") {
		t.Fatalf("a firmware device that is a runtime = %v", err)
	}
	if _, err := OpenDurableQueue(QueueOptions{
		Directory: filepath.Join(t.TempDir(), "q"), MaxItems: 100, MaxBytes: 1 << 26, FirmwareDevices: []string{fwDevice},
	}); err == nil {
		t.Fatal("a firmware device opened with no runtimes")
	}
}

// A firmware device's return declaration is its managing runtime's, so its
// evidence dispositions enter its return lane exactly when the manager
// declares gateway-evidence-carriage/v1 (gateway-config/v3; the loader's
// VersionedDevices passes it here).
func TestFirmwareReturnDeclarationIsItsManagers(t *testing.T) {
	for _, versioned := range []bool{true, false} {
		opts := QueueOptions{
			Directory: filepath.Join(t.TempDir(), "r"), MaxItems: 100, MaxBytes: 1 << 26,
			Devices: []string{fwRuntime}, FirmwareDevices: []string{fwDevice},
		}
		if versioned {
			opts.VersionedDevices = []string{fwRuntime, fwDevice}
		}
		q, err := openDurableQueue(opts, true)
		if err != nil {
			t.Fatal(err)
		}
		q.mu.Lock()
		carries := q.carriesLocked(fwDevice, artifactEvidenceDisposition)
		q.mu.Unlock()
		if carries != versioned {
			t.Fatalf("manager versioned %v: firmware lane carries a disposition = %v", versioned, carries)
		}
	}
}

// Without reserved shares (no configured device declares
// gateway-evidence-carriage/v1) a firmware device holds no reserve: it shares
// the one gateway-wide share, so an envelope under its identity is admitted
// into its evidence lane like any entry, for the authority to refuse
// (evidence-transport/v3, Delivery order).
func TestFirmwareEvidenceIsAdmittedWhereSharesAreNotReserved(t *testing.T) {
	q, err := OpenDurableQueue(QueueOptions{
		Directory: filepath.Join(t.TempDir(), "q"), MaxItems: 100, MaxBytes: 1 << 26,
		Devices: []string{fwRuntime}, FirmwareDevices: []string{fwDevice},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q.Enqueue(ArtifactDeliveryEnvelope, deviceEnvelope(fwDevice, 1)); err != nil {
		t.Fatalf("an envelope under the firmware identity on an unreserved queue = %v", err)
	}
	if _, err := q.Enqueue(ArtifactFirmwareAnchorRegistration, firmwareRegistration(fwDevice, 1)); err != nil {
		t.Fatal(err)
	}
	if q.LenLane(fwEvLane) != 1 || q.LenLane(fwRegLane) != 1 {
		t.Fatalf("lanes = %d, %d", q.LenLane(fwRegLane), q.LenLane(fwEvLane))
	}
}
