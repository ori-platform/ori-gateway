// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package site

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"time"
)

// DeviceState is a device's state in lan-app-api/v1 GET /lan/v1/site/health.
type DeviceState string

// The three states, the contract's closed set.
const (
	DeviceStateCurrent          DeviceState = "current"
	DeviceStateRetainedCritical DeviceState = "retained_critical"
	DeviceStateUnknown          DeviceState = "unknown"
)

// DeviceHealth is one configured device's entry in lan-app-api/v1 site
// health. Projection and ReceivedAtMS are set only for DeviceStateCurrent.
type DeviceHealth struct {
	DeviceID     string
	State        DeviceState
	Projection   json.RawMessage
	ReceivedAtMS int64
}

// heldProjection is a device's last remote health projection: its bytes as
// the runtime client encoded them, whether its critical member is the JSON
// boolean true, and the gateway's wall-clock time when it was received.
type heldProjection struct {
	raw          json.RawMessage
	critical     bool
	receivedAtMS int64
}

func holdProjection(raw json.RawMessage, receivedAtMS int64) heldProjection {
	var members map[string]json.RawMessage
	critical := json.Unmarshal(raw, &members) == nil && bytes.Equal(bytes.TrimSpace(members["critical"]), []byte("true"))
	return heldProjection{raw: bytes.Clone(raw), critical: critical, receivedAtMS: receivedAtMS}
}

// DeviceHealth returns each of devices' lan-app-api/v1 site-health entry,
// sorted by device ID, judged against NodeTTL. A device is current only while it is observed
// and its report is not stale, the gateway holds a projection for it, and
// that projection is critical whenever the device's projected severity is;
// otherwise it is retained_critical when that severity is critical, and
// unknown when it is not. The caller answers a bare 503 instead while the
// retained-critical store is unavailable.
func (r *Registry) DeviceHealth(devices []string) []DeviceHealth {
	snapshot, exportSeverity, restoredCritical, receiptNow, held := r.deviceHealthSnapshot()
	observed := make(map[string]NodeHeartbeat, len(snapshot))
	for _, n := range snapshot {
		observed[n.DeviceID] = n
	}
	out := make([]DeviceHealth, 0, len(devices))
	for _, deviceID := range devices {
		n, seen := observed[deviceID]
		status, stale := nodeSeverity(n, seen, exportSeverity[deviceID], restoredCritical[deviceID], receiptNow, NodeTTL)
		critical := status == severityCritical
		projection, holds := held[deviceID]
		switch {
		case seen && !stale && holds && (projection.critical || !critical):
			out = append(out, DeviceHealth{
				DeviceID: deviceID, State: DeviceStateCurrent,
				Projection: projection.raw, ReceivedAtMS: projection.receivedAtMS,
			})
		case critical:
			out = append(out, DeviceHealth{DeviceID: deviceID, State: DeviceStateRetainedCritical})
		default:
			out = append(out, DeviceHealth{DeviceID: deviceID, State: DeviceStateUnknown})
		}
	}
	slices.SortFunc(out, func(a, b DeviceHealth) int {
		switch {
		case a.DeviceID < b.DeviceID:
			return -1
		case a.DeviceID > b.DeviceID:
			return 1
		}
		return 0
	})
	return out
}

// deviceHealthSnapshot is snapshotWithExportSeverity and a copy of the held
// projections, taken under one lock, so a device's projection is never paired
// with another moment's severity.
func (r *Registry) deviceHealthSnapshot() ([]NodeHeartbeat, map[string]string, map[string]bool, time.Duration, map[string]heldProjection) {
	r.mu.Lock()
	defer r.mu.Unlock()
	snapshot, severity, restored, receiptNow := r.snapshotWithExportSeverityLocked()
	held := make(map[string]heldProjection, len(r.projections))
	maps.Copy(held, r.projections)
	return snapshot, severity, restored, receiptNow, held
}
