// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package runtimeclient defines gateway-facing access to runtime-owned data.
//
// The gateway must not read ori-runtime SQLite files directly. Runtime owns
// local state semantics, schema evolution, and safety-critical persistence.
// Gateway features such as customer reports should depend on this bounded
// export contract instead of storage internals.
package runtimeclient

import (
	"context"
	"encoding/json"
	"fmt"
)

const (
	// MaxLimit caps every export request so product features cannot request unbounded runtime data.
	MaxLimit = 1000
)

// Client is the stable gateway dependency for runtime health and bounded data exports.
type Client interface {
	Health(ctx context.Context, req HealthRequest) (HealthSnapshot, error)
	// TierCDecisionPages hands each page of the tier_c_decision_log export
	// to visit, its items exactly as admitted under gateway-api/v2, numbers
	// as json.Number, for a reader that judges each member's type itself
	// (gateway-cloud-hop/v1). It holds no earlier page.
	TierCDecisionPages(ctx context.Context, req TierCDecisionLogRequest, visit PageVisitor) error
	// SensorHistoryPages runs one sensor's sensor_history export over a
	// window and hands each page's items to visit as admitted, numbers as
	// json.Number, without holding earlier pages (lan-app-api/v1 readings).
	SensorHistoryPages(ctx context.Context, req SensorHistoryWindow, visit PageVisitor) error
}

// SensorHistoryWindow asks for one sensor's sensor_history export over an
// exact window: since_ms and until_ms are sent as given, zero included, under
// gateway-api/v2's rule that until_ms is at least since_ms.
type SensorHistoryWindow struct {
	DeviceID string
	SensorID string
	SinceMS  int64
	UntilMS  int64
	BucketMS int64
}

// NormalizeSensorHistoryWindow validates req.
func NormalizeSensorHistoryWindow(req SensorHistoryWindow) (SensorHistoryWindow, error) {
	switch {
	case req.DeviceID == "":
		return SensorHistoryWindow{}, fmt.Errorf("device_id must not be empty")
	case req.SensorID == "":
		return SensorHistoryWindow{}, fmt.Errorf("sensor_id must not be empty")
	case req.SinceMS < 0 || req.UntilMS < req.SinceMS:
		return SensorHistoryWindow{}, fmt.Errorf("until_ms must not be less than since_ms, nor since_ms negative")
	case req.BucketMS < 0:
		return SensorHistoryWindow{}, fmt.Errorf("bucket_ms must not be negative")
	}
	return req, nil
}

// HealthRequest asks runtime for a device-scoped health snapshot.
type HealthRequest struct {
	DeviceID string
}

// HealthSnapshot is a gateway-consumable subset of runtime health. Status is
// the export's severity, HealthStatusOK, HealthStatusDegraded,
// HealthStatusCritical or HealthStatusUnknown, read under gateway-api/v2; it
// is never ok for an item whose severity cannot be read.
type HealthSnapshot struct {
	DeviceID string  `json:"device_id"`
	Status   string  `json:"status"`
	UptimeS  float64 `json:"uptime_s"`
	// LastReadingMS is the latest last_seen_ms any sensor carries, and nil
	// when none carries one: no reading accepted is never read as time 0.
	LastReadingMS *int64 `json:"last_reading_ms"`
	// GatewaySeen is capability_posture's gateway_reachable, and nil unless
	// the block says it is available: runtime-health/v4 Consumers never reads
	// a member of a block that is not available, or an absent one, as false.
	GatewaySeen          *bool                        `json:"gateway_seen"`
	PolicyStatus         string                       `json:"policy_status"`
	GatewayBrokerPosture *GatewayBrokerPosture        `json:"gateway_broker_posture,omitempty"`
	StateStoreEncryption *StateStoreEncryptionPosture `json:"state_store_encryption,omitempty"`
	AlertOutbox          *AlertOutboxPosture          `json:"alert_outbox,omitempty"`
	// Projection is the export's item as admitted, encoded once, when it is
	// a remote health projection (projection runtime-health/v4/remote or
	// runtime-health/v5/remote) whose device_id is the device the export was
	// requested from, and nil otherwise. Its members are the runtime's, unchanged.
	Projection json.RawMessage `json:"-"`
}

// GatewayBrokerPosture is runtime-declared MQTT broker hardening posture.
type GatewayBrokerPosture struct {
	Available             bool   `json:"available"`
	GatewayEnabled        bool   `json:"gateway_enabled"`
	DeploymentCheck       string `json:"deployment_check"`
	AnonymousAccess       string `json:"anonymous_access"`
	ACLPolicy             string `json:"acl_policy"`
	RequireCredentials    bool   `json:"require_credentials"`
	CredentialsConfigured bool   `json:"credentials_configured"`
	RequiresACLHardening  bool   `json:"requires_acl_hardening"`
}

// StateStoreEncryptionPosture is runtime-declared encryption-at-rest posture.
type StateStoreEncryptionPosture struct {
	Available            bool   `json:"available"`
	Mode                 string `json:"mode"`
	Satisfied            bool   `json:"satisfied"`
	MarkerConfigured     bool   `json:"marker_configured"`
	PathPrefixConfigured bool   `json:"path_prefix_configured"`
}

// AlertOutboxPosture reports runtime notification delivery backlog health.
type AlertOutboxPosture struct {
	Available                     bool    `json:"available"`
	BacklogCount                  int     `json:"backlog_count"`
	OldestQueuedOriginalMS        int64   `json:"oldest_queued_original_ts"`
	OldestQueuedAgeMS             int64   `json:"oldest_queued_age_ms"`
	RetryIntervalMinutes          float64 `json:"retry_interval_minutes"`
	MaxNonTierDAttempts           int     `json:"max_non_tier_d_attempts"`
	TierDCriticalWarningThreshold int     `json:"tier_d_critical_warning_threshold"`
	BatchSize                     int     `json:"batch_size"`
}

// BoundedWindow scopes every runtime export request to one device, a time range, and a capped limit.
type BoundedWindow struct {
	DeviceID string
	SinceMS  int64
	UntilMS  int64
	Limit    int
}

// TierCDecisionLogRequest asks runtime for bounded Tier C approval history.
type TierCDecisionLogRequest struct {
	BoundedWindow
}

// NormalizeHealthRequest validates req and returns a copy.
func NormalizeHealthRequest(req HealthRequest) (HealthRequest, error) {
	if req.DeviceID == "" {
		return HealthRequest{}, fmt.Errorf("device_id must not be empty")
	}
	return req, nil
}

// NormalizeTierCDecisionLogRequest validates req and returns a copy with capped limit.
func NormalizeTierCDecisionLogRequest(req TierCDecisionLogRequest) (TierCDecisionLogRequest, error) {
	window, err := NormalizeBoundedWindow(req.BoundedWindow)
	if err != nil {
		return TierCDecisionLogRequest{}, err
	}
	req.BoundedWindow = window
	return req, nil
}

// NormalizeBoundedWindow validates window and returns a copy with the limit capped.
func NormalizeBoundedWindow(window BoundedWindow) (BoundedWindow, error) {
	if window.DeviceID == "" {
		return BoundedWindow{}, fmt.Errorf("device_id must not be empty")
	}
	if window.SinceMS <= 0 {
		return BoundedWindow{}, fmt.Errorf("since_ms must be positive")
	}
	if window.UntilMS != 0 && window.UntilMS <= window.SinceMS {
		return BoundedWindow{}, fmt.Errorf("until_ms must be greater than since_ms")
	}
	if window.Limit <= 0 {
		return BoundedWindow{}, fmt.Errorf("limit must be positive")
	}
	if window.Limit > MaxLimit {
		window.Limit = MaxLimit
	}
	return window, nil
}
