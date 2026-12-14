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

	"github.com/ori-platform/ori-gateway/internal/contracts"
)

const (
	// DefaultWeeklyReportBucketMS keeps seven-day report inputs compact: 7 * 24 rows per sensor.
	DefaultWeeklyReportBucketMS int64 = 3_600_000
	// MaxLimit caps every export request so product features cannot request unbounded runtime data.
	MaxLimit = 1000
)

// Client is the stable gateway dependency for runtime health and bounded data exports.
type Client interface {
	Health(ctx context.Context, req HealthRequest) (HealthSnapshot, error)
	SensorHistory(ctx context.Context, req SensorHistoryRequest) ([]SensorAggregate, error)
	ActionLog(ctx context.Context, req ActionLogRequest) ([]ActionLogEntry, error)
	TierCDecisionLog(ctx context.Context, req TierCDecisionLogRequest) ([]TierCDecisionEntry, error)
	// TierCDecisionPages hands each page of the tier_c_decision_log export
	// to visit, its items exactly as admitted under gateway-api/v2, numbers
	// as json.Number, for a reader that judges each member's type itself
	// (gateway-cloud-hop/v1). It holds no earlier page.
	TierCDecisionPages(ctx context.Context, req TierCDecisionLogRequest, visit PageVisitor) error
	ReasoningLog(ctx context.Context, req ReasoningLogRequest) ([]ReasoningLogEntry, error)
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
	// a remote health projection (projection runtime-health/v4/remote) whose
	// device_id is the device the export was requested from, and nil
	// otherwise. Its members are the runtime's, unchanged.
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

// SensorHistoryRequest asks runtime for bounded sensor aggregates.
type SensorHistoryRequest struct {
	BoundedWindow
	SensorID string
	// BucketMS requests runtime-side aggregation. Use 3_600_000 for weekly reports.
	BucketMS int64
}

// SensorAggregate is an already-aggregated sensor reading returned by runtime.
type SensorAggregate struct {
	DeviceID string
	SensorID string
	Type     string
	Unit     string
	StartMS  int64
	EndMS    int64
	AvgValue float64
	MinValue float64
	MaxValue float64
	Samples  int
	Quality  float64
	// ReceivedAtMS is the runtime's own clock when it received the reading,
	// or the greatest receipt among the rows an aggregate covers, and 0 when
	// the row carries no receipt: a runtime from before the field, or a value
	// that is not a positive instant. StartMS and EndMS are the producer's
	// account of when the world was measured. The receipt is for an age or a
	// mark beside the producer's time; it is not an arrival order, and which
	// row is current is the runtime's own answer, not derived from an export.
	ReceivedAtMS int64
	// ProducerTime is what StartMS and EndMS are, as gateway-api/v2's Producer
	// Time section has a consumer read them: reported is the producer's
	// account of when the world was measured, not_reported is when the value
	// reached the runtime and never a measurement time, and unknown is a time
	// of unstated basis. A row with no producer_time, one outside the three or
	// of another JSON type, and a raw not_reported row with no receipt, read
	// unknown. It is never reported by default.
	ProducerTime contracts.ProducerTime
}

// ActionLogRequest asks runtime for bounded action history.
type ActionLogRequest struct {
	BoundedWindow
}

// ActionLogEntry is a runtime action log row shaped for gateway reporting.
type ActionLogEntry struct {
	DeviceID              string
	CreatedAtMS           int64
	ActionName            string
	Tier                  string
	SkillName             string
	TriggerName           string
	SensorType            string
	SafeDefaultUsed       bool
	Success               bool
	ActionTaken           string
	AttestationStatus     string
	AttestationSeq        *int64
	InputAttestationGrade string
	InputPosture          string
	// RecordKind is what the row records as a consumer reads it under
	// gateway-api/v2's What a row records: RecordKindDispatch,
	// RecordKindContributor or RecordKindContributorLegacy, taken from the
	// export's record_kind, or by the migration rule when a runtime sends
	// none. It is empty for a row that fails an export row check or that the
	// consumer disregards, which is no act and resolves nothing.
	RecordKind string `json:"-"`
	// RecordKey is the row's own record_key, and empty when the runtime
	// assigned it none. It is kept for a row that fails a check after the
	// key's own, because a key more than one row of a traversal carries
	// resolves nothing.
	RecordKey string `json:"-"`
	// ContributedTo is the record_key of the row holding the act a
	// contributor row joined, and empty on every other row.
	ContributedTo string `json:"-"`
	// Verdict names the first export row check the row failed, empty when it
	// passed them all.
	Verdict string `json:"-"`
	// Disregarded is true for a refusal of an unknown tier that a runtime
	// from before the tier domain exported, which a consumer disregards.
	Disregarded bool `json:"-"`
}

// IsAct reports whether the row is an act: only a dispatch row is, whether
// or not it executed. A contributor, a legacy contributor, a row that failed
// a check and a disregarded row are never counted as an act or an execution.
func (e ActionLogEntry) IsAct() bool { return e.RecordKind == RecordKindDispatch }

// TierCDecisionLogRequest asks runtime for bounded Tier C approval history.
type TierCDecisionLogRequest struct {
	BoundedWindow
}

// ReasoningLogRequest asks runtime for bounded reasoning audit history.
type ReasoningLogRequest struct {
	BoundedWindow
	TierUsed        string
	ReasoningStatus string
	CorrelationID   string
}

// ReasoningLogEntry is a runtime reasoning log row shaped for gateway reporting and audit sync.
type ReasoningLogEntry struct {
	DeviceID        string
	TriggerName     string
	TierUsed        string
	Model           string
	LatencyMS       int64
	ReasoningStatus string
	CorrelationID   string
	CreatedAtMS     int64
}

// HistorySample is the reporting-safe history context attached to a Tier C decision.
type HistorySample struct {
	SensorID    string
	SensorType  string
	Unit        string
	TimestampMS int64
	Value       float64
	Quality     float64
}

// TierCDecisionEntry is a runtime Tier C decision row shaped for gateway reporting.
type TierCDecisionEntry struct {
	DeviceID          string
	ProposalID        string
	CreatedAtMS       int64
	SkillName         string
	TriggerName       string
	SensorID          string
	SensorType        string
	ReadingValue      float64
	HistoryWindow     []HistorySample
	ProposedAction    string
	OperatorDecision  string
	SafeDefaultUsed   bool
	FinalActionResult map[string]any
	SiteType          string
	Location          string
	Timezone          string
	LaterOutcome      map[string]any
}

// NormalizeHealthRequest validates req and returns a copy.
func NormalizeHealthRequest(req HealthRequest) (HealthRequest, error) {
	if req.DeviceID == "" {
		return HealthRequest{}, fmt.Errorf("device_id must not be empty")
	}
	return req, nil
}

// NormalizeSensorHistoryRequest validates req and returns a copy with capped limit.
func NormalizeSensorHistoryRequest(req SensorHistoryRequest) (SensorHistoryRequest, error) {
	window, err := NormalizeBoundedWindow(req.BoundedWindow)
	if err != nil {
		return SensorHistoryRequest{}, err
	}
	if req.SensorID == "" {
		return SensorHistoryRequest{}, fmt.Errorf("sensor_id must not be empty")
	}
	if req.BucketMS < 0 {
		return SensorHistoryRequest{}, fmt.Errorf("bucket_ms must not be negative")
	}
	req.BoundedWindow = window
	return req, nil
}

// NormalizeActionLogRequest validates req and returns a copy with capped limit.
func NormalizeActionLogRequest(req ActionLogRequest) (ActionLogRequest, error) {
	window, err := NormalizeBoundedWindow(req.BoundedWindow)
	if err != nil {
		return ActionLogRequest{}, err
	}
	req.BoundedWindow = window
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

// NormalizeReasoningLogRequest validates req and returns a copy with capped limit.
func NormalizeReasoningLogRequest(req ReasoningLogRequest) (ReasoningLogRequest, error) {
	window, err := NormalizeBoundedWindow(req.BoundedWindow)
	if err != nil {
		return ReasoningLogRequest{}, err
	}
	if req.TierUsed != "" && !isValidReasoningTier(req.TierUsed) {
		return ReasoningLogRequest{}, fmt.Errorf("tier_used must be rule, local_slm, or gateway")
	}
	if req.ReasoningStatus != "" && !isValidReasoningStatus(req.ReasoningStatus) {
		return ReasoningLogRequest{}, fmt.Errorf("reasoning_status must be complete, incomplete, or skipped")
	}
	req.BoundedWindow = window
	return req, nil
}

func isValidReasoningTier(tier string) bool {
	switch tier {
	case "rule", "local_slm", "gateway":
		return true
	default:
		return false
	}
}

func isValidReasoningStatus(status string) bool {
	switch status {
	case "complete", "incomplete", "skipped":
		return true
	default:
		return false
	}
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
