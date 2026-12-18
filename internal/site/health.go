// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package site

import (
	"time"

	"github.com/ori-platform/ori-gateway/internal/contracts"
)

const (
	SiteStatusHealthy  = "healthy"
	SiteStatusDegraded = "degraded"
	SiteStatusCritical = "critical"
)

// SiteHealth is a read-only, advisory projection of site state at a point in time.
// It does not expose secrets, phone numbers, MQTT URLs, broker credentials, or
// filesystem paths. ActiveTriggers from node heartbeats are represented only as a
// count to prevent any trigger-name strings from leaking into the output.
type SiteHealth struct {
	GeneratedAtMS int64       `json:"generated_at_ms"`
	Status        string      `json:"status"`
	Nodes         []SiteNode  `json:"nodes"`
	Gateway       GatewayView `json:"gateway"`
}

// SiteNode is a safe projection of one runtime node's observed registry state.
type SiteNode struct {
	DeviceID           string `json:"device_id"`
	Status             string `json:"status"`
	LastSeenMS         int64  `json:"last_seen_ms"`
	GatewayObserved    bool   `json:"gateway_observed"`
	Stale              bool   `json:"stale"`
	ActiveTriggerCount int    `json:"active_trigger_count"`
	// DegradationReasons names which runtime subsystems are degraded. Safe to
	// project in full, unlike trigger names: these tokens are contract-owned
	// and non-sensitive, carry no subordinate device identity, and are
	// validated against a closed vocabulary before reaching here.
	DegradationReasons []string         `json:"degradation_reasons,omitempty"`
	Posture            *SiteNodePosture `json:"posture,omitempty"`
	// Evidence carries the node's chain signal plus gateway-side integrity
	// observations. A chain head hash is not a secret; no device paths or
	// key material appear here.
	Evidence *NodeEvidence `json:"evidence,omitempty"`
	// PostureRecord is the gateway's view of the node's runtime-posture/v1
	// record. Only RecordB64 is the runtime's; every other member is the
	// gateway's assertion. It never changes the node's status, and nothing
	// that reads it may present it as protection, actuation availability or
	// authority (gateway-api/v2 Site Health, The runtime posture record).
	PostureRecord PostureRecord `json:"posture_record"`
	// AlertDelivery is the gateway's custody of the node's alert-delivery/v1
	// records. All of it is the gateway's assertion; it never changes the
	// node's status (gateway-api/v2 Site Health, Alert-delivery custody).
	AlertDelivery AlertDelivery `json:"alert_delivery"`
}

// AlertDelivery is one node's alert-delivery custody: the records held, the
// oldest one's age on the gateway's clock (null when none is held), the store
// state, and the refusals at checks 3, 4, 6 and 7 since the gateway started,
// by reason. Its forwarding members are the durable rejection and capacity
// eviction counts by reason, the rejected store's state, the records now
// under a hold by reason, and the sends answered with an unauthenticated 400
// since the gateway started.
type AlertDelivery struct {
	QueuedCount             int              `json:"queued_count"`
	OldestQueuedAgeMS       *int64           `json:"oldest_queued_age_ms"`
	StoreState              string           `json:"store_state"`
	Refused                 map[string]int64 `json:"refused"`
	Rejected                map[string]int64 `json:"rejected"`
	RejectedEvicted         map[string]int64 `json:"rejected_evicted"`
	RejectedStoreState      string           `json:"rejected_store_state"`
	Held                    map[string]int64 `json:"held"`
	UnauthenticatedRefusals int64            `json:"unauthenticated_refusals"`
}

// AlertDeliveryDisabled is a node's custody while alert_delivery.enabled is
// false.
const AlertDeliveryDisabled = "disabled"

// PostureRecord mirrors posture.View for the projection.
type PostureRecord struct {
	State           string `json:"state"`
	Reason          string `json:"reason,omitempty"`
	RecordB64       string `json:"record_b64,omitempty"`
	ReceivedAtMS    *int64 `json:"received_at_ms,omitempty"`
	LastRefusal     string `json:"last_refusal,omitempty"`
	LastRefusalAtMS *int64 `json:"last_refusal_at_ms,omitempty"`
}

// noPinnedKey is a device's posture record when the gateway verifies no
// record for it.
var noPinnedKey = PostureRecord{State: "unknown", Reason: "no_pinned_key"}

// SiteNodePosture carries the runtime security posture for a projected site node.
// Defined independently of runtimeclient posture types to preserve the GW-18
// zero-import invariant. It carries no remote-command sender identity: phone
// numbers must never appear in projected output.
type SiteNodePosture struct {
	// ExportSeverity is the severity of the node's runtime health export as
	// the gateway read it under gateway-api/v2: ok, degraded, critical or
	// unknown. It only raises the node's status, critical to critical and
	// anything else but ok to degraded, and never lowers it. Empty means no
	// export has been read. The registry keeps it for the node across
	// heartbeats (NodeHeartbeat.ExportSeverity). It is not itself a member of
	// the projection, whose posture members gateway-api/v2 lists.
	ExportSeverity  string                      `json:"-"`
	BrokerHardening *SiteNodeBrokerPosture      `json:"broker_hardening,omitempty"`
	Encryption      *SiteNodeEncryptionPosture  `json:"encryption,omitempty"`
	AlertOutbox     *SiteNodeAlertOutboxPosture `json:"alert_outbox,omitempty"`
}

// Export severities, as SiteNodePosture.ExportSeverity carries them.
const (
	ExportSeverityOK       = "ok"
	ExportSeverityDegraded = "degraded"
	ExportSeverityCritical = "critical"
	ExportSeverityUnknown  = "unknown"
)

// exportSeverityFloor reads a node's export severity into the projection's
// order. An export that read critical is critical; one that read anything but
// ok, unknown included, is degraded, so a severity the gateway could not read
// is never healthy. No export read raises nothing.
func exportSeverityFloor(severity string) int {
	switch severity {
	case "", ExportSeverityOK:
		return severityHealthy
	case ExportSeverityCritical:
		return severityCritical
	default:
		return severityDegraded
	}
}

// SiteNodeBrokerPosture mirrors runtimeclient.GatewayBrokerPosture for the site projection.
type SiteNodeBrokerPosture struct {
	Available             bool   `json:"available"`
	GatewayEnabled        bool   `json:"gateway_enabled"`
	DeploymentCheck       string `json:"deployment_check"`
	AnonymousAccess       string `json:"anonymous_access"`
	ACLPolicy             string `json:"acl_policy"`
	RequireCredentials    bool   `json:"require_credentials"`
	CredentialsConfigured bool   `json:"credentials_configured"`
	RequiresACLHardening  bool   `json:"requires_acl_hardening"`
}

// SiteNodeEncryptionPosture mirrors runtimeclient.StateStoreEncryptionPosture.
type SiteNodeEncryptionPosture struct {
	Available            bool   `json:"available"`
	Mode                 string `json:"mode"`
	Satisfied            bool   `json:"satisfied"`
	MarkerConfigured     bool   `json:"marker_configured"`
	PathPrefixConfigured bool   `json:"path_prefix_configured"`
}

// SiteNodeAlertOutboxPosture mirrors runtimeclient.AlertOutboxPosture.
type SiteNodeAlertOutboxPosture struct {
	Available                     bool    `json:"available"`
	BacklogCount                  int     `json:"backlog_count"`
	OldestQueuedOriginalMS        int64   `json:"oldest_queued_original_ts"`
	OldestQueuedAgeMS             int64   `json:"oldest_queued_age_ms"`
	RetryIntervalMinutes          float64 `json:"retry_interval_minutes"`
	MaxNonTierDAttempts           int     `json:"max_non_tier_d_attempts"`
	TierDCriticalWarningThreshold int     `json:"tier_d_critical_warning_threshold"`
	BatchSize                     int     `json:"batch_size"`
}

// GatewayView carries the gateway's operational state contributed to a site health
// projection. It must not contain target URLs, MQTT URLs, env var names, bearer
// tokens, HMAC secrets, phone numbers, or filesystem paths.
type GatewayView struct {
	Status               string  `json:"status"`
	ProviderName         string  `json:"provider_name"`
	UptimeS              float64 `json:"uptime_s"`
	WebhookBridgeEnabled bool    `json:"webhook_bridge_enabled"`
	WebhookBridgeReady   bool    `json:"webhook_bridge_ready"`
	// WebhookBridgeRefused counts SMS provider requests the bridge refused for
	// volume since it started: counts only, never a sender or content.
	WebhookBridgeRefused WebhookBridgeRefused         `json:"webhook_bridge_refused"`
	EvidenceDelivery     *GatewayEvidenceDeliveryView `json:"evidence_delivery,omitempty"`
	// AppNotices holds one member per configured device while lan_app is
	// enabled, and is absent otherwise (app-notice/v1 Site health).
	AppNotices map[string]AppNoticeStore `json:"app_notices,omitempty"`
	// MQTTIngress holds one member per topic family the gateway receives,
	// named by the family; Project fills every family and drops any other key
	// (gateway-api/v2 Site Health HTTP Projection).
	MQTTIngress map[string]MQTTIngressCount `json:"mqtt_ingress"`
}

// AppNoticeState is a device's app-notice store state: the first of
// unavailable, full and available that holds.
type AppNoticeState string

// The app-notice store states (app-notice/v1 Site health). Only unavailable
// degrades the gateway.
const (
	AppNoticeUnavailable AppNoticeState = "unavailable"
	AppNoticeFull        AppNoticeState = "full"
	AppNoticeAvailable   AppNoticeState = "available"
)

// AppNoticeStore is one device's member of app_notices: exactly its state,
// with no count, alert_id, seq or notice content.
type AppNoticeStore struct {
	State AppNoticeState `json:"state"`
}

// WebhookBridgeRefused is the bridge's volume refusals: by one sender's rate,
// and by the bridge-wide ceiling.
type WebhookBridgeRefused struct {
	Sender uint64 `json:"sender"`
	Global uint64 `json:"global"`
}

// MQTTIngressCount is one family's refusals since the gateway started: counts
// only, with no payload content, device identifier or topic. A non-zero
// count does not by itself degrade the gateway.
type MQTTIngressCount struct {
	PayloadTooLarge uint64 `json:"payload_too_large"`
	VolumeDropped   uint64 `json:"volume_dropped"`
}

// GatewayEvidenceDeliveryView is the safe operational projection of the
// durable evidence courier. LastError is a closed contract-owned reason; raw
// transport errors, endpoints, credentials, and paths never reach this view.
type GatewayEvidenceDeliveryView struct {
	Pending         int    `json:"pending"`
	Degraded        bool   `json:"degraded"`
	Blocked         bool   `json:"blocked"`
	LastFailureAtMS int64  `json:"last_failure_at_ms,omitempty"`
	LastError       string `json:"last_error,omitempty"`
	// Devices has one entry for each device and lane whose delivery is not
	// clean, and none for a lane delivering cleanly (gateway-evidence-carriage/v1). It is
	// always present, empty when every lane is clean.
	Devices []GatewayEvidenceDeliveryDevice `json:"devices"`
	// Faults is the active courier-level fault set from a closed vocabulary
	// (store_unavailable, admission_failed, device_unconfigured,
	// return_path_incompatible, reprovisioning_required,
	// stopped_custody_full). It is always present, empty when
	// none is active. LastError is a one-event summary, not the fault state.
	Faults []string `json:"faults"`
	// Incidents has one entry for each incident of archived refusals
	// (gateway-evidence-carriage/v1). It is always present, empty when there
	// is none. An incident is acknowledged only through the operator socket
	// (gateway-operator-socket/v1); an archived refusal is never in Devices.
	Incidents []GatewayEvidenceDeliveryIncident `json:"incidents"`
	// StoppedCustody has one entry for each device and lane holding stopped
	// custody (gateway-evidence-carriage/v1). It is always present, empty when
	// none is held. A stopped entry is never in Devices or Pending and never
	// makes Blocked true.
	StoppedCustody []GatewayEvidenceDeliveryStopped `json:"stopped_custody"`
}

// GatewayEvidenceDeliveryStopped is one device's lane holding stopped
// custody: Scope is "epoch" or "identity", copied from the verified stop
// projection governing it, and Count its entries in stopped custody.
type GatewayEvidenceDeliveryStopped struct {
	DeviceID string `json:"device_id"`
	Lane     string `json:"lane"`
	Scope    string `json:"scope"`
	Count    int    `json:"count"`
}

// GatewayEvidenceDeliveryIncident is the archived refusals that share a
// device, anchor epoch, artifact type, refusal status and reason. Every field
// is an identifier, a digest, a time or a closed vocabulary value: no
// endpoint, path or credential.
type GatewayEvidenceDeliveryIncident struct {
	DeviceID         string `json:"device_id"`
	AnchorEpochID    string `json:"anchor_epoch_id"`
	ArtifactType     string `json:"artifact_type"`
	RefusalStatus    int    `json:"refusal_status"`
	Reason           string `json:"reason"`
	Count            int    `json:"count"`
	FirstRefusedAtMS int64  `json:"first_refused_at_ms"`
	LastRefusedAtMS  int64  `json:"last_refused_at_ms"`
	FirstDigest      string `json:"first_digest"`
	LatestDigest     string `json:"latest_digest"`
}

// GatewayEvidenceDeliveryDevice is one device's lane whose evidence delivery
// is not clean. Lane is "registration" or "evidence". Held is present exactly
// when State is "held".
type GatewayEvidenceDeliveryDevice struct {
	DeviceID string                       `json:"device_id"`
	Lane     string                       `json:"lane"`
	Pending  int                          `json:"pending"`
	State    string                       `json:"state"`
	Held     *GatewayEvidenceDeliveryHeld `json:"held,omitempty"`
}

// GatewayEvidenceDeliveryHeld identifies a held head by bytes and closed
// vocabulary only: no endpoint, path or credential.
type GatewayEvidenceDeliveryHeld struct {
	QueueRecord    string `json:"queue_record"`
	ArtifactDigest string `json:"artifact_digest"`
	ArtifactType   string `json:"artifact_type"`
	RefusalStatus  int    `json:"refusal_status"`
	Reason         string `json:"reason"`
	FirstHeldAtMS  int64  `json:"first_held_at_ms"`
	Acknowledged   bool   `json:"acknowledged"`
}

// NodeTTL is the gateway's Site Health TTL (gateway-api/v2 Site Health), used
// for both staleness and eviction: three times the 30-second longest node
// heartbeat interval runtime-config/v2 admits, whatever the gateway's own
// heartbeat_interval_s. The gateway offers no setting for it, so no TTL
// outside the contract's 90 seconds to 24 hours can be configured.
const NodeTTL = 90 * time.Second

// ProjectOptions configures the site health projection parameters.
type ProjectOptions struct {
	// ExpectedDeviceIDs lists the device IDs the gateway expects to observe heartbeats from.
	ExpectedDeviceIDs []string
	// NodeTTL is the staleness threshold: a node whose report has not moved
	// for longer than this, on the gateway's monotonic receipt clock, is
	// stale. The gateway passes NodeTTL.
	NodeTTL time.Duration
	// PostureRecords returns each configured device's posture record view.
	// Nil, or a device it omits, reads unknown(no_pinned_key).
	PostureRecords func() map[string]PostureRecord
	// AlertDelivery returns each configured device's alert-delivery custody.
	// Nil, or a device it omits, reads disabled with nothing held.
	AlertDelivery func() map[string]AlertDelivery
}

// Viewer is the narrow interface for consumers of site health projections.
// Future fleet-backend sync or dashboard HTTP layers depend on this interface rather
// than on MQTT or registry internals.
type Viewer interface {
	Project(now time.Time, gateway GatewayView) SiteHealth
}

// Projector computes a SiteHealth from the node registry and caller-supplied gateway state.
type Projector struct {
	registry *Registry
	opts     ProjectOptions
}

// NewProjector constructs a Projector.
func NewProjector(registry *Registry, opts ProjectOptions) *Projector {
	return &Projector{registry: registry, opts: opts}
}

// Project returns a point-in-time SiteHealth snapshot.
func (p *Projector) Project(now time.Time, gateway GatewayView) SiteHealth {
	nowMS := now.UnixMilli()
	snapshot, exportSeverity, restoredCritical, receiptNow := p.registry.snapshotWithExportSeverity()
	ttl := p.opts.NodeTTL
	observed := make(map[string]NodeHeartbeat, len(snapshot))
	for _, n := range snapshot {
		observed[n.DeviceID] = n
	}

	var postures map[string]PostureRecord
	if p.opts.PostureRecords != nil {
		postures = p.opts.PostureRecords()
	}
	postureOf := func(deviceID string) PostureRecord {
		if view, ok := postures[deviceID]; ok {
			return view
		}
		return noPinnedKey
	}

	var custody map[string]AlertDelivery
	if p.opts.AlertDelivery != nil {
		custody = p.opts.AlertDelivery()
	}
	custodyOf := func(deviceID string) AlertDelivery {
		if view, ok := custody[deviceID]; ok {
			return view
		}
		return AlertDelivery{
			StoreState: AlertDeliveryDisabled, Refused: map[string]int64{},
			Rejected: map[string]int64{}, RejectedEvicted: map[string]int64{},
			RejectedStoreState: AlertDeliveryDisabled, Held: map[string]int64{},
		}
	}

	nodes := make([]SiteNode, 0, len(p.opts.ExpectedDeviceIDs))
	for _, deviceID := range p.opts.ExpectedDeviceIDs {
		n, seen := observed[deviceID]
		status, stale := nodeSeverity(n, seen, exportSeverity[deviceID], restoredCritical[deviceID], receiptNow, ttl)
		if !seen {
			nodes = append(nodes, SiteNode{
				DeviceID:        deviceID,
				Status:          siteStatusName(status),
				GatewayObserved: false,
				Stale:           true,
				PostureRecord:   postureOf(deviceID),
				AlertDelivery:   custodyOf(deviceID),
			})
			continue
		}
		nodes = append(nodes, SiteNode{
			DeviceID:           deviceID,
			Status:             siteStatusName(status),
			LastSeenMS:         n.LastSeenMS,
			GatewayObserved:    true,
			Stale:              stale,
			ActiveTriggerCount: len(n.ActiveTriggers),
			DegradationReasons: cloneStrings(n.DegradationReasons),
			Posture:            n.Posture,
			Evidence:           n.Evidence,
			PostureRecord:      postureOf(deviceID),
			AlertDelivery:      custodyOf(deviceID),
		})
	}

	// The site takes the most severe of the gateway and every node, critical
	// over degraded over healthy.
	status := projectedSeverity(gateway.Status)
	if gateway.EvidenceDelivery != nil &&
		(gateway.EvidenceDelivery.Degraded || gateway.EvidenceDelivery.Blocked) {
		status = max(status, severityDegraded)
	}
	for _, store := range gateway.AppNotices {
		if store.State == AppNoticeUnavailable {
			status = max(status, severityDegraded)
		}
	}
	for _, n := range nodes {
		status = max(status, projectedSeverity(n.Status))
	}

	ingress := make(map[string]MQTTIngressCount, len(contracts.ReceivedFamilies))
	for _, family := range contracts.ReceivedFamilies {
		ingress[family] = gateway.MQTTIngress[family]
	}
	gateway.MQTTIngress = ingress

	return SiteHealth{
		GeneratedAtMS: nowMS,
		Status:        siteStatusName(status),
		Nodes:         nodes,
		Gateway:       gateway,
	}
}

// nodeSeverity is a configured device's projected severity, and whether it is
// stale, from its node n when seen, the severity its health export last read,
// and whether its heartbeat status was restored critical at this start.
func nodeSeverity(n NodeHeartbeat, seen bool, exportSeverity string, restored bool, receiptNow, ttl time.Duration) (int, bool) {
	if !seen {
		// An unobserved node is degraded, and critical when its health
		// export last read critical, or when its heartbeat status was
		// restored critical at this start: a reading recorded before or
		// after its eviction, or before a gateway restart, is never folded
		// by the node's silence.
		status := max(severityDegraded, exportSeverityFloor(exportSeverity))
		if restored {
			status = severityCritical
		}
		return status, true
	}
	stale := reportStale(n, receiptNow, ttl)
	// The node's own status is a floor, never a ceiling: staleness and an
	// evidence-integrity problem raise a healthy node to degraded and leave
	// a critical one critical, and the severity read from its health
	// export raises it the same way. An evidence-integrity problem is a truncated
	// or rolled-back chain, or signing reported unavailable while evidence
	// is enabled: Tier C/D actions are accumulating without verifiable
	// attestation. Gap count alone stays informational — transient signing
	// failures repair via runtime reconciliation.
	status := projectedSeverity(n.Status)
	if stale {
		status = max(status, severityDegraded)
	}
	status = max(status, exportSeverityFloor(n.ExportSeverity))
	if n.Evidence != nil &&
		(n.Evidence.TruncationSuspected || n.Evidence.HeadRegressed || !n.Evidence.Available) {
		status = max(status, severityDegraded)
	}
	return status, stale
}

// projectedSeverity reads a status into the projection's severity order. A
// value that is not healthy, degraded or critical, such as the gateway's own
// starting, is degraded: it is never read as healthy, and never folds a
// critical below itself because the projection only ever takes a maximum.
func projectedSeverity(status string) int {
	if sev, ok := statusSeverity(status); ok {
		return sev
	}
	return severityDegraded
}

// siteStatusName names a projected severity.
func siteStatusName(severity int) string {
	switch severity {
	case severityHealthy:
		return SiteStatusHealthy
	case severityDegraded:
		return SiteStatusDegraded
	default:
		return SiteStatusCritical
	}
}
