// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package contracts

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	GatewayReasoningRequestTopicFilter = "ori/+/reasoning/request"
	RuntimeNodeHeartbeatTopicFilter    = "ori/+/runtime/heartbeat"
	TierCEnrichmentRequestTopicFilter  = "ori/+/tier_c/enrichment/request"
	EvidenceOutboundTopicFilter        = "ori/+/evidence/outbound"
	HeartbeatMessageType               = "gateway.heartbeat"
	RuntimeHeartbeatMessageType        = "runtime.heartbeat"
	ExportRequestMessageType           = "export_request"
	ExportResponseMessageType          = "export_response"
	ReasoningRequestMessageType        = "reasoning_request"
	ReasoningResponseMessageType       = "reasoning_response"
	TierCEnrichmentRequestMessageType  = "tier_c_enrichment_request"
	TierCEnrichmentResponseMessageType = "tier_c_enrichment_response"
	EvidenceOutboundAckMessageType     = "evidence_outbound_ack"
	EvidenceInboundMessageType         = "evidence_inbound"
	AlertDeliveryAckMessageType        = "alert_delivery_ack"
	AppNoticeMessageType               = "app_notice"
	AppNoticeAckMessageType            = "app_notice_ack"
	LanProposalMessageType             = "lan_proposal"
	LanDisclosureRequestMessageType    = "lan_disclosure_request"
	LanDisclosureResponseMessageType   = "lan_disclosure_response"
	LanCustomerReplyMessageType        = "lan_customer_reply"
	EvidenceInboundAckMessageType      = "evidence_inbound_ack"
	HeartbeatAuthScheme                = "hmac-sha256"

	ActionTierA = "A"
	ActionTierB = "B"
	ActionTierC = "C"
	ActionTierD = "D"
)

type HistoryPoint struct {
	Value     float64 `json:"value"`
	Timestamp int64   `json:"timestamp"`
	// ReceivedAtMS is the runtime's receipt of the point, carried beside the
	// producer's timestamp; 0 when the runtime sent none or sent one that is
	// not an integer from 1 to 9007199254740991.
	ReceivedAtMS int64 `json:"received_at_ms,omitempty"`
	// ProducerTime says what Timestamp is. Read it through TimeBasis.
	ProducerTime ProducerTime `json:"producer_time,omitempty"`
}

// UnmarshalJSON reads a history point. A receipt that is not an integer
// written without a fraction or exponent reads as none, and a producer_time
// that is not one of the three reads Unknown, so neither refuses the request
// that holds the point.
func (p *HistoryPoint) UnmarshalJSON(raw []byte) error {
	var wire struct {
		Value        float64         `json:"value"`
		Timestamp    int64           `json:"timestamp"`
		ReceivedAtMS json.RawMessage `json:"received_at_ms"`
		ProducerTime ProducerTime    `json:"producer_time"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return err
	}
	*p = HistoryPoint{
		Value:        wire.Value,
		Timestamp:    wire.Timestamp,
		ReceivedAtMS: ReadReceipt(wire.ReceivedAtMS),
		ProducerTime: wire.ProducerTime,
	}
	return nil
}

// TimeBasis is what the point's Timestamp is as a consumer reads it: a
// not_reported point that carries no receipt fails export row check 2 and
// reads Unknown, like an absent or invalid producer_time.
func (p HistoryPoint) TimeBasis() ProducerTime {
	basis := p.ProducerTime.Basis()
	if basis == ProducerTimeNotReported && p.ReceivedAtMS <= 0 {
		return ProducerTimeUnknown
	}
	return basis
}

type ReasoningContext struct {
	Value     float64 `json:"value"`
	Unit      string  `json:"unit"`
	Timestamp int64   `json:"timestamp"`
	// ProducerTime says what Timestamp is; absent reads Unknown. Read it
	// through ProducerTime.Basis.
	ProducerTime ProducerTime   `json:"producer_time,omitempty"`
	History      []HistoryPoint `json:"history"`
}

type ReasoningRequest struct {
	RequestID      string           `json:"request_id"`
	DeviceID       string           `json:"device_id"`
	SensorType     string           `json:"sensor_type"`
	TriggerName    string           `json:"trigger_name"`
	Prompt         string           `json:"prompt"`
	Context        ReasoningContext `json:"context"`
	ActionTierHint string           `json:"action_tier_hint"`
	TimeoutMS      int              `json:"timeout_ms"`
	Auth           *HeartbeatAuth   `json:"auth,omitempty"`
}

type ReasoningResponse struct {
	RequestID      string         `json:"request_id"`
	DeviceID       string         `json:"device_id"`
	Text           string         `json:"text"`
	Model          string         `json:"model"`
	TokensUsed     int            `json:"tokens_used"`
	LatencyMS      int64          `json:"latency_ms"`
	Confidence     float64        `json:"confidence"`
	ActionTier     string         `json:"action_tier"`
	ProposedAction *string        `json:"proposed_action"`
	Error          *string        `json:"error,omitempty"`
	Auth           *HeartbeatAuth `json:"auth,omitempty"`
}

type HeartbeatAuth struct {
	Scheme     string `json:"scheme"`
	SignedAtMS int64  `json:"signed_at_ms"`
	Signature  string `json:"signature"`
}

type Heartbeat struct {
	Status        string                `json:"status"`
	UptimeS       float64               `json:"uptime_s"`
	Provider      string                `json:"provider"`
	SIMAvailable  bool                  `json:"sim_available"`
	TimestampMS   int64                 `json:"timestamp_ms"`
	WebhookBridge *WebhookBridgePosture `json:"webhook_bridge,omitempty"`
	Auth          *HeartbeatAuth        `json:"auth,omitempty"`
}

// WebhookBridgePosture reports gateway-local SMS webhook bridge readiness.
// It intentionally excludes URLs, env var names, CIDR values, tokens, and HMAC secrets.
type WebhookBridgePosture struct {
	Enabled                 bool  `json:"enabled"`
	Ready                   bool  `json:"ready"`
	LoopbackOnly            bool  `json:"loopback_only"`
	SourceCIDRsConfigured   bool  `json:"source_cidrs_configured"`
	ProviderCIDRCount       int   `json:"provider_cidr_count"`
	RuntimeTargetConfigured bool  `json:"runtime_target_configured"`
	BodyLimitBytes          int64 `json:"body_limit_bytes"`
	RequestTimeoutMS        int   `json:"request_timeout_ms"`
}

// RuntimeNodeHeartbeat is published by each runtime on ori/{device_id}/runtime/heartbeat.
type RuntimeNodeHeartbeat struct {
	DeviceID       string                        `json:"device_id"`
	Status         string                        `json:"status"`
	LastSeenMS     int64                         `json:"last_seen_ms"`
	ActiveTriggers []string                      `json:"active_triggers"`
	Evidence       *RuntimeNodeHeartbeatEvidence `json:"evidence,omitempty"`
	Auth           *HeartbeatAuth                `json:"auth,omitempty"`
}

// RuntimeNodeHeartbeatEvidence is the evidence-chain truncation signal a
// runtime includes in its node heartbeat when evidence signing is enabled.
// The heartbeat is a signal, not the archive: the locally persisted chain
// on the device remains the evidence object.
type RuntimeNodeHeartbeatEvidence struct {
	ChainHeadHash       string `json:"chain_head_hash"`
	AttestationGapCount int    `json:"attestation_gap_count"`
	Available           bool   `json:"available"`
	// ActionEventType is the chain event type the device emits for new
	// Tier C/D attestations ("" while signing is unavailable). Lets a
	// mixed-fleet vocabulary rollout be confirmed per device before the
	// first Tier C/D action fires.
	ActionEventType string `json:"action_event_type"`
}

func RequestTopic(deviceID string) (string, error) {
	if err := validateMQTTDeviceID(deviceID); err != nil {
		return "", err
	}
	return fmt.Sprintf("ori/%s/reasoning/request", deviceID), nil
}

func ResponseTopic(deviceID string) (string, error) {
	if err := validateMQTTDeviceID(deviceID); err != nil {
		return "", err
	}
	return fmt.Sprintf("ori/%s/reasoning/response", deviceID), nil
}

func RuntimeNodeHeartbeatTopic(deviceID string) (string, error) {
	if err := validateMQTTDeviceID(deviceID); err != nil {
		return "", err
	}
	return fmt.Sprintf("ori/%s/runtime/heartbeat", deviceID), nil
}

// RuntimePostureTopic is the device's runtime-posture/v1 record topic
// (gateway-api/v2 Runtime Posture Record).
func RuntimePostureTopic(deviceID string) (string, error) {
	if err := validateMQTTDeviceID(deviceID); err != nil {
		return "", err
	}
	return fmt.Sprintf("ori/%s/runtime/posture", deviceID), nil
}

// RuntimeNodeStateTopic is the device's node-state/v1 record topic
// (gateway-api/v2 Runtime Node State Record).
func RuntimeNodeStateTopic(deviceID string) (string, error) {
	if err := validateMQTTDeviceID(deviceID); err != nil {
		return "", err
	}
	return fmt.Sprintf("ori/%s/runtime/node-state", deviceID), nil
}

// RuntimeAlertDeliveryTopic is the device's alert-delivery/v1 record topic
// (gateway-api/v2 Runtime Alert Delivery Record).
func RuntimeAlertDeliveryTopic(deviceID string) (string, error) {
	if err := validateMQTTDeviceID(deviceID); err != nil {
		return "", err
	}
	return fmt.Sprintf("ori/%s/runtime/alert-delivery", deviceID), nil
}

// RuntimeAlertDeliveryAckTopic is the topic of the gateway's custody
// acknowledgements to the device (gateway-api/v2 Runtime Alert Delivery
// Acknowledgement).
func RuntimeAlertDeliveryAckTopic(deviceID string) (string, error) {
	if err := validateMQTTDeviceID(deviceID); err != nil {
		return "", err
	}
	return fmt.Sprintf("ori/%s/runtime/alert-delivery/ack", deviceID), nil
}

// DeviceIDFromRuntimeAlertDeliveryTopic is the device of an alert-delivery
// record topic.
func DeviceIDFromRuntimeAlertDeliveryTopic(topic string) (string, error) {
	parts := strings.Split(topic, "/")
	if len(parts) != 4 || parts[0] != "ori" || parts[2] != "runtime" || parts[3] != "alert-delivery" {
		return "", fmt.Errorf("invalid runtime alert-delivery topic %q", topic)
	}
	if err := validateMQTTDeviceID(parts[1]); err != nil {
		return "", err
	}
	return parts[1], nil
}

// RuntimeAppNoticeTopic is the device's app-notice/v1 notice topic.
func RuntimeAppNoticeTopic(deviceID string) (string, error) {
	if err := validateMQTTDeviceID(deviceID); err != nil {
		return "", err
	}
	return fmt.Sprintf("ori/%s/runtime/app-notice", deviceID), nil
}

// RuntimeAppNoticeAckTopic is the topic of the gateway's app-notice/v1
// acknowledgements to the device.
// GatewayHealthTopic is the topic of the gateway heartbeat for one runtime
// device (gateway-api/v3 Heartbeat Payload).
func GatewayHealthTopic(deviceID string) (string, error) {
	if err := validateMQTTDeviceID(deviceID); err != nil {
		return "", err
	}
	return fmt.Sprintf("ori/%s/gateway/health", deviceID), nil
}

func RuntimeAppNoticeAckTopic(deviceID string) (string, error) {
	if err := validateMQTTDeviceID(deviceID); err != nil {
		return "", err
	}
	return fmt.Sprintf("ori/%s/runtime/app-notice/ack", deviceID), nil
}

// DeviceIDFromRuntimeAppNoticeTopic is the device of an app-notice topic.
func DeviceIDFromRuntimeAppNoticeTopic(topic string) (string, error) {
	parts := strings.Split(topic, "/")
	if len(parts) != 4 || parts[0] != "ori" || parts[2] != "runtime" || parts[3] != "app-notice" {
		return "", fmt.Errorf("invalid runtime app-notice topic %q", topic)
	}
	if err := validateMQTTDeviceID(parts[1]); err != nil {
		return "", err
	}
	return parts[1], nil
}

// LanProposalTopic is the device's LAN proposal projection topic
// (gateway-api/v2 LAN Tier C Reply Relay).
func LanProposalTopic(deviceID string) (string, error) {
	if err := validateMQTTDeviceID(deviceID); err != nil {
		return "", err
	}
	return fmt.Sprintf("ori/%s/lan/proposal", deviceID), nil
}

// DeviceIDFromLanProposalTopic is the device of a LAN proposal topic.
func DeviceIDFromLanProposalTopic(topic string) (string, error) {
	parts := strings.Split(topic, "/")
	if len(parts) != 4 || parts[0] != "ori" || parts[2] != "lan" || parts[3] != "proposal" {
		return "", fmt.Errorf("invalid lan proposal topic %q", topic)
	}
	if err := validateMQTTDeviceID(parts[1]); err != nil {
		return "", err
	}
	return parts[1], nil
}

// LanDisclosureRequestTopic is the device's LAN disclosure request topic.
func LanDisclosureRequestTopic(deviceID string) (string, error) {
	if err := validateMQTTDeviceID(deviceID); err != nil {
		return "", err
	}
	return fmt.Sprintf("ori/%s/lan/disclosure/request", deviceID), nil
}

// LanReplyTopic is the device's LAN customer reply topic, on which the
// gateway relays an application's reply to the runtime.
func LanReplyTopic(deviceID string) (string, error) {
	if err := validateMQTTDeviceID(deviceID); err != nil {
		return "", err
	}
	return fmt.Sprintf("ori/%s/lan/reply", deviceID), nil
}

// LanDisclosureResponseTopicFilter subscribes to every disclosure response
// of the device.
func LanDisclosureResponseTopicFilter(deviceID string) (string, error) {
	if err := validateMQTTDeviceID(deviceID); err != nil {
		return "", err
	}
	return fmt.Sprintf("ori/%s/lan/disclosure/response/+", deviceID), nil
}

// LanDisclosureResponseRouting is the device and request_id a disclosure
// response topic names.
func LanDisclosureResponseRouting(topic string) (deviceID, requestID string, ok bool) {
	parts := strings.Split(topic, "/")
	if len(parts) != 6 || parts[0] != "ori" || parts[2] != "lan" || parts[3] != "disclosure" || parts[4] != "response" {
		return "", "", false
	}
	if validateMQTTDeviceID(parts[1]) != nil || validateMQTTRequestID(parts[5]) != nil {
		return "", "", false
	}
	return parts[1], parts[5], true
}

func EvidenceOutboundTopic(deviceID string) (string, error) {
	if err := validateMQTTDeviceID(deviceID); err != nil {
		return "", err
	}
	return fmt.Sprintf("ori/%s/evidence/outbound", deviceID), nil
}

func EvidenceOutboundAckTopic(deviceID string) (string, error) {
	if err := validateMQTTDeviceID(deviceID); err != nil {
		return "", err
	}
	return fmt.Sprintf("ori/%s/evidence/outbound/ack", deviceID), nil
}

func EvidenceInboundTopic(deviceID string) (string, error) {
	if err := validateMQTTDeviceID(deviceID); err != nil {
		return "", err
	}
	return fmt.Sprintf("ori/%s/evidence/inbound", deviceID), nil
}

func EvidenceInboundAckTopic(deviceID string) (string, error) {
	if err := validateMQTTDeviceID(deviceID); err != nil {
		return "", err
	}
	return fmt.Sprintf("ori/%s/evidence/inbound/ack", deviceID), nil
}

func DeviceIDFromEvidenceOutboundTopic(topic string) (string, error) {
	return deviceIDFromEvidenceTopic(topic, "outbound", false)
}

func DeviceIDFromEvidenceInboundAckTopic(topic string) (string, error) {
	return deviceIDFromEvidenceTopic(topic, "inbound", true)
}

func deviceIDFromEvidenceTopic(topic, direction string, ack bool) (string, error) {
	parts := strings.Split(topic, "/")
	want := 4
	if ack {
		want = 5
	}
	if len(parts) != want || parts[0] != "ori" || parts[2] != "evidence" || parts[3] != direction || (ack && parts[4] != "ack") {
		return "", fmt.Errorf("invalid evidence %s topic %q", direction, topic)
	}
	if err := validateMQTTDeviceID(parts[1]); err != nil {
		return "", err
	}
	return parts[1], nil
}

func TierCEnrichmentRequestTopic(deviceID string) (string, error) {
	if err := validateMQTTDeviceID(deviceID); err != nil {
		return "", err
	}
	return fmt.Sprintf("ori/%s/tier_c/enrichment/request", deviceID), nil
}

func TierCEnrichmentResponseTopic(deviceID string) (string, error) {
	if err := validateMQTTDeviceID(deviceID); err != nil {
		return "", err
	}
	return fmt.Sprintf("ori/%s/tier_c/enrichment/response", deviceID), nil
}

func DeviceIDFromRuntimeNodeHeartbeatTopic(topic string) (string, error) {
	parts := strings.Split(topic, "/")
	if len(parts) != 4 || parts[0] != "ori" || parts[2] != "runtime" || parts[3] != "heartbeat" {
		return "", fmt.Errorf("invalid runtime heartbeat topic %q", topic)
	}
	if err := validateMQTTDeviceID(parts[1]); err != nil {
		return "", err
	}
	return parts[1], nil
}

func DeviceIDFromTierCEnrichmentRequestTopic(topic string) (string, error) {
	parts := strings.Split(topic, "/")
	if len(parts) != 5 || parts[0] != "ori" || parts[2] != "tier_c" || parts[3] != "enrichment" || parts[4] != "request" {
		return "", fmt.Errorf("invalid tier c enrichment request topic %q", topic)
	}
	if err := validateMQTTDeviceID(parts[1]); err != nil {
		return "", err
	}
	return parts[1], nil
}

func ExportRequestTopic(deviceID string) (string, error) {
	if err := validateMQTTDeviceID(deviceID); err != nil {
		return "", err
	}
	return fmt.Sprintf("ori/%s/export/request", deviceID), nil
}

func ExportResponseTopic(deviceID string, requestID string) (string, error) {
	if err := validateMQTTDeviceID(deviceID); err != nil {
		return "", err
	}
	if err := validateMQTTRequestID(requestID); err != nil {
		return "", err
	}
	return fmt.Sprintf("ori/%s/export/response/%s", deviceID, requestID), nil
}

func ExportResponseTopicFilter(deviceID string) (string, error) {
	if err := validateMQTTDeviceID(deviceID); err != nil {
		return "", err
	}
	return fmt.Sprintf("ori/%s/export/response/+", deviceID), nil
}

// ValidEvidenceRoutingDeviceID applies the routing domain of an evidence
// artifact's device_id (evidence-exchange/v1, gateway-api/v1): 1 to 128
// Unicode scalar values, none of them a control character (general category
// Cc), a character with the Unicode White_Space property, "/", "+" or "#".
// The admission path, the store, and configuration share this one rule.
func ValidEvidenceRoutingDeviceID(deviceID string) bool {
	if deviceID == "" || !utf8.ValidString(deviceID) || utf8.RuneCountInString(deviceID) > 128 {
		return false
	}
	for _, r := range deviceID {
		// unicode.IsSpace is the Unicode White_Space property.
		if unicode.Is(unicode.Cc, r) || unicode.IsSpace(r) || r == '/' || r == '+' || r == '#' {
			return false
		}
	}
	return true
}

func validateMQTTDeviceID(deviceID string) error {
	if deviceID == "" {
		return fmt.Errorf("device_id must not be empty")
	}
	if strings.TrimSpace(deviceID) != deviceID {
		return fmt.Errorf("device_id must not contain leading or trailing whitespace")
	}
	if strings.ContainsAny(deviceID, "/+#|") {
		return fmt.Errorf("device_id must not contain MQTT topic separators, wildcards, or auth delimiters")
	}
	return nil
}

func validateMQTTRequestID(requestID string) error {
	if !ValidRoutingID(requestID) {
		return fmt.Errorf("request_id must be 1 to 128 ASCII letters, digits, '.', '_' or '-'")
	}
	return nil
}

// NewErrorResponse builds a reasoning error response: its error holds at most
// MaxErrorScalars scalars and its other free-form strings are empty, so it
// fits the Payload Size floor (gateway-api/v2).
func NewErrorResponse(requestID string, deviceID string, actionTier string, message string) ReasoningResponse {
	bounded := BoundedError(message)
	return ReasoningResponse{
		RequestID:      requestID,
		DeviceID:       deviceID,
		Text:           "",
		Model:          "",
		TokensUsed:     0,
		LatencyMS:      0,
		Confidence:     0,
		ActionTier:     actionTier,
		ProposedAction: nil,
		Error:          &bounded,
	}
}

func IsValidActionTier(tier string) bool {
	switch tier {
	case ActionTierA, ActionTierB, ActionTierC, ActionTierD:
		return true
	default:
		return false
	}
}

func ValidateRequest(req ReasoningRequest) error {
	if err := validateMQTTRequestID(req.RequestID); err != nil {
		return fmt.Errorf("request_id: %w", err)
	}
	if err := validateMQTTDeviceID(req.DeviceID); err != nil {
		return err
	}
	if req.Prompt == "" {
		return fmt.Errorf("prompt must not be empty")
	}
	if !IsValidActionTier(req.ActionTierHint) {
		return fmt.Errorf("action_tier_hint must be A, B, C, or D")
	}
	return nil
}

func ValidateResponseForRequest(req ReasoningRequest, resp ReasoningResponse) error {
	if req.RequestID != resp.RequestID {
		return fmt.Errorf("response request_id %q does not match request_id %q", resp.RequestID, req.RequestID)
	}
	if req.DeviceID != resp.DeviceID {
		return fmt.Errorf("response device_id %q does not match device_id %q", resp.DeviceID, req.DeviceID)
	}
	if !IsValidActionTier(resp.ActionTier) {
		return fmt.Errorf("action_tier must be A, B, C, or D")
	}
	return nil
}
