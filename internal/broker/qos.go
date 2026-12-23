// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package broker

const (
	QoSHeartbeat = 0
	QoSReasoning = 1
	// QoSPosture is gateway-api/v2's QoS for a runtime posture record.
	QoSPosture = 1
	// QoSNodeState is gateway-api/v2's QoS for a runtime node-state record.
	QoSNodeState = 1
	// QoSAlertDelivery is gateway-api/v2's QoS for an alert-delivery record
	// and its acknowledgement.
	QoSAlertDelivery = 1
	// QoSAppNotice is app-notice/v1's QoS for a notice and its
	// acknowledgement.
	QoSAppNotice = 1
	// QoSLan is gateway-api/v2's QoS for every LAN Tier C Reply Relay topic.
	QoSLan = 1
	// QoSRelay is gateway-api/v3's QoS for a relay batch and its
	// acceptance.
	QoSRelay = 1
)
