// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package broker

const (
	QoSHeartbeat = 0
	QoSReasoning = 1
	// QoSPosture is gateway-api/v2's QoS for a runtime posture record.
	QoSPosture = 1
	// QoSAlertDelivery is gateway-api/v2's QoS for an alert-delivery record
	// and its acknowledgement.
	QoSAlertDelivery = 1
)
