// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package heartbeat

import (
	"fmt"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
)

// heartbeatRequestID is the heartbeat's empty request_id: it answers no
// request.
const heartbeatRequestID = ""

// SignHeartbeat attaches the HMAC envelope of deviceID's heartbeat, signed
// under that device's secret with deviceID in its signing input
// (gateway-api/v3 Heartbeat Auth Envelope).
func SignHeartbeat(beat contracts.Heartbeat, deviceID string, creds *mqttauth.Credentials) (contracts.Heartbeat, error) {
	if creds == nil {
		return contracts.Heartbeat{}, fmt.Errorf("heartbeat auth credentials must not be nil")
	}
	if deviceID == "" {
		return contracts.Heartbeat{}, fmt.Errorf("heartbeat must name its device")
	}
	if beat.TimestampMS <= 0 {
		return contracts.Heartbeat{}, fmt.Errorf("heartbeat timestamp_ms must be positive")
	}
	beat.Auth = nil
	auth, err := creds.Sign(beat, contracts.HeartbeatMessageType, deviceID, heartbeatRequestID, beat.TimestampMS)
	if err != nil {
		return contracts.Heartbeat{}, err
	}
	beat.Auth = &auth
	return beat, nil
}
