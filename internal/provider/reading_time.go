// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"fmt"

	"github.com/ori-platform/ori-gateway/internal/contracts"
)

// timeLabel renders a reading's time into a Tier 3 prompt under its
// producer_time, as gateway-api/v2 requires: a reported time is the
// measurement's, a not_reported time is named as when the value reached the
// runtime, and an unknown time as of unstated basis. Neither of the last two
// is ever presented as when the value was measured, or under a name that says
// so.
func timeLabel(basis contracts.ProducerTime, ms int64) string {
	switch basis {
	case contracts.ProducerTimeReported:
		return fmt.Sprintf("timestamp_ms: %d", ms)
	case contracts.ProducerTimeNotReported:
		return fmt.Sprintf("reached_runtime_at_ms: %d (when the value reached the runtime; when it was measured was not reported)", ms)
	default:
		return fmt.Sprintf("time_ms: %d (a time of unstated basis; not known to be when the value was measured)", ms)
	}
}

// historyPointLine renders one history point of a Tier 3 request.
func historyPointLine(point contracts.HistoryPoint) string {
	line := fmt.Sprintf("- value: %g, %s", point.Value, timeLabel(point.TimeBasis(), point.Timestamp))
	if point.ReceivedAtMS > 0 {
		line += fmt.Sprintf(", received_at_ms: %d", point.ReceivedAtMS)
	}
	return line + "\n"
}
