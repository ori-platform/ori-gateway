// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/contracts"
)

// promptRequest decodes a Tier 3 request's context the way the dispatcher
// does, so the prompt is built from what the runtime's JSON reads as.
func promptRequest(t *testing.T, contextJSON string) contracts.ReasoningRequest {
	t.Helper()
	req := validReasoningRequest()
	if err := json.Unmarshal([]byte(contextJSON), &req.Context); err != nil {
		t.Fatal(err)
	}
	return req
}

// TestPromptsNameEachReadingTimeByItsProducerTime holds both reasoning
// backends to gateway-api/v2's rendering rule: a not_reported time is named as
// when the value reached the runtime and an unknown one as of unstated basis,
// and neither is ever printed as timestamp_ms, the measured time.
func TestPromptsNameEachReadingTimeByItsProducerTime(t *testing.T) {
	const reached = "reached_runtime_at_ms: %d (when the value reached the runtime; when it was measured was not reported)"
	const unstated = "time_ms: %d (a time of unstated basis; not known to be when the value was measured)"
	cases := []struct {
		name    string
		context string
		want    []string
		absent  []string
	}{
		{
			name: "reported",
			context: `{"value":8.2,"unit":"A","timestamp":1717000000000,"producer_time":"reported",` +
				`"history":[{"value":8.1,"timestamp":1716999990000,"received_at_ms":1716999990400,"producer_time":"reported"}]}`,
			want:   []string{"timestamp_ms: 1717000000000", "- value: 8.1, timestamp_ms: 1716999990000, received_at_ms: 1716999990400"},
			absent: []string{"reached_runtime_at_ms", "unstated basis"},
		},
		{
			name: "not_reported",
			context: `{"value":8.2,"unit":"A","timestamp":1717000000480,"producer_time":"not_reported",` +
				`"history":[{"value":8.1,"timestamp":1717000000480,"received_at_ms":1717000000483,"producer_time":"not_reported"}]}`,
			want: []string{
				strings.Replace(reached, "%d", "1717000000480", 1) + "\n",
				"- value: 8.1, " + strings.Replace(reached, "%d", "1717000000480", 1) + ", received_at_ms: 1717000000483",
			},
			absent: []string{"timestamp_ms", "unstated basis"},
		},
		{
			name: "not_reported with no receipt reads unknown",
			context: `{"value":8.2,"unit":"A","timestamp":1717000000480,"producer_time":"unknown",` +
				`"history":[{"value":8.1,"timestamp":1717000000480,"producer_time":"not_reported"}]}`,
			want:   []string{"- value: 8.1, " + strings.Replace(unstated, "%d", "1717000000480", 1)},
			absent: []string{"timestamp_ms", "reached_runtime_at_ms"},
		},
		{
			name: "unknown",
			context: `{"value":8.2,"unit":"A","timestamp":1717000000015,"producer_time":"unknown",` +
				`"history":[{"value":8.1,"timestamp":1717000000004,"received_at_ms":1717000000004,"producer_time":"unknown"}]}`,
			want:   []string{strings.Replace(unstated, "%d", "1717000000015", 1) + "\n", "- value: 8.1, " + strings.Replace(unstated, "%d", "1717000000004", 1)},
			absent: []string{"timestamp_ms", "reached_runtime_at_ms"},
		},
		{
			name: "absent from a runtime that predates the member",
			context: `{"value":8.2,"unit":"A","timestamp":1717000000015,` +
				`"history":[{"value":8.1,"timestamp":1717000000004,"received_at_ms":1717000000004}]}`,
			want:   []string{strings.Replace(unstated, "%d", "1717000000015", 1) + "\n", "- value: 8.1, " + strings.Replace(unstated, "%d", "1717000000004", 1)},
			absent: []string{"timestamp_ms", "reached_runtime_at_ms"},
		},
		{
			name: "outside the three or of another JSON type",
			context: `{"value":8.2,"unit":"A","timestamp":1717000000015,"producer_time":"measured",` +
				`"history":[{"value":8.1,"timestamp":1717000000004,"received_at_ms":1717000000004,"producer_time":7}]}`,
			want:   []string{strings.Replace(unstated, "%d", "1717000000015", 1) + "\n", "- value: 8.1, " + strings.Replace(unstated, "%d", "1717000000004", 1)},
			absent: []string{"timestamp_ms", "reached_runtime_at_ms"},
		},
	}
	builders := map[string]func(contracts.ReasoningRequest) string{
		"cloud":     buildCloudPrompt,
		"llama.cpp": buildLlamaCppPrompt,
	}
	for _, tc := range cases {
		for backend, build := range builders {
			t.Run(backend+"/"+tc.name, func(t *testing.T) {
				prompt := build(promptRequest(t, tc.context))
				for _, want := range tc.want {
					if !strings.Contains(prompt, want) {
						t.Errorf("prompt lacks %q:\n%s", want, prompt)
					}
				}
				for _, absent := range tc.absent {
					if strings.Contains(prompt, absent) {
						t.Errorf("prompt holds %q:\n%s", absent, prompt)
					}
				}
			})
		}
	}
}
