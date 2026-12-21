// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/posture"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// orderedPins keeps runtime_keys in the order the corpus writes them, so the
// YAML document lists them that way and the code-point order is the
// loader's own.
type orderedPins struct {
	keys   []string
	values []string
}

func (o *orderedPins) UnmarshalJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if _, err := decoder.Token(); err != nil {
		return err
	}
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return err
		}
		var value string
		if err := decoder.Decode(&value); err != nil {
			return err
		}
		o.keys = append(o.keys, key.(string))
		o.values = append(o.values, value)
	}
	_, err := decoder.Token()
	return err
}

// TestPostureConfigVectors loads every runtime-posture/v1 config case: a
// valid case loads with exactly its pins, and a refused case is refused for
// its rule.
func TestPostureConfigVectors(t *testing.T) {
	raw, err := specvectors.Read("runtime-posture/vectors/posture-v1.json")
	if err != nil {
		t.Fatalf("the runtime-posture vectors are required: %v", err)
	}
	var corpus struct {
		Config []struct {
			Name           string      `json:"name"`
			DeviceIDs      []string    `json:"device_ids"`
			RuntimeKeys    orderedPins `json:"runtime_keys"`
			StateDirectory *string     `json:"state_directory"`
			Valid          bool        `json:"valid"`
			Rule           string      `json:"rule"`
		} `json:"config"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	if len(corpus.Config) == 0 {
		t.Fatal("the corpus has no config cases")
	}
	seen := map[string]bool{}
	for _, tc := range corpus.Config {
		t.Run(tc.Name, func(t *testing.T) {
			var doc strings.Builder
			doc.WriteString("gateway:\n  broker_url: tcp://localhost:1883\n  device_ids:\n")
			for _, id := range tc.DeviceIDs {
				fmt.Fprintf(&doc, "    - %s\n", strconv.Quote(id))
			}
			if tc.StateDirectory != nil {
				fmt.Fprintf(&doc, "  state_directory: %s\n", strconv.Quote(*tc.StateDirectory))
			}
			doc.WriteString("provider:\n  name: echo\n")
			if len(tc.RuntimeKeys.keys) > 0 {
				doc.WriteString("posture:\n  runtime_keys:\n")
				for i, key := range tc.RuntimeKeys.keys {
					fmt.Fprintf(&doc, "    %s: %s\n", strconv.Quote(key), strconv.Quote(tc.RuntimeKeys.values[i]))
				}
			}
			cfg, err := Load(writeConfig(t, string(withDeviceSecrets(t, []byte(doc.String())))))
			if tc.Valid {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				if len(cfg.Posture.RuntimeKeys) != len(tc.RuntimeKeys.keys) {
					t.Fatalf("%d pins loaded, corpus %d", len(cfg.Posture.RuntimeKeys), len(tc.RuntimeKeys.keys))
				}
				for i, device := range tc.RuntimeKeys.keys {
					want, rule := posture.ParsePin(tc.RuntimeKeys.values[i])
					if rule != "" || cfg.Posture.RuntimeKeys[device] != want {
						t.Fatalf("pin for %s not loaded as written", device)
					}
				}
				return
			}
			if err == nil {
				t.Fatalf("accepted, want refused for %s", tc.Rule)
			}
			var pinErr *posture.PinError
			switch {
			case tc.Rule == "required_under_posture":
				// Authentication is always on (gateway-config/v3
				// gateway.auth), so the state directory is required whatever
				// else is configured: one refusal.
				if !strings.Contains(err.Error(), "gateway.state_directory is required in every configuration") {
					t.Fatalf("refused for another rule: %v", err)
				}
			case tc.Rule == "required":
				if !strings.Contains(err.Error(), "gateway.state_directory is required in every configuration") {
					t.Fatalf("refused for another rule: %v", err)
				}
			case !errors.As(err, &pinErr):
				t.Fatalf("refused, not under a posture rule: %v", err)
			case pinErr.Rule != tc.Rule:
				t.Fatalf("refused for %s, want %s", pinErr.Rule, tc.Rule)
			}
			seen[tc.Rule] = true
		})
	}
	for _, rule := range []string{posture.RuleUnknownDevice, posture.RuleMalformedKey, posture.RuleInadmissibleKey, posture.RuleDuplicateKey, "required_under_posture", "required"} {
		if !seen[rule] {
			t.Errorf("no corpus case exercises rule %s", rule)
		}
	}
}
