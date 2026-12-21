// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/specvectors"
	"gopkg.in/yaml.v3"
)

// stateDirectoryRuleMessages names the refusal each corpus rule must produce,
// so a vector cannot pass because another rule refused it.
//
// Under gateway-config/v3 authentication is always on, so required_under_auth,
// required_under_posture and required are one refusal.
var stateDirectoryRuleMessages = map[string]string{
	"required_under_auth":           "gateway.state_directory is required in every configuration",
	"absolute":                      "gateway.state_directory must be an absolute path",
	"separate_from_evidence_queues": "gateway.state_directory must be separate from the evidence queue directories",
	"required_under_posture":        "gateway.state_directory is required in every configuration",
	"required":                      "gateway.state_directory is required in every configuration",
}

// TestStateDirectoryVectors loads every gateway-config/v2 state-directory
// vector through Load: a valid case must yield exactly the corpus's effective
// state directory, and a refused case must be refused for its rule.
func TestStateDirectoryVectors(t *testing.T) {
	raw, err := specvectors.Read("gateway-config/vectors/state-directory-v2.json")
	if err != nil {
		t.Fatalf("the gateway-config state-directory vectors are required at gateway-config/vectors/state-directory-v2.json: %v", err)
	}
	var doc struct {
		Contract string `json:"contract"`
		Note     string `json:"note"`
		Cases    []struct {
			Name           string  `json:"name"`
			AuthEnabled    bool    `json:"auth_enabled"`
			PostureKeys    bool    `json:"posture_keys_configured"`
			StateDirectory *string `json:"state_directory"`
			Evidence       struct {
				Enabled              bool   `json:"enabled"`
				QueueDirectory       string `json:"queue_directory"`
				ReturnQueueDirectory string `json:"return_queue_directory"`
			} `json:"evidence"`
			Valid     bool    `json:"valid"`
			Effective *string `json:"effective"`
			Rule      string  `json:"rule"`
		} `json:"cases"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&doc); err != nil {
		t.Fatalf("decode corpus: %v", err)
	}
	if len(doc.Cases) == 0 {
		t.Fatal("the corpus has no cases")
	}
	var names []string
	for _, tc := range doc.Cases {
		names = append(names, tc.Name)
	}
	checkConfigPinsExist(t, stateDirectoryPins, names)
	seen := map[string]bool{}
	for _, tc := range doc.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			gateway := map[string]any{
				"broker_url": "tcp://localhost:1883",
				"device_ids": []string{"site-a-edge-01"},
				"auth":       map[string]any{"enabled": tc.AuthEnabled},
			}
			if tc.StateDirectory != nil {
				gateway["state_directory"] = *tc.StateDirectory
			}
			doc := map[string]any{
				"gateway":  gateway,
				"provider": map[string]any{"name": "echo"},
				"evidence": map[string]any{
					"enabled":                tc.Evidence.Enabled,
					"queue_directory":        tc.Evidence.QueueDirectory,
					"return_queue_directory": tc.Evidence.ReturnQueueDirectory,
					"endpoint_env":           "ORI_EVIDENCE_ENDPOINT",
					"client_id_env":          "ORI_EVIDENCE_CLIENT_ID",
					"secret_env":             "ORI_EVIDENCE_INGEST_SECRET",
				},
			}
			if tc.PostureKeys {
				// One admitted posture key for the configured device: the
				// runtime-posture/v1 corpus's test key A.
				doc["posture"] = map[string]any{"runtime_keys": map[string]any{
					"site-a-edge-01": "ed25519:oFP5/R2BLrQvip3Z6l5J5a58h78zb4/t09QGmWKEJhs=",
				}}
			}
			document, err := yaml.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(writeConfig(t, string(withDeviceSecrets(t, document))))
			observed := ""
			var refusal *BrokerRuleError
			authDisabled := errors.As(err, &refusal) && refusal.Rule == RuleAuthDisabled
			switch {
			case !tc.AuthEnabled && tc.Valid:
				// gateway-config/v3 gateway.auth: the corpus is v2's, and a
				// valid case with auth_enabled false is refused auth_disabled
				// here.
				if !authDisabled {
					observed = fmt.Sprintf("Load = %v, want refused for %s", err, RuleAuthDisabled)
				}
			case !tc.AuthEnabled && authDisabled:
				// A refused case with auth_enabled false may be refused under
				// its own rule or under auth_disabled.
			case !tc.Valid:
				want, known := stateDirectoryRuleMessages[tc.Rule]
				switch {
				case err == nil:
					observed = "accepted, want refused for " + tc.Rule
				case !known:
					observed = "refused for a rule this test names no message for: " + tc.Rule
				case !strings.Contains(err.Error(), want):
					observed = fmt.Sprintf("refused for another rule: %v", err)
				}
			default:
				switch {
				case err != nil:
					observed = fmt.Sprintf("refused: %v", err)
				case tc.Effective == nil:
					t.Fatal("a valid case names no effective state directory")
				case cfg.Gateway.StateDirectory != *tc.Effective:
					observed = fmt.Sprintf("state directory = %q, corpus = %q", cfg.Gateway.StateDirectory, *tc.Effective)
				}
			}
			checkConfigPin(t, stateDirectoryPins, tc.Name, observed)
			if observed == "" && !tc.Valid {
				seen[tc.Rule] = true
			}
		})
	}
	for rule := range stateDirectoryRuleMessages {
		if !seen[rule] {
			t.Errorf("no corpus case exercises rule %s", rule)
		}
	}
}
