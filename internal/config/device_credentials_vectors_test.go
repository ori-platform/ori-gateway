// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/specvectors"
	"gopkg.in/yaml.v3"
)

// deviceCredentialsPins are the device-credentials cases the loader does not
// yet satisfy.
var deviceCredentialsPins = map[string]configPin{}

type deviceCredentialsCase struct {
	Name    string         `json:"name"`
	Note    string         `json:"note"`
	Gateway map[string]any `json:"gateway"`
	Valid   bool           `json:"valid"`
	Rule    string         `json:"rule"`
}

// TestDeviceCredentialsVectors loads every gateway-config/v3 device-credentials
// case through Load, its gateway section as written in a file whose other
// keys hold values they accept. A refused case is refused under exactly its
// rule, and its refusal names no variable the case wrote.
func TestDeviceCredentialsVectors(t *testing.T) {
	raw, err := specvectors.Read("gateway-config/vectors/device-credentials-v3.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Contract    string                  `json:"contract"`
		Section     string                  `json:"section"`
		Description string                  `json:"description"`
		Cases       []deviceCredentialsCase `json:"cases"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&corpus); err != nil {
		t.Fatalf("decode corpus: %v", err)
	}
	if corpus.Contract != "gateway-config/v3" || corpus.Section != "gateway.auth" || len(corpus.Cases) == 0 {
		t.Fatalf("unexpected corpus %q %q with %d cases", corpus.Contract, corpus.Section, len(corpus.Cases))
	}
	names := make([]string, 0, len(corpus.Cases))
	rules := map[string]bool{}
	for _, tc := range corpus.Cases {
		names = append(names, tc.Name)
		if !tc.Valid {
			rules[tc.Rule] = true
		}
	}
	checkConfigPinsExist(t, deviceCredentialsPins, names)
	for _, rule := range []string{RuleDeviceSecretsMismatch, RuleDeviceSecretIncomplete, RuleDeviceSecretShared} {
		if !rules[rule] {
			t.Errorf("the corpus refuses nothing under %s", rule)
		}
	}
	for _, tc := range corpus.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			gateway := map[string]any{"broker_url": "tcp://127.0.0.1:1883", "state_directory": "/var/lib/ori-gateway/state"}
			maps.Copy(gateway, tc.Gateway)
			document, err := yaml.Marshal(map[string]any{"gateway": gateway, "provider": map[string]any{"name": "echo"}})
			if err != nil {
				t.Fatal(err)
			}
			_, err = Load(writeConfig(t, string(document)))
			observed := ""
			var refusal *DeviceSecretRuleError
			switch {
			case tc.Valid && err != nil:
				observed = "refused: " + err.Error()
			case !tc.Valid && !errors.As(err, &refusal):
				observed = "not refused under a device secret rule: " + errString(err)
			case !tc.Valid && refusal.Rule != tc.Rule:
				observed = "refused " + refusal.Rule + ", want " + tc.Rule
			case !tc.Valid:
				for _, name := range writtenSecretNames(tc.Gateway) {
					if strings.Contains(err.Error(), name) {
						observed = "the refusal repeats a variable name the case wrote"
					}
				}
			}
			checkConfigPin(t, deviceCredentialsPins, tc.Name, observed)
		})
	}
}

// writtenSecretNames are the trimmed, non-empty names a case's
// gateway.auth.devices entries write.
func writtenSecretNames(gateway map[string]any) []string {
	auth, _ := gateway["auth"].(map[string]any)
	devices, _ := auth["devices"].(map[string]any)
	var out []string
	for _, entry := range devices {
		fields, _ := entry.(map[string]any)
		for _, value := range fields {
			if name, ok := value.(string); ok && strings.TrimSpace(name) != "" {
				out = append(out, strings.TrimSpace(name))
			}
		}
	}
	return out
}

func errString(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}
