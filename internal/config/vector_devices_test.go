// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// vectorDeviceSecretPrefix names the variables withDeviceSecrets gives a
// device a v2-era corpus case writes no secret for. No corpus names a
// variable with this prefix, so a generated name never meets a case's own.
const vectorDeviceSecretPrefix = "ORI_VECTOR_DEVICE_SECRET_"

// withDeviceSecrets carries a gateway-config/v2-shaped corpus document into
// gateway-config/v3's gateway.auth, through addDeviceSecrets. The document is
// re-marshalled as YAML, so it must not rely on anchors, merge keys or a
// float's written form; a document that does not decode as a mapping is
// returned as it is.
func withDeviceSecrets(t *testing.T, document []byte) []byte {
	t.Helper()
	var doc map[string]any
	if err := yaml.Unmarshal(document, &doc); err != nil || doc == nil {
		return document
	}
	if !addDeviceSecrets(doc) {
		return document
	}
	out, err := yaml.Marshal(doc)
	if err != nil {
		t.Fatalf("re-marshal the corpus document: %v", err)
	}
	return out
}

// v2DefaultSecretEnv is gateway-config/v2's default for
// gateway.auth.shared_secret_env. gateway-config/v3 has no default.
const v2DefaultSecretEnv = "GATEWAY_SHARED_SECRET"

// reliesOnV2DefaultSecret reports whether a v2-era corpus case's verdict
// rests on v2's default secret name: its gateway.auth writes no
// shared_secret_env, and a value anywhere in the document names the default.
// gateway-config/v3 gateway.auth: such a case sets no secret name here, so it
// is refused device_secrets_mismatch (or, where it disables authentication,
// auth_disabled), never under the rule its corpus names for the default.
func reliesOnV2DefaultSecret(doc map[string]any) bool {
	if gateway, ok := doc["gateway"].(map[string]any); ok {
		if auth, ok := gateway["auth"].(map[string]any); ok {
			if _, written := auth["shared_secret_env"]; written {
				return false
			}
		}
	}
	return namesValue(doc, v2DefaultSecretEnv)
}

func namesValue(value any, want string) bool {
	switch v := value.(type) {
	case string:
		return strings.TrimSpace(v) == want
	case map[string]any:
		for _, inner := range v {
			if namesValue(inner, want) {
				return true
			}
		}
	case []any:
		for _, inner := range v {
			if namesValue(inner, want) {
				return true
			}
		}
	}
	return false
}

// v2DefaultSecretVerdict is the observed mismatch, or "", for a case
// reliesOnV2DefaultSecret selects: it must be refused device_secrets_mismatch.
func v2DefaultSecretVerdict(err error) string {
	var refusal *DeviceSecretRuleError
	if !errors.As(err, &refusal) || refusal.Rule != RuleDeviceSecretsMismatch {
		return fmt.Sprintf("Load = %v, want refused for %s: v3 has no default secret name", err, RuleDeviceSecretsMismatch)
	}
	return ""
}

// addDeviceSecrets gives gateway-config/v3's gateway.auth.devices one entry
// for each device a v2-era corpus document's gateway section lists
// (gateway-api/v3 per-device credentials). The first device takes the v2
// shared_secret_env and previous_shared_secret_env the case writes, whose v2
// keys are removed; every other secret name is generated. A document that
// relies on v2's default secret name (reliesOnV2DefaultSecret) loses only
// v2's previous_shared_secret_env and gains no entry. One whose gateway
// or gateway.auth is not a mapping, that already writes gateway.auth.devices,
// or that lists no device or a device that is not a string, is left as it is,
// so the case's own rule still decides it. It reports whether it changed the
// document.
func addDeviceSecrets(doc map[string]any) bool {
	gateway, ok := doc["gateway"].(map[string]any)
	if !ok {
		return false
	}
	if reliesOnV2DefaultSecret(doc) {
		// No name to carry: drop v2's keys, which this version refuses, and
		// write no entry.
		auth, ok := gateway["auth"].(map[string]any)
		if !ok {
			return false
		}
		_, had := auth["previous_shared_secret_env"]
		delete(auth, "previous_shared_secret_env")
		return had
	}
	var ids []any
	switch list := gateway["device_ids"].(type) {
	case []any:
		ids = list
	case []string:
		for _, id := range list {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return false
	}
	auth := map[string]any{}
	if raw, present := gateway["auth"]; present {
		var ok bool
		if auth, ok = raw.(map[string]any); !ok {
			return false
		}
	}
	if _, present := auth["devices"]; present {
		return false
	}
	devices := map[string]any{}
	for i, raw := range ids {
		id, ok := raw.(string)
		if !ok {
			return false
		}
		entry := map[string]any{"secret_env": fmt.Sprintf("%s%d", vectorDeviceSecretPrefix, i)}
		if i == 0 {
			if shared, ok := auth["shared_secret_env"]; ok {
				entry["secret_env"] = shared
			}
			if previous, ok := auth["previous_shared_secret_env"]; ok {
				entry["previous_secret_env"] = previous
			}
		}
		devices[id] = entry
	}
	delete(auth, "shared_secret_env")
	delete(auth, "previous_shared_secret_env")
	auth["devices"] = devices
	gateway["auth"] = auth
	return true
}
