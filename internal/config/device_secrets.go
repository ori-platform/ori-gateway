// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// The device secret rules of gateway-config/v3 gateway.auth, in the order the
// contract judges them. A configuration is refused for the first it breaks.
const (
	RuleDeviceSecretsMismatch  = "device_secrets_mismatch"
	RuleDeviceSecretIncomplete = "device_secret_incomplete"
	RuleDeviceSecretShared     = "device_secret_shared"
)

// DeviceSecretRuleError refuses a configuration under one device secret rule.
// Its text names the rule, never a device's variable name or value.
type DeviceSecretRuleError struct {
	Rule   string
	detail string
}

func (e *DeviceSecretRuleError) Error() string {
	return fmt.Sprintf("gateway.auth.devices refused (%s): %s", e.Rule, e.detail)
}

func deviceSecretRefusal(rule, detail string) error {
	return &DeviceSecretRuleError{Rule: rule, detail: detail}
}

// deviceEntryKeys are the keys an entry of gateway.auth.devices defines.
var deviceEntryKeys = map[string]bool{"secret_env": true, "previous_secret_env": true}

// normalizeGatewayAuth holds every name with its surrounding whitespace
// removed: every character with the Unicode White_Space property, which
// strings.TrimSpace removes.
func normalizeGatewayAuth(auth GatewayAuthConfig) GatewayAuthConfig {
	if auth.Devices == nil {
		return GatewayAuthConfig{}
	}
	devices := make(map[string]DeviceSecretEnvs, len(auth.Devices))
	for device, entry := range auth.Devices {
		devices[device] = DeviceSecretEnvs{
			SecretEnv:         strings.TrimSpace(entry.SecretEnv),
			PreviousSecretEnv: strings.TrimSpace(entry.PreviousSecretEnv),
		}
	}
	return GatewayAuthConfig{Devices: devices}
}

// checkDeviceSecrets applies the device secret rules, in order, to names held
// trimmed: device_secrets_mismatch, device_secret_incomplete, then
// device_secret_shared.
func checkDeviceSecrets(deviceIDs []string, devices map[string]DeviceSecretEnvs) error {
	listed := make(map[string]bool, len(deviceIDs))
	for _, device := range deviceIDs {
		listed[device] = true
	}
	mismatch := devices == nil || len(devices) != len(listed)
	for device := range devices {
		mismatch = mismatch || !listed[device]
	}
	if mismatch {
		return deviceSecretRefusal(RuleDeviceSecretsMismatch, "gateway.auth.devices must hold exactly one entry for each gateway.device_ids entry")
	}
	for _, device := range deviceIDs {
		if devices[device].SecretEnv == "" {
			return deviceSecretRefusal(RuleDeviceSecretIncomplete, "every entry of gateway.auth.devices names its secret_env")
		}
	}
	seen := map[string]bool{}
	for _, device := range deviceIDs {
		for _, name := range devices[device].Names() {
			if seen[name] {
				return deviceSecretRefusal(RuleDeviceSecretShared, "no two names of gateway.auth.devices are equal")
			}
			seen[name] = true
		}
	}
	return nil
}

// checkDeviceEntriesShape applies rules unknown_gateway_key (first) and
// wrong_type to gateway.auth.devices as written: devices is a mapping, each
// key a string, each entry a mapping holding only secret_env and
// previous_secret_env, each a string. A merge key is a key that is not a
// string. auth is the gateway.auth mapping, or nil.
func checkDeviceEntriesShape(auth *yaml.Node, rule string) error {
	devices := resolveAlias(mappingValue(auth, "devices"))
	if devices == nil {
		return nil
	}
	if devices.Kind != yaml.MappingNode {
		if rule == RuleWrongType {
			return brokerRefusal(RuleWrongType, "gateway.auth.devices must be a mapping")
		}
		return nil
	}
	for i := 0; i+1 < len(devices.Content); i += 2 {
		key, entry := resolveAlias(devices.Content[i]), resolveAlias(devices.Content[i+1])
		if key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str" {
			// Not an entry: a key that is not a string, a merge key among
			// them, is refused wrong_type, and what it holds is not judged.
			if rule == RuleWrongType {
				return brokerRefusal(RuleWrongType, "a key of gateway.auth.devices must be a string")
			}
			continue
		}
		if entry.Kind != yaml.MappingNode {
			if rule == RuleWrongType {
				return brokerRefusal(RuleWrongType, "an entry of gateway.auth.devices must be a mapping")
			}
			continue
		}
		for j := 0; j+1 < len(entry.Content); j += 2 {
			k := resolveAlias(entry.Content[j])
			switch {
			case rule == RuleUnknownGatewayKey && (k.Kind != yaml.ScalarNode || k.ShortTag() != "!!str" || !deviceEntryKeys[k.Value]):
				// The key is not repeated: an unknown key may hold a credential.
				return brokerRefusal(RuleUnknownGatewayKey, "an entry of gateway.auth.devices holds a key this version does not define")
			case rule == RuleWrongType:
				if err := checkStringNode(entry.Content[j+1], "gateway.auth.devices."+k.Value); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// deviceSecretNames gives each name an entry of gateway.auth.devices holds,
// as written and trimmed, under the key gateway.auth.devices.<device>.<key>:
// a key that is absent or written empty names nothing (neither has a
// default), and neither does one whose value is not a string.
func deviceSecretNames(doc *yaml.Node) []SecretKey {
	devices := resolveAlias(mappingValue(mappingValue(mappingValue(documentRoot(doc), "gateway"), "auth"), "devices"))
	if devices == nil || devices.Kind != yaml.MappingNode {
		return nil
	}
	var out []SecretKey
	for i := 0; i+1 < len(devices.Content); i += 2 {
		key := resolveAlias(devices.Content[i])
		if key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str" {
			continue
		}
		for _, field := range []string{"previous_secret_env", "secret_env"} {
			if env := writtenName(doc, "", "gateway", "auth", "devices", key.Value, field); env != "" {
				out = append(out, SecretKey{Key: deviceSecretKey(key.Value, field), Env: env})
			}
		}
	}
	return out
}

// deviceSecretKey is the secret key of one device's field.
func deviceSecretKey(device, field string) string {
	return "gateway.auth.devices." + device + "." + field
}

// isDeviceSecretKey reports whether key names a field of gateway.auth.devices.
func isDeviceSecretKey(key string) bool {
	return strings.HasPrefix(key, "gateway.auth.devices.")
}
