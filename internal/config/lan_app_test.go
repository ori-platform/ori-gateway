// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

// lanAppPin returns an admissible ed25519: pin for a key derived from seed.
func lanAppPin(seed byte) string {
	key := ed25519.NewKeyFromSeed(bytesOf(seed, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	return "ed25519:" + base64.StdEncoding.EncodeToString(key)
}

func bytesOf(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

// lanAppNegated returns the pin of the same key with bit 255 set: a
// different encoding of the same recognised key.
func lanAppNegated(pin string) string {
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(pin, "ed25519:"))
	raw[31] ^= 0x80
	return "ed25519:" + base64.StdEncoding.EncodeToString(raw)
}

// identityPin is the encoding of the identity point, a small-order key that
// ed25519-key-admission/v1 refuses.
var identityPin = "ed25519:" + base64.StdEncoding.EncodeToString(append([]byte{1}, make([]byte, 31)...))

func lanAppDocument(lanApp string, extra string) string {
	return `gateway:
  broker_url: "tcp://localhost:1883"
  device_ids: ["edge-01", "edge-02"]
  auth:
    devices:
      edge-01: {secret_env: ORI_GATEWAY_SECRET_EDGE_01}
      edge-02: {secret_env: ORI_GATEWAY_SECRET_EDGE_02}
  state_directory: "/var/lib/ori-gateway/state"
provider:
  name: echo
` + extra + lanApp
}

const lanAppEnabledBase = `lan_app:
  enabled: true
  listen_addr: "192.168.1.10:8443"
  site_id: "site-a"
  gateway_id: "gateway-a"
  device_id: "edge-01"
  certificate_file: "/etc/ori-gateway/lan-cert.pem"
  private_key_file: "/etc/ori-gateway/lan-key.pem"
`

func loadLanApp(t *testing.T, document string) (Config, error) {
	t.Helper()
	return Load(writeConfig(t, document))
}

func TestLanAppAbsentOrDisabledIsNotValidated(t *testing.T) {
	for name, section := range map[string]string{
		"absent":   "",
		"null":     "lan_app: null\n",
		"disabled": "lan_app:\n  enabled: false\n  listen_addr: 7\n  device_id: nowhere\n  pairing_grant_key: {key_id: \"\"}\n",
		"default":  "lan_app:\n  site_id: [not, a, string]\n",
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := loadLanApp(t, lanAppDocument(section, ""))
			if err != nil {
				t.Fatalf("a disabled lan_app must not be validated: %v", err)
			}
			if cfg.LanApp.Enabled {
				t.Fatal("lan_app is off by default")
			}
		})
	}
}

func TestLanAppEnabledLoads(t *testing.T) {
	grant, timeKey := lanAppPin(1), lanAppPin(2)
	cfg, err := loadLanApp(t, lanAppDocument(lanAppEnabledBase+
		"  pairing_grant_key: {key_id: \"grant-1\", public_key: \""+grant+"\"}\n"+
		"  time_assertion_key: {key_id: \"time-1\", public_key: \""+timeKey+"\"}\n", ""))
	if err != nil {
		t.Fatal(err)
	}
	got := cfg.LanApp
	if !got.Enabled || got.ListenAddr != "192.168.1.10:8443" || got.SiteID != "site-a" || got.GatewayID != "gateway-a" ||
		got.DeviceID != "edge-01" || got.CertificateFile != "/etc/ori-gateway/lan-cert.pem" || got.PrivateKeyFile != "/etc/ori-gateway/lan-key.pem" {
		t.Fatalf("lan_app = %+v", got)
	}
	if got.PairingGrantKey == nil || got.PairingGrantKey.KeyID != "grant-1" || got.TimeAssertionKey == nil || got.TimeAssertionKey.KeyID != "time-1" {
		t.Fatalf("anchors = %+v %+v", got.PairingGrantKey, got.TimeAssertionKey)
	}
}

// TestLanAppLoadRules holds each load rule, and the order between them: a
// configuration that breaks two rules is refused for the earlier one.
func TestLanAppLoadRules(t *testing.T) {
	grant, timeKey, runtimeKey := lanAppPin(1), lanAppPin(2), lanAppPin(3)
	replace := func(key, value string) string {
		lines := strings.Split(lanAppEnabledBase, "\n")
		for i, line := range lines {
			if strings.HasPrefix(line, "  "+key+":") {
				lines[i] = "  " + key + ": " + value
			}
		}
		return strings.Join(lines, "\n")
	}
	drop := func(key string) string {
		lines := strings.Split(lanAppEnabledBase, "\n")
		out := lines[:0]
		for _, line := range lines {
			if !strings.HasPrefix(line, "  "+key+":") {
				out = append(out, line)
			}
		}
		return strings.Join(out, "\n")
	}
	anchor := func(key, keyID, pin string) string {
		return "  " + key + ": {key_id: \"" + keyID + "\", public_key: \"" + pin + "\"}\n"
	}
	posture := "posture:\n  runtime_keys:\n    edge-01: \"" + runtimeKey + "\"\n"
	for _, tc := range []struct {
		name, section, extra, rule string
	}{
		{"section not a mapping", "lan_app: [enabled]\n", "", LanAppRuleTypeMismatch},
		{"enabled a string", "lan_app:\n  enabled: \"true\"\n", "", LanAppRuleTypeMismatch},
		{"enabled a YAML 1.1 yes", "lan_app:\n  enabled: yes\n", "", LanAppRuleTypeMismatch},
		{"enabled null", "lan_app:\n  enabled: null\n", "", LanAppRuleTypeMismatch},
		{"a port as an integer", replace("listen_addr", "8443"), "", LanAppRuleTypeMismatch},
		{"site_id null", replace("site_id", "null"), "", LanAppRuleTypeMismatch},
		{"a mistyped key with another absent", strings.Replace(drop("gateway_id"), `device_id: "edge-01"`, "device_id: 1", 1), "", LanAppRuleTypeMismatch},
		{"listen_addr absent", drop("listen_addr"), "", LanAppRuleIncomplete},
		{"site_id empty", replace("site_id", `""`), "", LanAppRuleIncomplete},
		{"private_key_file absent", drop("private_key_file"), "", LanAppRuleIncomplete},
		{"incomplete before an unknown device", strings.Replace(drop("site_id"), `"edge-01"`, `"edge-09"`, 1), "", LanAppRuleIncomplete},
		{"device not configured", replace("device_id", `"edge-09"`), "", LanAppRuleUnknownDevice},
		{"device differs by case", replace("device_id", `"EDGE-01"`), "", LanAppRuleUnknownDevice},
		{"unknown device before a relative path", strings.Replace(replace("device_id", `"edge-09"`), "/etc/ori-gateway/lan-cert.pem", "lan-cert.pem", 1), "", LanAppRuleUnknownDevice},
		{"certificate relative", replace("certificate_file", `"lan-cert.pem"`), "", LanAppRuleNotAbsolute},
		{"key relative", replace("private_key_file", `"./lan-key.pem"`), "", LanAppRuleNotAbsolute},
		{"anchor null", lanAppEnabledBase + "  pairing_grant_key: null\n", "", LanAppRuleMalformedKey},
		{"anchor a string", lanAppEnabledBase + "  pairing_grant_key: \"" + grant + "\"\n", "", LanAppRuleMalformedKey},
		{"anchor with an extra member", lanAppEnabledBase + "  pairing_grant_key: {key_id: \"g\", public_key: \"" + grant + "\", purpose: x}\n", "", LanAppRuleMalformedKey},
		{"anchor without key_id", lanAppEnabledBase + "  time_assertion_key: {public_key: \"" + timeKey + "\"}\n", "", LanAppRuleMalformedKey},
		{"anchor key_id empty", lanAppEnabledBase + anchor("time_assertion_key", "", timeKey), "", LanAppRuleMalformedKey},
		{"anchor key_id an integer", lanAppEnabledBase + "  time_assertion_key: {key_id: 7, public_key: \"" + timeKey + "\"}\n", "", LanAppRuleMalformedKey},
		{"anchor without its prefix", lanAppEnabledBase + anchor("pairing_grant_key", "g", strings.TrimPrefix(grant, "ed25519:")), "", LanAppRuleMalformedKey},
		{"anchor unpadded", lanAppEnabledBase + anchor("pairing_grant_key", "g", strings.TrimRight(grant, "=")), "", LanAppRuleMalformedKey},
		{"relative path before a malformed anchor", strings.Replace(lanAppEnabledBase, "/etc/ori-gateway/lan-key.pem", "lan-key.pem", 1) + "  pairing_grant_key: null\n", "", LanAppRuleNotAbsolute},
		{"anchor small order", lanAppEnabledBase + anchor("pairing_grant_key", "g", identityPin), "", LanAppRuleInadmissibleKey},
		{"malformed second anchor before an inadmissible first", lanAppEnabledBase + anchor("pairing_grant_key", "g", identityPin) + "  time_assertion_key: null\n", "", LanAppRuleMalformedKey},
		{"the two anchors the same key", lanAppEnabledBase + anchor("pairing_grant_key", "g", grant) + anchor("time_assertion_key", "t", grant), "", LanAppRuleDuplicateKey},
		{"the two anchors a key and its negation", lanAppEnabledBase + anchor("pairing_grant_key", "g", grant) + anchor("time_assertion_key", "t", lanAppNegated(grant)), "", LanAppRuleDuplicateKey},
		{"an anchor a posture key", lanAppEnabledBase + anchor("time_assertion_key", "t", runtimeKey), posture, LanAppRuleDuplicateKey},
		{"inadmissible before duplicate", lanAppEnabledBase + anchor("pairing_grant_key", "g", identityPin) + anchor("time_assertion_key", "t", runtimeKey), posture, LanAppRuleInadmissibleKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadLanApp(t, lanAppDocument(tc.section, tc.extra))
			var refusal *LanAppRuleError
			if !errors.As(err, &refusal) || refusal.Rule != tc.rule {
				t.Fatalf("err = %v, want lan_app rule %s", err, tc.rule)
			}
		})
	}
}

// TestLanAppPostureRulesComeFirst holds the contract's order: posture's load
// rules are judged before lan_app's.
func TestLanAppPostureRulesComeFirst(t *testing.T) {
	_, err := loadLanApp(t, lanAppDocument("lan_app: [enabled]\n", "posture:\n  runtime_keys:\n    edge-09: \""+lanAppPin(3)+"\"\n"))
	var refusal *LanAppRuleError
	if err == nil || errors.As(err, &refusal) {
		t.Fatalf("err = %v, want the posture refusal first", err)
	}
}

// TestLanAppRefusalNamesNoValue keeps values out of a refusal: a key or path
// is configuration, and a refusal names the rule and the key only.
func TestLanAppRefusalNamesNoValue(t *testing.T) {
	secretish := "/very/secret/path-" + strings.Repeat("x", 8)
	_, err := loadLanApp(t, lanAppDocument(strings.Replace(lanAppEnabledBase, `"edge-01"`, `"edge-09"`, 1)+"  pairing_grant_key: {key_id: \"grant-zz\", public_key: \""+identityPin+"\"}\n", ""))
	if err == nil || strings.Contains(err.Error(), "edge-09") || strings.Contains(err.Error(), secretish) {
		t.Fatalf("err = %v", err)
	}
	_, err = loadLanApp(t, lanAppDocument(lanAppEnabledBase+"  pairing_grant_key: {key_id: \"grant-zz\", public_key: \""+identityPin+"\"}\n", ""))
	if err == nil || strings.Contains(err.Error(), "grant-zz") || strings.Contains(err.Error(), strings.TrimPrefix(identityPin, "ed25519:")) {
		t.Fatalf("err = %v", err)
	}
}
