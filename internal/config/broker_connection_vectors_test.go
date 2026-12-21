// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/specvectors"
	"gopkg.in/yaml.v3"
)

// brokerConnectionPins are the broker-connection cases the loader does not yet
// satisfy.
var brokerConnectionPins = map[string]configPin{}

var brokerConnectionRules = []string{
	RuleUnknownGatewayKey, RuleWrongType, RuleCredentialsInEndpoint, RuleMalformedEndpoint,
	RuleMalformedUsername, RuleCredentialsIncomplete, RuleMalformedPasswordEnv, RulePasswordEnvShared,
	RulePlaintextToRemote, RuleAnonymousToRemote, RuleCAWithoutTLS, RuleMalformedCAPath,
	RuleMalformedBrokerPosture,
}

type brokerConnectionCase struct {
	Name       string            `json:"name"`
	Gateway    map[string]any    `json:"gateway"`
	SecretEnvs map[string]string `json:"secret_envs"`
	Valid      bool              `json:"valid"`
	Refusal    string            `json:"refusal"`
	Effective  *struct {
		Scheme      string  `json:"scheme"`
		Host        string  `json:"host"`
		Port        int     `json:"port"`
		Loopback    bool    `json:"loopback"`
		Credentials bool    `json:"credentials"`
		CACertFile  *string `json:"ca_certfile"`
		// BrokerPosture is a pointer so a valid case that omits it fails
		// rather than reading as the zero posture.
		BrokerPosture *struct {
			AnonymousAccess    string `json:"anonymous_access"`
			RequireCredentials bool   `json:"require_credentials"`
			ACLPolicy          string `json:"acl_policy"`
		} `json:"broker_posture"`
	} `json:"effective"`
}

// brokerConnectionDocument is the case's gateway section as written, in a
// file whose other sections hold values they accept, with each of the case's
// other secret names written at its dotted key.
func brokerConnectionDocument(t *testing.T, tc brokerConnectionCase) string {
	t.Helper()
	gateway := map[string]any{}
	maps.Copy(gateway, tc.Gateway)
	// Every configuration holds a state directory (gateway-config/v2
	// gateway.state_directory, required); the corpus writes only the keys its
	// rules judge.
	if _, ok := gateway["state_directory"]; !ok {
		gateway["state_directory"] = "/var/lib/ori-gateway/state"
	}
	doc := map[string]any{
		"gateway":  gateway,
		"provider": map[string]any{"name": "echo"},
	}
	for dotted, name := range tc.SecretEnvs {
		// gateway-config/v3 removes v2's weekly report, refuses a file that
		// sets it, and names cloud_hop.secret_env in its place in
		// rule password_env_shared; the corpus is v2's, so the key is written
		// as its v3 successor.
		if dotted == "reporting.weekly_report.delivery.cloud.auth_env" {
			dotted = "cloud_hop.secret_env"
		}
		parts := strings.Split(dotted, ".")
		section := doc
		for _, part := range parts[:len(parts)-1] {
			next, ok := section[part].(map[string]any)
			if !ok {
				next = map[string]any{}
				section[part] = next
			}
			section = next
		}
		section[parts[len(parts)-1]] = name
	}
	document, err := yaml.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(withDeviceSecrets(t, document))
}

// TestBrokerConnectionVectors loads every gateway-config/v2 broker-connection
// vector through Load. A refused case must be refused under exactly its rule,
// and a valid case must reach exactly its effective endpoint. No refusal
// repeats the supplied broker_url.
func TestBrokerConnectionVectors(t *testing.T) {
	raw, err := specvectors.Read("gateway-config/vectors/broker-connection-v2.json")
	if err != nil {
		t.Fatalf("the broker-connection vectors are required at gateway-config/vectors/broker-connection-v2.json: %v", err)
	}
	var doc struct {
		Contract string                 `json:"contract"`
		Note     string                 `json:"note"`
		Cases    []brokerConnectionCase `json:"cases"`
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
	checkConfigPinsExist(t, brokerConnectionPins, names)
	seen := map[string]bool{}
	valid := 0
	for _, tc := range doc.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			path := writeConfig(t, brokerConnectionDocument(t, tc))
			cfg, err := Load(path)
			observed := ""
			var refusal *BrokerRuleError
			authDisabled := errors.As(err, &refusal) && refusal.Rule == RuleAuthDisabled
			switch {
			case brokerCaseDisablesAuth(tc) && tc.Valid:
				// gateway-config/v3 gateway.auth: the corpus is v2's, and a
				// valid case that disables authentication is refused
				// auth_disabled here.
				if !authDisabled {
					observed = fmt.Sprintf("Load = %v, want refused for %s", err, RuleAuthDisabled)
				}
			case brokerCaseDisablesAuth(tc) && authDisabled:
				// A refused case that disables authentication may be refused
				// under its own rule or under auth_disabled.
			case reliesOnV2DefaultSecret(map[string]any{"gateway": tc.Gateway}):
				observed = v2DefaultSecretVerdict(err)
			case !tc.Valid:
				switch {
				case err == nil:
					observed = "accepted, want refused for " + tc.Refusal
				case !errors.As(err, &refusal):
					observed = fmt.Sprintf("refused outside the broker rules: %v", err)
				case refusal.Rule != tc.Refusal:
					observed = fmt.Sprintf("refused for %s, want %s", refusal.Rule, tc.Refusal)
				}
				if url, ok := tc.Gateway["broker_url"].(string); ok && err != nil && strings.TrimSpace(url) != "" && strings.Contains(strings.ReplaceAll(err.Error(), path, ""), strings.TrimSpace(url)) {
					t.Errorf("the refusal repeats the supplied broker_url: %v", err)
				}
			default:
				switch {
				case err != nil:
					observed = fmt.Sprintf("refused: %v", err)
				case tc.Effective == nil:
					t.Fatal("a valid case names no effective endpoint")
				default:
					e := tc.Effective
					got := cfg.Gateway.Broker
					ca := cfg.Gateway.TLS.CACertFile
					wantCA := ""
					if e.CACertFile != nil {
						wantCA = *e.CACertFile
					}
					credentials := cfg.Gateway.BrokerUsername != "" && cfg.Gateway.BrokerPasswordEnv != ""
					posture := cfg.Gateway.BrokerPosture
					switch {
					case got.Scheme != e.Scheme || got.Host != e.Host || got.Port != e.Port || got.Loopback != e.Loopback || credentials != e.Credentials || ca != wantCA:
						observed = fmt.Sprintf("effective = %+v credentials=%t ca=%q, corpus = %+v ca=%q", got, credentials, ca, *e, wantCA)
					case e.BrokerPosture == nil:
						t.Fatal("a valid case names no effective broker_posture")
					case posture.AnonymousAccess != e.BrokerPosture.AnonymousAccess || posture.RequireCredentials != e.BrokerPosture.RequireCredentials || posture.ACLPolicy != e.BrokerPosture.ACLPolicy:
						observed = fmt.Sprintf("broker_posture = %+v, corpus = %+v", posture, *e.BrokerPosture)
					}
				}
			}
			checkConfigPin(t, brokerConnectionPins, tc.Name, observed)
			if observed == "" && !brokerCaseDisablesAuth(tc) {
				if tc.Valid {
					valid++
				} else {
					seen[tc.Refusal] = true
				}
			}
		})
	}
	for _, rule := range brokerConnectionRules {
		if !seen[rule] {
			t.Errorf("no corpus case exercises rule %s", rule)
		}
	}
	if valid == 0 {
		t.Error("no valid corpus case reached its effective endpoint")
	}
}

// brokerCaseDisablesAuth reports whether a corpus case writes
// gateway.auth.enabled: false.
func brokerCaseDisablesAuth(tc brokerConnectionCase) bool {
	auth, ok := tc.Gateway["auth"].(map[string]any)
	if !ok {
		return false
	}
	enabled, ok := auth["enabled"].(bool)
	return ok && !enabled
}

// TestRepeatedGatewayKeyIsRefusedWhenParsed: a repeated key is refused when the
// file is parsed, before any broker load rule, even when the section also
// breaks one; and the refusal does not repeat the value.
func TestRepeatedGatewayKeyIsRefusedWhenParsed(t *testing.T) {
	path := writeConfig(t, "gateway:\n  broker_url: tcp://u:secretpw@localhost:1883\n  broker_url: tcp://localhost:1883\n  unknown_key: x\n  device_ids: [site-a-edge-01]\nprovider:\n  name: echo\n")
	_, err := Load(path)
	var refusal *BrokerRuleError
	if err == nil || errors.As(err, &refusal) || !strings.Contains(err.Error(), "repeats a key") {
		t.Fatalf("err = %v, want a parse refusal of the repeated key before any broker rule", err)
	}
	if strings.Contains(strings.ReplaceAll(err.Error(), path, ""), "secretpw") {
		t.Fatalf("the refusal repeats the value: %v", err)
	}
}

// TestMergedSectionsAreJudgedAsDecoded: a gateway or alert_delivery section a
// root merge key supplies is judged as the decoder reads it, so a merge cannot
// carry an unknown key, a coerced type or a shared password variable past the
// load rules.
func TestMergedSectionsAreJudgedAsDecoded(t *testing.T) {
	tail := "provider:\n  name: echo\n"
	for _, tc := range []struct{ name, document, rule string }{
		{"an unknown key in a merged gateway", "base: &b\n  gateway: {broker_url: tcp://localhost:1883, device_ids: [d1], broker_pasword_env: X}\n<<: *b\n" + tail, RuleUnknownGatewayKey},
		{"a coerced type in a merged gateway", "base: &b\n  gateway: {broker_url: tcp://localhost:1883, device_ids: [d1], broker_username: 12345, broker_password_env: PW}\n<<: *b\n" + tail, RuleWrongType},
		{"a merged gateway from a list of sources", "a: &a {x: 1}\nb: &b\n  gateway: {broker_url: 1883, device_ids: [d1]}\n<<: [*a, *b]\n" + tail, RuleWrongType},
		{"a merged alert_delivery secret", "ad: &ad\n  alert_delivery: {secret_env: PW}\n<<: *ad\ngateway: {broker_url: tcp://localhost:1883, device_ids: [d1], broker_username: u, broker_password_env: PW}\n" + tail, RulePasswordEnvShared},
		{"a merged nested section", "t: &t {ca_certfile: 7}\ngateway: {broker_url: mqtts://localhost:8883, device_ids: [d1], broker_username: u, broker_password_env: PW, tls: *t}\n" + tail, RuleWrongType},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(writeConfig(t, tc.document))
			var refusal *BrokerRuleError
			if !errors.As(err, &refusal) || refusal.Rule != tc.rule {
				t.Fatalf("err = %v, want refused for %s", err, tc.rule)
			}
		})
	}
	// A key written in the section wins over the merged one, as decoded.
	doc := "base: &b\n  gateway: {broker_url: 1883, device_ids: [d1]}\n<<: *b\ngateway: {broker_url: tcp://localhost:1883, device_ids: [d1], state_directory: /var/lib/ori-gateway/state, auth: {devices: {d1: {secret_env: D1_SECRET}}}}\n" + tail
	if _, err := Load(writeConfig(t, doc)); err != nil {
		t.Fatalf("a written gateway section lost to a merged one: %v", err)
	}
}

// TestAnExplicitTagIsJudgedAsWritten: a broker_url tagged as another type is
// not a string, so it is refused as wrong_type, not by the decoder.
func TestAnExplicitTagIsJudgedAsWritten(t *testing.T) {
	_, err := Load(writeConfig(t, "gateway:\n  broker_url: !!int \"tcp://localhost:1883\"\n  device_ids: [d1]\nprovider:\n  name: echo\n"))
	var refusal *BrokerRuleError
	if !errors.As(err, &refusal) || refusal.Rule != RuleWrongType {
		t.Fatalf("err = %v, want wrong_type", err)
	}
}

// TestMergesThatNestOrContainThemselvesAreRefusedNotFollowed: a merge cycle or
// a deeply nested merge is refused promptly, never a crash or a hang.
func TestMergesThatNestOrContainThemselvesAreRefusedNotFollowed(t *testing.T) {
	var bomb strings.Builder
	bomb.WriteString("l0: &l0 {x: 1}\n")
	const levels = 12
	for level := 1; level <= levels; level++ {
		fmt.Fprintf(&bomb, "l%d: &l%d\n  <<: [", level, level)
		for i := range 10 {
			if i > 0 {
				bomb.WriteString(", ")
			}
			fmt.Fprintf(&bomb, "*l%d", level-1)
		}
		bomb.WriteString("]\n")
	}
	fmt.Fprintf(&bomb, "<<: *l%d\nprovider:\n  name: echo\n", levels)
	for name, document := range map[string]string{
		"a merge that contains itself": "a: &a\n  x: 1\n  <<: *a\n<<: *a\nprovider:\n  name: echo\n",
		"merges nested ten wide":       bomb.String(),
	} {
		t.Run(name, func(t *testing.T) {
			done := make(chan error, 1)
			go func() { _, err := Load(writeConfig(t, document)); done <- err }()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("loaded")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the load did not end within 5 s")
			}
		})
	}
}
