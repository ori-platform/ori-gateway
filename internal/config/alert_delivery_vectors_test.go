// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// alertConfigDocument writes a configuration document as JSON, which is
// YAML, so every value keeps the type the corpus gives it: 64.0 stays a
// float, and a null stays explicit. Every key the corpus leaves out of
// another section takes a valid value.
func alertConfigDocument(t *testing.T, document map[string]any) string {
	t.Helper()
	gateway, _ := document["gateway"].(map[string]any)
	if gateway == nil {
		gateway = map[string]any{}
	}
	gateway["broker_url"] = "tcp://localhost:1883"
	gateway["device_ids"] = []any{"site-a-edge-01"}
	document["gateway"] = gateway
	document["provider"] = map[string]any{"name": "echo"}
	if evidence, ok := document["evidence"].(map[string]any); ok && evidence["enabled"] == true {
		for key, value := range map[string]string{
			"endpoint_env":  "ORI_EVIDENCE_ENDPOINT",
			"client_id_env": "ORI_EVIDENCE_CLIENT_ID",
			"secret_env":    "ORI_EVIDENCE_INGEST_SECRET",
		} {
			if _, ok := evidence[key]; !ok {
				evidence[key] = value
			}
		}
	}
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func decodeAlertCorpus(t *testing.T, path string, out any) {
	t.Helper()
	raw, err := specvectors.Read(path)
	if err != nil {
		t.Fatalf("the alert-delivery vectors are required at %s: %v", path, err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(out); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
}

// checkAlertVerdict holds one load to its case: a refused case to its rule,
// and an accepted one to loading.
func checkAlertVerdict(t *testing.T, err error, valid bool, rule string) {
	t.Helper()
	var refusal *AlertDeliveryRuleError
	switch {
	case valid && err != nil:
		t.Fatalf("refused, the corpus accepts it: %v", err)
	case !valid && err == nil:
		t.Fatalf("accepted, the corpus refuses it under %s", rule)
	case !valid && !errors.As(err, &refusal):
		t.Fatalf("refused outside alert_delivery, want %s: %v", rule, err)
	case !valid && refusal.Rule != rule:
		t.Fatalf("refused under %s, want %s: %v", refusal.Rule, rule, err)
	}
}

// TestAlertDeliveryConfigVectors loads every alert-delivery/v1 config case
// through Load: rules 1 to 5 of gateway-config/v2 alert_delivery, and for an
// accepted enabled case the trimmed queue directory and the bound in force.
func TestAlertDeliveryConfigVectors(t *testing.T) {
	var corpus struct {
		Config []struct {
			Name           string          `json:"name"`
			AlertDelivery  json.RawMessage `json:"alert_delivery"`
			StateDirectory string          `json:"state_directory"`
			Evidence       map[string]any  `json:"evidence"`
			Valid          bool            `json:"valid"`
			Rule           string          `json:"rule"`
			EffectiveQueue *string         `json:"effective_queue_directory"`
			EffectiveMax   *int            `json:"effective_max_records_per_device"`
		} `json:"config"`
	}
	decodeAlertCorpus(t, "alert-delivery/vectors/alert-delivery-v1.json", &corpus)
	if len(corpus.Config) == 0 {
		t.Fatal("the corpus has no config cases")
	}
	for _, tc := range corpus.Config {
		t.Run(tc.Name, func(t *testing.T) {
			var section any
			decoder := json.NewDecoder(bytes.NewReader(tc.AlertDelivery))
			decoder.UseNumber()
			if err := decoder.Decode(&section); err != nil {
				t.Fatal(err)
			}
			document := map[string]any{
				"gateway":        map[string]any{"state_directory": tc.StateDirectory},
				"evidence":       tc.Evidence,
				"alert_delivery": section,
			}
			cfg, err := Load(writeConfig(t, alertConfigDocument(t, document)))
			checkAlertVerdict(t, err, tc.Valid, tc.Rule)
			if err != nil {
				return
			}
			if tc.EffectiveQueue != nil && cfg.AlertDelivery.QueueDirectory != *tc.EffectiveQueue {
				t.Fatalf("queue directory %q, want %q", cfg.AlertDelivery.QueueDirectory, *tc.EffectiveQueue)
			}
			if tc.EffectiveMax != nil && cfg.AlertDelivery.MaxRecordsPerDevice != *tc.EffectiveMax {
				t.Fatalf("max_records_per_device %d, want %d", cfg.AlertDelivery.MaxRecordsPerDevice, *tc.EffectiveMax)
			}
		})
	}
}

// TestAlertDeliveryTransportConfigVectors loads every
// alert-delivery-transport/v1 config case through Load: rule 1 on the
// forwarding keys and rules 6 to 8, and for an accepted case whether
// forwarding is configured.
func TestAlertDeliveryTransportConfigVectors(t *testing.T) {
	var corpus struct {
		Config []struct {
			Name       string          `json:"name"`
			Document   json.RawMessage `json:"document"`
			Valid      bool            `json:"valid"`
			Rule       string          `json:"rule"`
			Forwarding *bool           `json:"forwarding"`
		} `json:"config"`
	}
	decodeAlertCorpus(t, "alert-delivery-transport/vectors/alert-delivery-transport-v1.json", &corpus)
	if len(corpus.Config) == 0 {
		t.Fatal("the corpus has no config cases")
	}
	for _, tc := range corpus.Config {
		t.Run(tc.Name, func(t *testing.T) {
			var document map[string]any
			decoder := json.NewDecoder(bytes.NewReader(tc.Document))
			decoder.UseNumber()
			if err := decoder.Decode(&document); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(writeConfig(t, alertConfigDocument(t, document)))
			checkAlertVerdict(t, err, tc.Valid, tc.Rule)
			if err == nil && tc.Forwarding != nil && cfg.AlertDelivery.Forwarding() != *tc.Forwarding {
				t.Fatalf("forwarding %v, want %v", cfg.AlertDelivery.Forwarding(), *tc.Forwarding)
			}
		})
	}
}
