// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/broker"
	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/exportseal"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
	"github.com/ori-platform/ori-gateway/internal/mqttauth/mqttauthtest"
	"github.com/ori-platform/ori-gateway/internal/runtimeclient"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

const exportFloorValidSecret = "export-floor-valid-secret-0123456789abcdef"

type exportSecretFloorCase struct {
	Name     string `json:"name"`
	Secret   string `json:"secret"`
	Expected string `json:"expected"`
}

func loadExportSecretFloor(t *testing.T) []exportSecretFloorCase {
	t.Helper()
	raw, err := specvectors.Read("gateway-api/vectors/export-encryption-v2.json")
	if err != nil {
		t.Fatalf("the export-encryption vectors are required: %v", err)
	}
	var v struct {
		SecretFloor []exportSecretFloorCase `json:"secret_floor"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.SecretFloor) == 0 {
		t.Fatal("the vectors carry no secret floor")
	}
	return v.SecretFloor
}

// TestAnExportSecretBelowTheFloorStopsTheStartInTheConfigStage: with
// encryption enabled, a current or previous secret the vectors refuse stops
// the gateway in the config stage, before the state directory or any broker
// client exists, and the refusal never carries the secret. A secret they
// admit passes the same check, and with encryption disabled the floor does
// not apply.
func TestAnExportSecretBelowTheFloorStopsTheStartInTheConfigStage(t *testing.T) {
	auth := config.GatewayAuthConfig{Devices: map[string]config.DeviceSecretEnvs{"dev-01": {SecretEnv: "GW_EXPORT_CURRENT", PreviousSecretEnv: "GW_EXPORT_PREVIOUS"}}}
	for _, tc := range loadExportSecretFloor(t) {
		for _, role := range []string{"current", "previous"} {
			t.Run(tc.Name+"/"+role, func(t *testing.T) {
				current, previous := tc.Secret, exportFloorValidSecret
				if role == "previous" {
					current, previous = exportFloorValidSecret, tc.Secret
				}
				t.Setenv("GW_EXPORT_CURRENT", current)
				t.Setenv("GW_EXPORT_PREVIOUS", previous)
				cfg := validConfig()
				cfg.Gateway.Auth = auth
				creds, err := gatewayCredentialsFromConfig(cfg)
				if err != nil {
					t.Fatal(err)
				}
				if err := checkExportEncryptionSecrets(config.GatewayEncryptionConfig{}, creds); err != nil {
					t.Fatalf("with encryption disabled the floor applied: %v", err)
				}
				checked := checkExportEncryptionSecrets(config.GatewayEncryptionConfig{Enabled: true}, creds)
				if tc.Expected == "starts" {
					if checked != nil {
						t.Fatalf("an admitted secret was refused: %v", checked)
					}
					return
				}
				if checked == nil {
					t.Fatal("a refused secret passed the check")
				}

				cfg.Gateway.Encryption.Enabled = true
				stateDir := filepath.Join(t.TempDir(), "state")
				cfg.Gateway.StateDirectory = stateDir
				deps := baseDeps(t, cfg, newFakeBroker(), &fakeProvider{healthy: true}, newFakeHeartbeat())
				built := false
				deps.newBroker = func(broker.Options) (brokerClient, error) {
					built = true
					return newFakeBroker(), nil
				}
				// Bounded, so a gateway that starts despite the secret fails
				// the test rather than running on.
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				err = runGateway(ctx, "gateway.yaml", deps)
				if err == nil || !strings.Contains(err.Error(), "cannot key export encryption") {
					t.Fatalf("runGateway = %v, want the export secret refused", err)
				}
				if built {
					t.Fatal("a broker client was built after the config stage refused the start")
				}
				if _, statErr := os.Stat(stateDir); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("the state directory was touched after the config stage refused the start: %v", statErr)
				}
				if trimmed := strings.TrimSpace(tc.Secret); strings.Contains(err.Error(), trimmed) {
					t.Fatal("the refusal carries the secret")
				}
			})
		}
	}
}

// sealingRuntime answers every export request with an empty page sealed under
// sealWith and signed under signWith, as a runtime that holds those secrets.
type sealingRuntime struct {
	t        *testing.T
	now      time.Time
	sealWith string
	signWith string
	mu       sync.Mutex
	handler  broker.MessageHandler
}

func (r *sealingRuntime) Subscribe(_ context.Context, _ string, _ byte, handler broker.MessageHandler) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.handler = handler
	return nil
}

func (r *sealingRuntime) Publish(_ context.Context, _ string, _ byte, _ bool, payload []byte) error {
	var req struct {
		RequestID  string `json:"request_id"`
		DeviceID   string `json:"device_id"`
		ExportType string `json:"export_type"`
	}
	if err := json.Unmarshal(payload, &req); err != nil {
		return err
	}
	sealed, err := exportseal.Payload(r.sealWith, map[string]any{
		"request_id": req.RequestID, "device_id": req.DeviceID, "export_type": req.ExportType,
		"items": []any{}, "next_page_token": "", "complete": true, "error": nil,
	})
	if err != nil {
		return err
	}
	auth, err := mqttauth.Sign(sealed, contracts.ExportResponseMessageType, req.DeviceID, req.RequestID, r.now.UnixMilli(), r.signWith)
	if err != nil {
		return err
	}
	sealed["auth"] = auth
	encoded, err := json.Marshal(sealed)
	if err != nil {
		return err
	}
	r.mu.Lock()
	handler := r.handler
	r.mu.Unlock()
	handler("ori/"+req.DeviceID+"/export/response/"+req.RequestID, encoded)
	return nil
}

// TestTheGatewayOpensPagesUnderItsPreviousSecret: the runtime client the
// gateway builds from its secrets opens a page a runtime sealed under the
// previous secret, which it holds for opening only.
func TestTheGatewayOpensPagesUnderItsPreviousSecret(t *testing.T) {
	const current, previous = exportFloorValidSecret, "export-floor-previous-secret-fedcba9876543210"
	now := time.UnixMilli(1_787_000_003_000)
	opts, err := runtimeClientOptionsFromSecrets(config.GatewayEncryptionConfig{Enabled: true},
		mqttauthtest.One(t, "dev-01", current, previous), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	runtime := &sealingRuntime{t: t, now: now, sealWith: previous, signWith: current}
	rc, err := runtimeclient.NewMQTTClient(runtime, append(opts, runtimeclient.WithExportWait(2*time.Second), instantExportPacing())...)
	if err != nil {
		t.Fatal(err)
	}
	if err := rc.TierCDecisionPages(context.Background(), runtimeclient.TierCDecisionLogRequest{
		DeviceID: "dev-01", SinceMS: 1, UntilMS: 2, Limit: 10,
	}, func([]map[string]any, bool) bool { return true }); err != nil {
		t.Fatalf("a page sealed under the previous secret was not opened: %v", err)
	}
}
