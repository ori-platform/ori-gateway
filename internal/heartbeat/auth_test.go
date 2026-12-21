// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package heartbeat

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
	"github.com/ori-platform/ori-gateway/internal/mqttauth/mqttauthtest"
)

// TestSignHeartbeatUsesRuntimeCompatibleCanonicalString: a device's
// heartbeat is signed under that device's secret, with the device in its
// signing input (gateway-api/v3 Heartbeat Auth Envelope).
func TestSignHeartbeatUsesRuntimeCompatibleCanonicalString(t *testing.T) {
	beat := contracts.Heartbeat{
		Status:       StatusHealthy,
		UptimeS:      12.5,
		Provider:     "llama_cpp",
		SIMAvailable: false,
		TimestampMS:  1234567890000,
	}
	creds := mqttauthtest.Devices(t, map[string]mqttauth.DeviceSecret{
		"dev-01": {Current: "dev-01-secret", Previous: "dev-01-old"},
		"dev-02": {Current: "dev-02-secret"},
	}, nil)

	canonical := `{"provider":"llama_cpp","sim_available":false,"status":"healthy","timestamp_ms":1234567890000,"uptime_s":12.5}`
	gotCanonical, err := mqttauth.CanonicalJSONWithoutAuth(beat)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotCanonical) != canonical {
		t.Fatalf("canonical json drifted:\nwant %s\n got %s", canonical, gotCanonical)
	}
	for device, secret := range map[string]string{"dev-01": "dev-01-secret", "dev-02": "dev-02-secret"} {
		signed, err := SignHeartbeat(beat, device, creds)
		if err != nil {
			t.Fatal(err)
		}
		if signed.Auth == nil || signed.Auth.Scheme != contracts.HeartbeatAuthScheme {
			t.Fatalf("%s: auth envelope %+v", device, signed.Auth)
		}
		if signed.Auth.SignedAtMS != beat.TimestampMS {
			t.Fatalf("signed_at_ms = %d, want timestamp_ms %d", signed.Auth.SignedAtMS, beat.TimestampMS)
		}
		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = mac.Write([]byte(mqttauth.SigningInput(contracts.HeartbeatMessageType, device, "", 1234567890000, []byte(canonical))))
		if want := "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil)); signed.Auth.Signature != want {
			t.Fatalf("%s: signature mismatch:\nwant %s\n got %s", device, want, signed.Auth.Signature)
		}
	}
}

func TestSignHeartbeatRefusesADeviceItHoldsNoSecretFor(t *testing.T) {
	creds := mqttauthtest.One(t, "dev-01", "secret", "")
	for _, device := range []string{"", "dev-02"} {
		if _, err := SignHeartbeat(contracts.Heartbeat{TimestampMS: 1}, device, creds); err == nil {
			t.Fatalf("signed a heartbeat for %q", device)
		}
	}
	if _, err := SignHeartbeat(contracts.Heartbeat{TimestampMS: 1}, "dev-01", nil); err == nil {
		t.Fatal("signed without credentials")
	}
}

func TestSignHeartbeatRejectsMissingTimestamp(t *testing.T) {
	_, err := SignHeartbeat(contracts.Heartbeat{}, "dev-01", mqttauthtest.One(t, "dev-01", "secret", ""))
	if err == nil {
		t.Fatal("expected timestamp error")
	}
}

// oneDevice holds dev-01's secret, the one device most tests heartbeat for.
func oneDevice(t testing.TB) *mqttauth.Credentials {
	t.Helper()
	return mqttauthtest.One(t, "dev-01", "site-local-secret", "")
}
