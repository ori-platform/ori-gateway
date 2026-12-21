// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package heartbeat

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
	"github.com/ori-platform/ori-gateway/internal/mqttauth/mqttauthtest"
)

func threeDevices(t *testing.T) *mqttauth.Credentials {
	t.Helper()
	return mqttauthtest.Devices(t, map[string]mqttauth.DeviceSecret{
		"dev-a": {Current: "dev-a-secret"}, "dev-b": {Current: "dev-b-secret"}, "dev-c": {Current: "dev-c-secret"},
	}, nil)
}

// TestAHeartbeatGoesOutForEachDevice: every interval publishes one heartbeat
// per device, each verifiable under that device's secret on its own topic and
// under no sibling's (gateway-api/v3 Heartbeat Payload).
func TestAHeartbeatGoesOutForEachDevice(t *testing.T) {
	creds := threeDevices(t)
	var mu sync.Mutex
	got := map[string][]byte{}
	publish := func(_ context.Context, device string, payload []byte) error {
		mu.Lock()
		defer mu.Unlock()
		if _, dup := got[device]; !dup {
			got[device] = append([]byte(nil), payload...)
		}
		return nil
	}
	publisher, err := NewPublisher(publish, stubProvider{name: "echo", healthy: true}, Options{
		Credentials: creds, Interval: time.Hour, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	failures := 0
	if publisher.publishOnce(t.Context(), &failures) || failures != 0 {
		t.Fatalf("one interval failed: %d", failures)
	}
	if len(got) != 3 {
		t.Fatalf("heartbeats for %d devices, want 3", len(got))
	}
	// The heartbeat carries no device_id member: the device is bound by its
	// signing input, so each signature is the topic device's and no other's.
	secrets := map[string]string{"dev-a": "dev-a-secret", "dev-b": "dev-b-secret", "dev-c": "dev-c-secret"}
	for device, payload := range got {
		var beat contracts.Heartbeat
		if err := json.Unmarshal(payload, &beat); err != nil || beat.Auth == nil {
			t.Fatalf("%s: %v", device, err)
		}
		signature := beat.Auth.Signature
		beat.Auth = nil
		for signer, secret := range secrets {
			for topic := range secrets {
				want, err := mqttauth.Sign(beat, contracts.HeartbeatMessageType, topic, "", beat.TimestampMS, secret)
				if err != nil {
					t.Fatal(err)
				}
				if match := want.Signature == signature; match != (signer == device && topic == device) {
					t.Errorf("%s's heartbeat matches %s's secret on %s's topic: %t", device, signer, topic, match)
				}
			}
		}
	}
}

// TestOneDevicesFailedHeartbeatFailsTheInterval: an interval fails once if
// any device's heartbeat fails to publish, every other device's still goes
// out, and the failure path ends the process at its limit (GW-6).
func TestOneDevicesFailedHeartbeatFailsTheInterval(t *testing.T) {
	var fatalCalls atomic.Int32
	var mu sync.Mutex
	sent := map[string]int{}
	publish := func(_ context.Context, device string, _ []byte) error {
		mu.Lock()
		defer mu.Unlock()
		if device == "dev-b" {
			return errors.New("publish failed")
		}
		sent[device]++
		return nil
	}
	publisher, err := NewPublisher(publish, stubProvider{name: "echo", healthy: true}, Options{
		Credentials: threeDevices(t), Interval: time.Hour, FailureLimit: 2,
		Fatal:  func(int) { fatalCalls.Add(1) },
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	failures := 0
	if publisher.publishOnce(t.Context(), &failures) || failures != 1 {
		t.Fatalf("after one failing interval: failures %d, want 1", failures)
	}
	if publisher.Publishing() {
		t.Fatal("the gateway reads as publishing while a device's heartbeat fails")
	}
	if sent["dev-a"] != 1 || sent["dev-c"] != 1 {
		t.Fatalf("the other devices' heartbeats did not go out: %v", sent)
	}
	if !publisher.publishOnce(t.Context(), &failures) || fatalCalls.Load() != 1 {
		t.Fatalf("the failure limit did not end the process: failures %d, fatal %d", failures, fatalCalls.Load())
	}
}

// TestABuildFailureForOneDeviceFailsTheInterval: a heartbeat that cannot be
// signed, as for a device the credentials hold no secret for, fails the
// interval like a failed publish.
func TestABuildFailureForOneDeviceFailsTheInterval(t *testing.T) {
	publisher, err := NewPublisher(func(context.Context, string, []byte) error { return nil }, stubProvider{name: "echo", healthy: true}, Options{
		Credentials: threeDevices(t), Interval: time.Hour, Fatal: func(int) {},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	publisher.devices = append(publisher.devices, "dev-z")
	failures := 0
	publisher.publishOnce(t.Context(), &failures)
	if failures != 1 {
		t.Fatalf("failures %d, want 1", failures)
	}
}
