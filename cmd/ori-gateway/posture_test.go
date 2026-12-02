// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/broker"
	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/gatewaystate"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
	"github.com/ori-platform/ori-gateway/internal/posture"
)

// The runtime-posture/v1 corpus's published test key A.
var postureTestKey = func() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("ori runtime-posture/v1 posture A test key"))
	return ed25519.NewKeyFromSeed(seed[:])
}()

func postureTestPin(t *testing.T) posture.Key {
	t.Helper()
	key, rule := posture.ParsePin("ed25519:" + base64.StdEncoding.EncodeToString(postureTestKey.Public().(ed25519.PublicKey)))
	if rule != "" {
		t.Fatal(rule)
	}
	return key
}

func postureTestRecord(t *testing.T, deviceID string, seq uint64, issuedMS int64) []byte {
	t.Helper()
	unsigned := fmt.Sprintf(`"alert_classes":[],"boot_generation":1,"commissioned_binding":null,"deployment_profile":"production","device_id":%q,"issued_at_ms":%d,"key_identity":%q,"posture_seq":%d,"release":"2.5.1"`,
		deviceID, issuedMS, postureTestPin(t).Identity(), seq)
	input := append([]byte("ori.runtime_posture.v1\x00"), "{"+unsigned+`,"v":1}`...)
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(postureTestKey, input))
	return []byte("{" + unsigned + `,"signature":"` + sig + `","v":1}`)
}

type sitePostureNode struct {
	DeviceID      string `json:"device_id"`
	PostureRecord struct {
		State     string `json:"state"`
		Reason    string `json:"reason"`
		RecordB64 string `json:"record_b64"`
	} `json:"posture_record"`
}

type sitePostureHealth struct {
	Gateway struct {
		Status string `json:"status"`
	} `json:"gateway"`
	Nodes []sitePostureNode `json:"nodes"`
}

func readSitePosture(t *testing.T, addr string) (sitePostureHealth, bool) {
	t.Helper()
	resp, err := http.Get("http://" + addr + "/health") //nolint:noctx
	if err != nil {
		return sitePostureHealth{}, false
	}
	defer resp.Body.Close()
	var health sitePostureHealth
	if err := json.NewDecoder(resp.Body).Decode(&health); err != nil {
		t.Fatal(err)
	}
	return health, true
}

func runPostureGateway(t *testing.T, prepare func(stateDir string)) (*fakeBroker, string, string) {
	t.Helper()
	cfg := validConfig()
	cfg.Gateway.StateDirectory = filepath.Join(t.TempDir(), "gateway-state")
	cfg.Posture = config.PostureConfig{RuntimeKeys: map[string]posture.Key{"dev-01": postureTestPin(t)}}
	cfg.SiteHealth = config.SiteHealthConfig{Enabled: true, ListenAddr: loopbackAddr(t)}
	if prepare != nil {
		prepare(cfg.Gateway.StateDirectory)
	}
	fb := newFakeBroker()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- runGateway(ctx, "gateway.yaml", baseDeps(t, cfg, fb, &fakeProvider{healthy: true}, newFakeHeartbeat()))
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("gateway did not stop")
		}
	})
	const topic = "ori/dev-01/runtime/posture"
	deadline := time.Now().Add(5 * time.Second)
	for fb.handlerFor(topic) == nil {
		if time.Now().After(deadline) {
			t.Fatal("the posture topic was never subscribed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	fb.mu.Lock()
	qos := fb.subscribeQoSByTopic[topic]
	fb.mu.Unlock()
	if qos != broker.QoSPosture {
		t.Fatalf("posture subscribed at QoS %d, want %d", qos, broker.QoSPosture)
	}
	return fb, cfg.SiteHealth.ListenAddr, cfg.Gateway.StateDirectory
}

// TestAPinnedDevicesPostureRecordIsCarriedInSiteHealth: a record received on
// the device's posture topic is verified, stored in the state directory and
// carried byte for byte, without changing the node's status.
func TestAPinnedDevicesPostureRecordIsCarriedInSiteHealth(t *testing.T) {
	fb, addr, stateDir := runPostureGateway(t, nil)
	// Issued at the test dependencies' fixed clock, so check 10 admits it.
	record := postureTestRecord(t, "dev-01", 1, time.Unix(1_700_000_000, 0).UnixMilli())
	fb.handlerFor("ori/dev-01/runtime/posture")("ori/dev-01/runtime/posture", record)
	deadline := time.Now().Add(5 * time.Second)
	for {
		health, ok := readSitePosture(t, addr)
		if ok && len(health.Nodes) == 1 && health.Nodes[0].PostureRecord.State == "current" {
			if got := health.Nodes[0].PostureRecord.RecordB64; got != base64.StdEncoding.EncodeToString(record) {
				t.Fatalf("record_b64 = %q, not the record's exact bytes", got)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the record never read current: %+v", health)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := os.Stat(filepath.Join(stateDir, ".ori-runtime-posture-v1")); err != nil {
		t.Fatalf("no posture store in the state directory: %v", err)
	}
}

// TestAnUnreadablePostureStoreDegradesTheGatewayButStartsIt: the store
// carries a report and no authority, so the gateway starts, reports itself
// degraded and every pinned device unknown(store_unavailable).
func TestAnUnreadablePostureStoreDegradesTheGatewayButStartsIt(t *testing.T) {
	_, addr, _ := runPostureGateway(t, func(stateDir string) {
		// A directory where the store belongs: not a regular file.
		if err := os.MkdirAll(filepath.Join(stateDir, ".ori-runtime-posture-v1"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stateDir, ".ori-gateway-state-v1"), []byte("ori-gateway state directory v1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		health, ok := readSitePosture(t, addr)
		if ok {
			if health.Gateway.Status != "degraded" || len(health.Nodes) != 1 ||
				health.Nodes[0].PostureRecord.State != "unknown" || health.Nodes[0].PostureRecord.Reason != "store_unavailable" {
				t.Fatalf("site health = %+v, want a degraded gateway and dev-01 unknown(store_unavailable)", health)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("site health never served")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestAPostureOnlyGatewayNeverReadsTheSigningMark: with authentication off
// the mark's rules do not bind (gateway-config/v2 gateway.state_directory),
// so an unusable mark never refuses a start that only keeps posture state,
// and the file is left as it was. The directory is still validated and
// locked: one another gateway holds refuses the start.
func TestAPostureOnlyGatewayNeverReadsTheSigningMark(t *testing.T) {
	for _, mark := range []string{"corrupt", strconv.FormatInt(mqttauth.SigningCeiling, 10)} {
		t.Run(mark, func(t *testing.T) {
			var markPath string
			_, _, _ = runPostureGateway(t, func(stateDir string) {
				owner, err := gatewaystate.AcquireUnsigned(stateDir)
				if err != nil {
					t.Fatal(err)
				}
				if err := owner.Close(); err != nil {
					t.Fatal(err)
				}
				markPath = filepath.Join(stateDir, ".ori-signed-at-messages")
				if err := os.WriteFile(markPath, []byte(mark), 0o600); err != nil {
					t.Fatal(err)
				}
			})
			got, err := os.ReadFile(markPath)
			if err != nil || string(got) != mark {
				t.Fatalf("the mark is %q, %v; want it left as %q", got, err, mark)
			}
		})
	}
	t.Run("a directory another gateway holds", func(t *testing.T) {
		cfg := validConfig()
		cfg.Gateway.StateDirectory = filepath.Join(t.TempDir(), "gateway-state")
		cfg.Posture = config.PostureConfig{RuntimeKeys: map[string]posture.Key{"dev-01": postureTestPin(t)}}
		holder, err := gatewaystate.AcquireUnsigned(cfg.Gateway.StateDirectory)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = holder.Close() })
		var built atomic.Bool
		deps := baseDeps(t, cfg, newFakeBroker(), &fakeProvider{healthy: true}, newFakeHeartbeat())
		deps.newBroker = func(broker.Options) (brokerClient, error) {
			built.Store(true)
			return newFakeBroker(), nil
		}
		if err := runGateway(t.Context(), "gateway.yaml", deps); err == nil {
			t.Fatal("a start on a held state directory was not refused")
		}
		if built.Load() {
			t.Fatal("a broker client was built after the state directory was refused")
		}
	})
}
