// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package mqttauth

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/broker"
	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/exportseal"
)

const (
	secretA         = "device-a-secret-0123456789abcdef0123"
	secretAPrevious = "device-a-previous-0123456789abcdef01"
	secretB         = "device-b-secret-0123456789abcdef0123"
)

func twoDevices(t *testing.T) *Credentials {
	t.Helper()
	creds, err := NewCredentials(map[string]DeviceSecret{
		"dev-a": {Current: secretA, Previous: secretAPrevious},
		"dev-b": {Current: secretB},
	}, map[string]string{"fw-a": "dev-a"})
	if err != nil {
		t.Fatal(err)
	}
	return creds
}

// TestCredentialsRefuseASecretTwoDevicesHold: no two runtimes share a secret,
// current or previous, compared trimmed; and no error carries a secret.
func TestCredentialsRefuseASecretTwoDevicesHold(t *testing.T) {
	for name, secrets := range map[string]map[string]DeviceSecret{
		"empty current":            {"dev-a": {Current: " \t "}},
		"current equals current":   {"dev-a": {Current: secretA}, "dev-b": {Current: secretA + "\u3000"}},
		"current equals previous":  {"dev-a": {Current: secretA}, "dev-b": {Current: secretB, Previous: secretA}},
		"previous equals previous": {"dev-a": {Current: secretA, Previous: secretAPrevious}, "dev-b": {Current: secretB, Previous: secretAPrevious}},
		"no device":                {},
		"an empty device ID":       {"": {Current: secretA}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewCredentials(secrets, nil)
			if err == nil {
				t.Fatal("accepted")
			}
			for _, secret := range []string{secretA, secretAPrevious, secretB} {
				if strings.Contains(err.Error(), secret) {
					t.Fatal("the refusal carries a secret")
				}
			}
		})
	}
	for name, firmware := range map[string]map[string]string{
		"a firmware device mapped to no runtime": {"fw-a": "dev-z"},
		"a firmware device that is a runtime":    {"dev-b": "dev-a"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewCredentials(map[string]DeviceSecret{"dev-a": {Current: secretA}, "dev-b": {Current: secretB}}, firmware); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func deviceHeartbeat(t *testing.T, device string, signedAt int64, secret string) []byte {
	t.Helper()
	payload := map[string]any{"device_id": device, "status": "ok"}
	auth, err := Sign(payload, contracts.RuntimeHeartbeatMessageType, device, "", signedAt, secret)
	if err != nil {
		t.Fatal(err)
	}
	payload["auth"] = auth
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestASiblingsSecretVerifiesNothing is the two-device probe: on each
// device's topic only that device's secrets verify, a firmware device's
// topic verifies under its managing runtime's secret only, and a device the
// gateway holds no secret for, or none at all, verifies nothing.
func TestASiblingsSecretVerifiesNothing(t *testing.T) {
	now := time.UnixMilli(1_787_000_000_000)
	v, err := NewVerifier(Config{Credentials: twoDevices(t), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	at := now.UnixMilli()
	for _, tc := range []struct {
		name, device, secret string
		ok                   bool
	}{
		{"a's current on a's topic", "dev-a", secretA, true},
		{"a's previous on a's topic", "dev-a", secretAPrevious, true},
		{"b's current on b's topic", "dev-b", secretB, true},
		{"b's current on a's topic", "dev-a", secretB, false},
		{"a's current on b's topic", "dev-b", secretA, false},
		{"a's previous on b's topic", "dev-b", secretAPrevious, false},
		{"a's current on its firmware device's topic of another family", "fw-a", secretA, false},
		{"b's current on a's firmware device's topic", "fw-a", secretB, false},
		{"a's current on an unknown device's topic", "dev-z", secretA, false},
	} {
		at++
		_, err := v.VerifyJSON(deviceHeartbeat(t, tc.device, at, tc.secret), contracts.RuntimeHeartbeatMessageType, tc.device, "")
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v, want verified %t", tc.name, err, tc.ok)
		}
	}
	if _, err := v.VerifyJSON(deviceHeartbeat(t, "", at+1, secretA), contracts.RuntimeHeartbeatMessageType, "", ""); err == nil {
		t.Error("an envelope verified on no device's topic")
	}
}

// TestOneDevicesReplayStateNeverTouchesAnothers: a device that fills its keys
// raises its own floor and evicts its own keys only; a firmware device's
// envelopes fall in its managing runtime's state.
func TestOneDevicesReplayStateNeverTouchesAnothers(t *testing.T) {
	clock := time.UnixMilli(1_787_000_000_000)
	v, err := NewVerifier(Config{Credentials: twoDevices(t), MaxKeys: 2, Now: func() time.Time { return clock }})
	if err != nil {
		t.Fatal(err)
	}
	start := clock.UnixMilli()
	verify := func(device, secret string, at int64) error {
		_, err := v.VerifyJSON(deviceHeartbeat(t, device, at, secret), contracts.RuntimeHeartbeatMessageType, device, "")
		return err
	}
	if err := verify("dev-b", secretB, start+1); err != nil {
		t.Fatal(err)
	}
	keysB, floorB, _ := v.ReplayState("dev-b")
	for i := int64(10); i < 15; i++ {
		if err := verify("dev-a", secretA, start+i); err != nil {
			t.Fatal(err)
		}
	}
	// fw-a's evidence acknowledgement falls in dev-a's state.
	ack := map[string]any{"device_id": "fw-a"}
	auth, err := Sign(ack, contracts.EvidenceInboundAckMessageType, "fw-a", "", start+20, secretA)
	if err != nil {
		t.Fatal(err)
	}
	ack["auth"] = auth
	payload, err := json.Marshal(ack)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.VerifyJSON(payload, contracts.EvidenceInboundAckMessageType, "fw-a", ""); err != nil {
		t.Fatal(err)
	}
	keysA, floorA, _ := v.ReplayState("dev-a")
	if keysA != 2 || floorA <= start+10 {
		t.Fatalf("dev-a holds %d keys at floor %d, want its own bound of 2 and its floor raised", keysA, floorA-start)
	}
	if keysFW, floorFW, _ := v.ReplayState("fw-a"); keysFW != keysA || floorFW != floorA {
		t.Fatal("fw-a's envelopes are not in dev-a's replay state")
	}
	if keys, floor, _ := v.ReplayState("dev-b"); keys != keysB || floor != floorB {
		t.Fatalf("dev-a's evictions changed dev-b's state: %d keys at %d, was %d at %d", keys, floor, keysB, floorB)
	}
	if err := verify("dev-b", secretB, start+1); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("dev-b's key was dropped: replay gives %v", err)
	}
	if err := verify("dev-b", secretB, start+2); err != nil {
		t.Fatalf("dev-a's floor refused dev-b: %v", err)
	}
}

// TestASiblingsExportKeyOpensNothing: an export page is opened only under
// the key of the device its request named.
func TestASiblingsExportKeyOpensNothing(t *testing.T) {
	opener, err := NewExportOpener(twoDevices(t))
	if err != nil {
		t.Fatal(err)
	}
	plain := map[string]any{"request_id": "r", "device_id": "dev-a", "export_type": "action_log", "items": []any{},
		"next_page_token": "", "complete": true, "error": nil}
	dest := ExportDestination{DeviceID: "dev-a", RequestID: "r", ExportType: "action_log"}
	for secret, want := range map[string]string{secretA: "", secretAPrevious: "", secretB: ReasonExportKeyUnknown} {
		sealed, err := exportseal.Payload(secret, plain)
		if err != nil {
			t.Fatal(err)
		}
		_, err = opener.Open(sealed, dest)
		got := ""
		if refusal, ok := errors.AsType[*ExportRefusal](err); ok {
			got = refusal.Reason
		} else if err != nil {
			got = err.Error()
		}
		if got != want {
			t.Errorf("sealed under %s…: %q, want %q", secret[:9], got, want)
		}
	}
}

// TestCredentialsSignUnderTheTopicsDevice: a signature is the topic device's
// current secret's, a firmware device's its managing runtime's, and a device
// with no secret is refused.
func TestCredentialsSignUnderTheTopicsDevice(t *testing.T) {
	creds := twoDevices(t)
	value := map[string]any{"device_id": "x"}
	const m = contracts.EvidenceInboundMessageType
	for device, secret := range map[string]string{"dev-a": secretA, "dev-b": secretB, "fw-a": secretA} {
		got, err := creds.Sign(value, m, device, "", 1)
		if err != nil {
			t.Fatal(err)
		}
		want, _ := Sign(value, m, device, "", 1, secret)
		if got != want {
			t.Errorf("%s: signed under another secret", device)
		}
	}
	if _, err := creds.Sign(value, m, "dev-z", "", 1); err == nil {
		t.Error("signed for a device with no secret")
	}
}

// TestEveryIngressFamilyIsClassified holds the key bound to the families it
// counts: every family the broker admits is either received under the
// runtime–gateway HMAC, and counted, or under no such HMAC.
func TestEveryIngressFamilyIsClassified(t *testing.T) {
	notHMAC := []string{
		contracts.FamilyRuntimePosture, contracts.FamilyRuntimeNodeState,
		contracts.FamilyRuntimeAlertDelivery, contracts.FamilyEvidenceOutbound,
	}
	for family := range broker.IngressRates {
		if slices.Contains(hmacFamilies, family) == slices.Contains(notHMAC, family) {
			t.Errorf("%s is not classified exactly once", family)
		}
	}
	for _, family := range append(slices.Clone(hmacFamilies), firmwareHMACFamilies...) {
		if _, ok := broker.IngressRates[family]; !ok {
			t.Errorf("%s has no ingress rate", family)
		}
	}
	for _, family := range firmwareHMACFamilies {
		if !slices.Contains(hmacFamilies, family) {
			t.Errorf("%s is counted for firmware devices but not runtimes", family)
		}
	}
}

// TestTheKeyBoundCoversEveryAdmittedKey: a device's bound is every key its
// envelopes, and its firmware devices', can bring within their longest
// retention at the broker's own rates.
func TestTheKeyBoundCoversEveryAdmittedKey(t *testing.T) {
	v, err := NewVerifier(Config{Credentials: twoDevices(t)})
	if err != nil {
		t.Fatal(err)
	}
	hold := 2*defaultMaxSkew.Milliseconds() + 1
	want := 0
	for _, family := range hmacFamilies {
		rate := broker.IngressRates[family]
		want += rate.Burst + int(rate.PerSecond*float64(hold)/1000) + 1
	}
	if got := v.keyBound("dev-b"); got < want-len(hmacFamilies) || got > want {
		t.Fatalf("dev-b's bound %d, want about %d", got, want)
	}
	// The bound at the defaults, pinned exactly, so a hold or rate one short
	// is seen: 2*skew+1 ms over every family's rate, rounded up.
	if got := v.keyBound("dev-b"); got != 34998 {
		t.Fatalf("dev-b's bound %d, want exactly %d", got, 34998)
	}
	if got := v.keyBound("dev-a"); got != 47063 {
		t.Fatalf("dev-a's bound %d, want exactly %d", got, 47063)
	}
	fw := broker.IngressRates[contracts.FamilyEvidenceInboundAck]
	if got := v.keyBound("dev-a") - v.keyBound("dev-b"); got < fw.Burst+int(fw.PerSecond*float64(hold)/1000) {
		t.Fatalf("dev-a's firmware device adds %d keys, fewer than its acknowledgements admit", got)
	}
	if v.replay["dev-a"].maxKeys != v.keyBound("dev-a") || v.replay["dev-b"].maxKeys != v.keyBound("dev-b") {
		t.Fatal("a device's replay state is not held to its bound")
	}
}

// TestAPreviousSecretEqualToItsCurrentIsHeldAsNone: gateway-config/v3 Startup
// refuses no other secret value, so the duplicate previous is dropped, never
// refused.
func TestAPreviousSecretEqualToItsCurrentIsHeldAsNone(t *testing.T) {
	creds, err := NewCredentials(map[string]DeviceSecret{"dev-a": {Current: secretA, Previous: " " + secretA}}, nil)
	if err != nil {
		t.Fatalf("refused: %v", err)
	}
	if got, _ := creds.secretFor("dev-a", contracts.ReasoningRequestMessageType); got != (DeviceSecret{Current: secretA}) {
		t.Fatal("the duplicate previous secret is held")
	}
}

// TestAFirmwareDeviceHoldsASecretOnItsEvidenceTopicsAlone: gateway-api/v3
// Firmware devices and GW-19. A mapped firmware device takes its managing
// runtime's secret and replay state on its evidence types only; an envelope
// of any other family on its topic, signed under that runtime's secret, is
// refused and records nothing.
func TestAFirmwareDeviceHoldsASecretOnItsEvidenceTopicsAlone(t *testing.T) {
	creds := twoDevices(t)
	// The contract's evidence types, written out, so a type missing from
	// firmwareMessageTypes is seen as well as an extra one.
	evidenceTypes := []string{
		contracts.EvidenceInboundMessageType,
		contracts.EvidenceInboundAckMessageType,
		contracts.EvidenceOutboundAckMessageType,
	}
	if len(firmwareMessageTypes) != len(evidenceTypes) {
		t.Fatalf("firmwareMessageTypes holds %d types, want the %d evidence types", len(firmwareMessageTypes), len(evidenceTypes))
	}
	for _, messageType := range evidenceTypes {
		if got, ok := creds.secretFor("fw-a", messageType); !ok || got.Current != secretA || got.Previous != secretAPrevious {
			t.Fatalf("fw-a does not hold dev-a's secrets for its evidence type %s", messageType)
		}
	}
	signedAt := time.Now().UnixMilli()
	for _, messageType := range []string{
		contracts.ReasoningRequestMessageType,
		contracts.ExportResponseMessageType,
		contracts.HeartbeatMessageType,
	} {
		if _, ok := creds.secretFor("fw-a", messageType); ok {
			t.Fatalf("fw-a holds a secret for %s", messageType)
		}
		if _, err := creds.Sign(map[string]any{"device_id": "fw-a", "request_id": "r1"}, messageType, "fw-a", "r1", signedAt); err == nil {
			t.Fatalf("fw-a signed %s", messageType)
		}
		v, err := NewVerifier(Config{Credentials: creds})
		if err != nil {
			t.Fatal(err)
		}
		value := map[string]any{"device_id": "fw-a", "request_id": "r1"}
		auth, err := Sign(value, messageType, "fw-a", "r1", signedAt, secretA)
		if err != nil {
			t.Fatal(err)
		}
		value["auth"] = auth
		payload, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.VerifyJSON(payload, messageType, "fw-a", "r1"); err == nil {
			t.Fatalf("a %s envelope on fw-a's topic verified under dev-a's secret", messageType)
		}
		if keys, _, _ := v.ReplayState("dev-a"); keys != 0 {
			t.Fatalf("a refused %s envelope recorded %d keys in dev-a's state", messageType, keys)
		}
	}
}
