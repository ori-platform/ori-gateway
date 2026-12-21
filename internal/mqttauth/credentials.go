// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package mqttauth

import (
	"fmt"
	"slices"
	"strings"

	"github.com/ori-platform/ori-gateway/internal/contracts"
)

// DeviceSecret is one runtime device's current secret and, during its
// rotation, its verify-only previous one.
type DeviceSecret struct {
	Current  string
	Previous string
}

// Credentials are the gateway's runtime–gateway secrets under gateway-api/v3
// Device credentials: one for each runtime device, and the firmware devices
// whose envelopes are signed and verified under their managing runtime's.
// Every signature and verification selects its secret here, by the device
// its topic names, and never tries another device's.
type Credentials struct {
	secrets map[string]DeviceSecret
	// managers maps each firmware device to the runtime device that
	// carries its evidence.
	managers map[string]string
}

// NewCredentials holds each runtime device's secrets with surrounding
// whitespace removed. It refuses an empty current secret and any secret of
// one device equal to any of another's: no two runtimes share a secret. A
// previous secret equal to its own current one is held as none. Each firmware device must map to
// a runtime device and must not be one. No error carries a secret.
func NewCredentials(secrets map[string]DeviceSecret, firmware map[string]string) (*Credentials, error) {
	if len(secrets) == 0 {
		return nil, fmt.Errorf("mqtt auth requires a secret for at least one runtime device")
	}
	c := &Credentials{secrets: make(map[string]DeviceSecret, len(secrets)), managers: make(map[string]string, len(firmware))}
	// held maps each secret value to the device holding it. This runs once,
	// at start, over operator-provisioned values.
	held := map[string]string{}
	for _, device := range sortedKeys(secrets) {
		if device == "" {
			return nil, fmt.Errorf("mqtt auth device secret names no device")
		}
		secret := DeviceSecret{Current: strings.TrimSpace(secrets[device].Current), Previous: strings.TrimSpace(secrets[device].Previous)}
		if secret.Current == "" {
			return nil, fmt.Errorf("mqtt auth secret for device %q must not be empty", device)
		}
		for _, value := range []string{secret.Current, secret.Previous} {
			if value == "" {
				continue
			}
			if other, taken := held[value]; taken {
				if other == device {
					// A previous secret equal to its own current one adds
					// nothing: gateway-config/v3 Startup refuses it under no
					// rule, so it is held as no previous secret.
					secret.Previous = ""
					continue
				}
				return nil, fmt.Errorf("mqtt auth secrets for devices %q and %q must differ", other, device)
			}
			held[value] = device
		}
		c.secrets[device] = secret
	}
	for _, firmwareDevice := range sortedKeys(firmware) {
		manager := firmware[firmwareDevice]
		if _, ok := c.secrets[manager]; !ok {
			return nil, fmt.Errorf("mqtt auth firmware device %q maps to %q, which has no secret", firmwareDevice, manager)
		}
		if _, ok := c.secrets[firmwareDevice]; ok {
			return nil, fmt.Errorf("mqtt auth firmware device %q is also a runtime device", firmwareDevice)
		}
		c.managers[firmwareDevice] = manager
	}
	return c, nil
}

// Devices are the runtime devices, sorted.
func (c *Credentials) Devices() []string {
	if c == nil {
		return nil
	}
	return sortedKeys(c.secrets)
}

// firmwareMessageTypes are the HMAC message types of a mapped firmware
// device's evidence topics, the only ones it is a configured device on
// (gateway-api/v3 Firmware devices, GW-19). On every other family a firmware
// device holds no secret.
var firmwareMessageTypes = map[string]bool{
	contracts.EvidenceInboundMessageType:     true,
	contracts.EvidenceInboundAckMessageType:  true,
	contracts.EvidenceOutboundAckMessageType: true,
}

// owner is the runtime device whose secret and replay state cover device's
// envelopes of messageType: device itself when it is a runtime device, its
// managing runtime when it is a mapped firmware device and messageType is
// one of its evidence types.
func (c *Credentials) owner(device, messageType string) (string, bool) {
	if c == nil || device == "" {
		return "", false
	}
	if _, ok := c.secrets[device]; ok {
		return device, true
	}
	if !firmwareMessageTypes[messageType] {
		return "", false
	}
	manager, ok := c.managers[device]
	return manager, ok
}

// stateOwner is the runtime device whose replay state device's evidence
// envelopes fall in, for diagnostics.
func (c *Credentials) stateOwner(device string) (string, bool) {
	return c.owner(device, contracts.EvidenceInboundAckMessageType)
}

// secretFor is the secret device's envelopes of messageType are signed and
// verified under.
func (c *Credentials) secretFor(device, messageType string) (DeviceSecret, bool) {
	owner, ok := c.owner(device, messageType)
	if !ok {
		return DeviceSecret{}, false
	}
	return c.secrets[owner], true
}

// firmwareOf counts the firmware devices mapped to a runtime device.
func (c *Credentials) firmwareOf(runtime string) int {
	n := 0
	for _, manager := range c.managers {
		if manager == runtime {
			n++
		}
	}
	return n
}

// Sign returns an HMAC envelope over value, signed under the current secret
// of the device deviceID names, a topic's device. A device the credentials
// hold no secret for is refused.
func (c *Credentials) Sign(value any, messageType string, deviceID string, requestID string, signedAtMS int64) (contracts.HeartbeatAuth, error) {
	secret, ok := c.secretFor(deviceID, messageType)
	if !ok {
		return contracts.HeartbeatAuth{}, fmt.Errorf("mqtt auth holds no secret for device %q", deviceID)
	}
	return Sign(value, messageType, deviceID, requestID, signedAtMS, secret.Current)
}

// CheckEach applies check to every secret held, current and previous, and
// returns the first refusal with the device whose secret it refused.
func (c *Credentials) CheckEach(check func(secret string) error) error {
	for _, device := range c.Devices() {
		secret := c.secrets[device]
		for _, value := range []string{secret.Current, secret.Previous} {
			if value == "" {
				continue
			}
			if err := check(value); err != nil {
				return fmt.Errorf("device %q: %w", device, err)
			}
		}
	}
	return nil
}

// Holds reports whether value, as given, equals a secret held, current or
// previous, of any device.
func (c *Credentials) Holds(value string) bool {
	for _, secret := range c.secrets {
		if value == secret.Current || (secret.Previous != "" && value == secret.Previous) {
			return true
		}
	}
	return false
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
