// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"regexp"
	"testing"
)

// configPin records a gateway-config vector the loader does not yet satisfy:
// the missing requirement, its tracking issue and the exact deviation. It is
// satisfied only by that deviation, and a case that now conforms fails the
// test until its pin is removed.
type configPin struct {
	Requirement string
	Issue       string
	Observed    string
}

var configPinRequirement = regexp.MustCompile(`^missing_requirement:[a-z0-9]+(-[a-z0-9]+)*$`)

// configPinIssue is the one form a pin's tracking issue takes.
var configPinIssue = regexp.MustCompile(`^https://github\.com/ori-platform/ori-gateway/issues/[1-9][0-9]*$`)

// evidenceConfigPins are the evidence-config cases the loader does not yet
// satisfy. The firmware anchor carriage map, gateway-config/v3
// evidence.firmware_devices, is not loaded yet.
var evidenceConfigPins = map[string]configPin{
	"a firmware device mapped to its managing runtime on an opted-in site":                   {Requirement: "missing_requirement:firmware-anchor-carriage", Issue: "https://github.com/ori-platform/ori-gateway/issues/339", Observed: "firmware_devices not loaded, corpus = map[ori-fw-7c9f2b3a:site-a-edge-01]"},
	"a firmware device mapped on a site that declares no carriage":                           {Requirement: "missing_requirement:firmware-anchor-carriage", Issue: "https://github.com/ori-platform/ori-gateway/issues/339", Observed: "firmware_devices not loaded, corpus = map[ori-fw-7c9f2b3a:site-a-edge-01]"},
	"one firmware reserve beside a runtime share that still holds two items":                 {Requirement: "missing_requirement:firmware-anchor-carriage", Issue: "https://github.com/ori-platform/ori-gateway/issues/339", Observed: "firmware_devices not loaded, corpus = map[ori-fw-7c9f2b3a:site-a-edge-01]"},
	"a firmware map that is a list":                                                          {Requirement: "missing_requirement:firmware-anchor-carriage", Issue: "https://github.com/ori-platform/ori-gateway/issues/339", Observed: "accepted, rule firmware_devices expects a refusal"},
	"a firmware map whose manager is not a string":                                           {Requirement: "missing_requirement:firmware-anchor-carriage", Issue: "https://github.com/ori-platform/ori-gateway/issues/339", Observed: "accepted, rule firmware_devices expects a refusal"},
	"a firmware device that is also a configured runtime":                                    {Requirement: "missing_requirement:firmware-anchor-carriage", Issue: "https://github.com/ori-platform/ori-gateway/issues/339", Observed: "accepted, rule firmware_devices expects a refusal"},
	"a firmware device mapped to a runtime the gateway does not serve":                       {Requirement: "missing_requirement:firmware-anchor-carriage", Issue: "https://github.com/ori-platform/ori-gateway/issues/339", Observed: "accepted, rule firmware_devices expects a refusal"},
	"a firmware device ID with a topic separator":                                            {Requirement: "missing_requirement:firmware-anchor-carriage", Issue: "https://github.com/ori-platform/ori-gateway/issues/339", Observed: "accepted, rule firmware_devices expects a refusal"},
	"a firmware device mapped to an unserved runtime on a site that declares no carriage":    {Requirement: "missing_requirement:firmware-anchor-carriage", Issue: "https://github.com/ori-platform/ori-gateway/issues/339", Observed: "accepted, rule firmware_devices expects a refusal"},
	"the firmware reserve leaves one item for the runtime's share":                           {Requirement: "missing_requirement:firmware-anchor-carriage", Issue: "https://github.com/ori-platform/ori-gateway/issues/339", Observed: "accepted, rule share expects a refusal"},
	"three firmware reserves leave less than two artifacts of bytes for the runtime's share": {Requirement: "missing_requirement:firmware-anchor-carriage", Issue: "https://github.com/ori-platform/ori-gateway/issues/339", Observed: "accepted, rule share expects a refusal"},
}

func checkConfigPin(t *testing.T, pins map[string]configPin, name, observed string) {
	t.Helper()
	pin, pinned := pins[name]
	switch {
	case !pinned && observed == "":
	case !pinned:
		t.Fatal(observed)
	case observed == "":
		t.Fatalf("%s now conforms; remove its pin (%s, %s)", name, pin.Requirement, pin.Issue)
	case observed != pin.Observed:
		t.Fatalf("pinned for %q (%s) but deviated with %q", pin.Observed, pin.Requirement, observed)
	default:
		t.Logf("expected failure, %s (%s): %s", pin.Requirement, pin.Issue, observed)
	}
}

func checkConfigPinsExist(t *testing.T, pins map[string]configPin, names []string) {
	t.Helper()
	have := make(map[string]bool, len(names))
	for _, name := range names {
		have[name] = true
	}
	for name, pin := range pins {
		if !have[name] {
			t.Errorf("pin %q names no case in the corpus", name)
		}
		if !configPinRequirement.MatchString(pin.Requirement) || !configPinIssue.MatchString(pin.Issue) || pin.Observed == "" {
			t.Errorf("pin %q needs a missing_requirement:<id>, its tracking issue's full URL and the observed deviation", name)
		}
	}
}

// stateDirectoryPins are the state-directory cases the loader does not yet
// satisfy.
var stateDirectoryPins = map[string]configPin{}
