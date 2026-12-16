// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// unitDirectives reads packaging/systemd/ori-gateway.service into its
// directives, each key to every value it is given, comments and section
// headers skipped.
func unitDirectives(t *testing.T) map[string][]string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "packaging", "systemd", "ori-gateway.service"))
	if err != nil {
		t.Fatal(err)
	}
	directives := map[string][]string{}
	for line := range strings.SplitSeq(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("unit line %q is not a directive", line)
		}
		directives[key] = append(directives[key], value)
	}
	return directives
}

// TestTheServiceUnitRestartsTheGatewayOnFailure: the gateway exits rather than
// run without its heartbeat (GW-6), so the unit it ships restarts it on
// failure, and an operator's own stop, which exits 0, is not undone.
func TestTheServiceUnitRestartsTheGatewayOnFailure(t *testing.T) {
	d := unitDirectives(t)
	for key, want := range map[string]string{
		"Restart":     "on-failure",
		"RestartSec":  "5s",
		"Type":        "simple",
		"User":        "ori-gateway",
		"UMask":       "0077",
		"ExecStart":   "/usr/local/bin/ori-gateway -config /etc/ori-gateway/gateway.yaml",
		"WantedBy":    "multi-user.target",
		"ProtectHome": "read-only",
		// Required, not optional ("-"): authentication is always on, so a
		// missing secrets file is named by systemd rather than read as unset.
		"EnvironmentFile": "/etc/ori-gateway/ori-gateway.env",
	} {
		if got := d[key]; len(got) != 1 || got[0] != want {
			t.Errorf("%s = %q, want exactly %q", key, got, want)
		}
	}
}

// TestTheServiceUnitCanWriteEveryDirectoryTheExampleNames: under
// ProtectSystem=strict the gateway writes only below ReadWritePaths, so every
// directory gateway.yaml.example names (the state directory, which holds the
// operator socket, and every queue) is below one, or the gateway would refuse
// to start under the unit it ships.
func TestTheServiceUnitCanWriteEveryDirectoryTheExampleNames(t *testing.T) {
	d := unitDirectives(t)
	if got := d["ProtectSystem"]; len(got) != 1 || got[0] != "strict" {
		t.Fatalf("ProtectSystem = %q, want strict", got)
	}
	writable := d["ReadWritePaths"]
	if len(writable) == 0 {
		t.Fatal("the unit names no ReadWritePaths")
	}
	example, err := os.ReadFile(filepath.Join("..", "..", "gateway.yaml.example"))
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`(?m)^\s*[a-z_]*_directory:\s*"([^"]+)"`).FindAllStringSubmatch(string(example), -1)
	if len(found) < 4 {
		t.Fatalf("found %d directories in gateway.yaml.example, want the state directory and every queue", len(found))
	}
	for _, m := range found {
		dir := filepath.Clean(m[1])
		covered := false
		for _, w := range writable {
			for root := range strings.FieldsSeq(w) {
				if dir == root || strings.HasPrefix(dir, filepath.Clean(root)+"/") {
					covered = true
				}
			}
		}
		if !covered {
			t.Errorf("gateway.yaml.example names %s, which no ReadWritePaths entry covers", dir)
		}
	}
}
