// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestAnEvidenceCommandSendsNothingItCannotBuildOrVerify holds the refusals
// before a request is sent: an unknown command or flag, a flag given twice,
// a missing or empty field, a request the gateway's grammar refuses, no
// socket or two, or a gateway account the host cannot resolve each exit 2
// with nothing on stdout, and the socket at the path is never connected to.
func TestAnEvidenceCommandSendsNothingItCannotBuildOrVerify(t *testing.T) {
	dir, err := os.MkdirTemp("", "oev")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "s.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	connected := make(chan struct{}, 1)
	go func() {
		if conn, err := ln.Accept(); err == nil {
			connected <- struct{}{}
			_ = conn.Close()
		}
	}()

	self := strconv.Itoa(os.Getuid())
	base := []string{"--socket", socket, "--gateway-user", self}
	key := []string{"--device-id", "site-a-edge-01", "--anchor-epoch-id", "", "--artifact-type", "checkpoint", "--refusal-status", "409", "--reason", "conflict"}
	with := func(parts ...[]string) []string {
		var out []string
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	for name, args := range map[string][]string{
		"no command":           {},
		"unknown command":      with([]string{"close"}, base, key),
		"unknown flag":         with([]string{"acknowledge", "--note", "x"}, base, key),
		"flag twice":           with([]string{"acknowledge", "--reason", "conflict"}, base, key),
		"missing field":        with([]string{"acknowledge"}, base, key[:8]),
		"not UTF-8":            with([]string{"acknowledge"}, base, []string{"--device-id", "site-\xff"}, key[2:]),
		"empty device":         with([]string{"acknowledge"}, base, []string{"--device-id", ""}, key[2:]),
		"status not a number":  with([]string{"acknowledge"}, base, key[:6], []string{"--refusal-status", "4o9"}, key[8:]),
		"grammar refuses":      with([]string{"acknowledge"}, base, key[:8], []string{"--reason", "not_a_reason"}),
		"partial after key":    with([]string{"incidents"}, base, []string{"--after-device-id", "site-a-edge-01"}),
		"negative start":       with([]string{"incident-members"}, base, key, []string{"--start", "-1"}),
		"key on incidents":     with([]string{"incidents"}, base, key),
		"no socket":            with([]string{"incidents", "--gateway-user", self}),
		"two sockets":          with([]string{"incidents", "--state-directory", dir}, base),
		"unresolved account":   with([]string{"incidents", "--socket", socket, "--gateway-user", "no-such-account-on-this-host"}),
		"no account":           with([]string{"incidents", "--socket", socket}),
		"argument after flags": with([]string{"incidents"}, base, []string{"extra"}),
	} {
		var stdout, stderr bytes.Buffer
		if code := runCLI(append([]string{"evidence"}, args...), &stdout, &stderr); code != evidenceExitNoReply || stdout.Len() != 0 {
			t.Errorf("%s: exit %d, stdout %q; want %d and nothing", name, code, stdout.String(), evidenceExitNoReply)
		}
		// Past the flag parser, the command itself refuses: never the
		// client after it has tried the socket.
		if parsed := !strings.HasPrefix(name, "no command") && !strings.HasPrefix(name, "unknown") &&
			name != "flag twice" && name != "not UTF-8" && name != "key on incidents"; parsed && !strings.Contains(stderr.String(), "nothing was sent") {
			t.Errorf("%s: stderr %q, want the command's own refusal", name, stderr.String())
		}
	}
	select {
	case <-connected:
		t.Fatal("a refused command connected to the socket")
	case <-time.After(100 * time.Millisecond):
	}
}
