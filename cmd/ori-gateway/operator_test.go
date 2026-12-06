// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"strconv"
	"strings"
	"testing"
)

// TestTheOperatorCommandSendsNothingItCannotVerify holds the command's
// refusals before it sends: a missing argument, or a gateway account the
// host's account file cannot resolve, sends no request and exits 2 with
// nothing on stdout.
func TestTheOperatorCommandSendsNothingItCannotVerify(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		{},
		{"-state-directory", dir},
		{"-gateway-user", "0"},
		{"-state-directory", dir, "-gateway-user", "0", "extra"},
		{"-state-directory", dir, "-gateway-user", "no-such-account-on-this-host"},
		{"-unknown"},
	} {
		var stdout, stderr bytes.Buffer
		if code := runCLI(append([]string{"operator"}, args...), &stdout, &stderr); code != operatorExitNoReply || stdout.Len() != 0 {
			t.Errorf("operator %v = %d, stdout %q; want %d and nothing", args, code, stdout.String(), operatorExitNoReply)
		}
	}
	// No socket at the path: nothing is answered.
	var stdout, stderr bytes.Buffer
	if code := runOperator([]string{"-state-directory", dir, "-gateway-user", strconv.Itoa(0)},
		strings.NewReader(`{"operation":"incidents","after":null}`+"\n"), &stdout, &stderr); code != operatorExitNoReply || stdout.Len() != 0 {
		t.Errorf("no socket = %d, stdout %q", code, stdout.String())
	}
}
