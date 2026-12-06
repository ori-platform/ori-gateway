// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package operatorsocket

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestResolveUIDReadsOnlyTheHostAccountFile holds the client's source for
// the gateway's user ID: a number as given, or a local account's ID from the
// account file; anything else is unverified, and the client sends nothing.
func TestResolveUIDReadsOnlyTheHostAccountFile(t *testing.T) {
	passwd := filepath.Join(t.TempDir(), "passwd")
	if err := os.WriteFile(passwd, []byte("root:x:0:0::/root:/bin/sh\nori-gateway:x:998:998::/var/lib/ori:/usr/sbin/nologin\nbroken:x:none:1::/:/bin/false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		given string
		want  uint32
	}{{"998", 998}, {"0", 0}, {"ori-gateway", 998}, {"root", 0}} {
		if got, err := ResolveUID(tc.given, passwd); err != nil || got != tc.want {
			t.Errorf("ResolveUID(%q) = %d, %v; want %d", tc.given, got, err, tc.want)
		}
	}
	for _, given := range []string{"", "nobody-here", "broken", "-1", "4294967296", "ori"} {
		if _, err := ResolveUID(given, passwd); !errors.Is(err, ErrUnverified) {
			t.Errorf("ResolveUID(%q) = %v, want ErrUnverified", given, err)
		}
	}
	if _, err := ResolveUID("ori-gateway", filepath.Join(t.TempDir(), "absent")); !errors.Is(err, ErrUnverified) {
		t.Errorf("an unreadable account file = %v, want ErrUnverified", err)
	}
}
