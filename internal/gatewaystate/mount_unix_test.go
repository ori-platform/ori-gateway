// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package gatewaystate

import (
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

// TestALinkIntoAnotherFilesystemIsNotAMountRoot: a parent that is a link
// into another filesystem holds the level's entry in its target, so it is
// judged by the target and synced through the link, never taken for a mount
// root. Devices are keyed by inode, as the link and its target differ by
// inode and not by name.
func TestALinkIntoAnotherFilesystemIsNotAMountRoot(t *testing.T) {
	for _, tc := range []struct {
		name, linkAt, linkTo, dir string
		want                      []string
	}{
		{"state below the link", "lib/ori-gateway", "mnt/ori-gateway", "lib/ori-gateway/state", []string{"lib/ori-gateway"}},
		{"created levels below the link", "lib/ori", "mnt/ori", "lib/ori/gw/state", []string{"lib/ori/gw", "lib/ori"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for _, d := range []string{"lib", tc.linkTo} {
				if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(filepath.Join(root, tc.linkTo), filepath.Join(root, tc.linkAt)); err != nil {
				t.Fatal(err)
			}
			// The first filesystem holds root, lib and the link itself;
			// everything else, the link's target and below, is the second.
			first := map[uint64]bool{}
			for _, d := range []string{"", "lib", tc.linkAt} {
				info, err := os.Lstat(filepath.Join(root, d))
				if err != nil {
					t.Fatal(err)
				}
				first[uint64(info.Sys().(*syscall.Stat_t).Ino)] = true
			}
			t.Cleanup(func() { fileDevice = fileDeviceOf })
			fileDevice = func(info os.FileInfo) (uint64, bool) {
				if first[uint64(info.Sys().(*syscall.Stat_t).Ino)] {
					return 1, true
				}
				return 2, true
			}
			synced := recordSyncs(t, nil)
			if _, err := PrivateDirectory(filepath.Join(root, tc.dir), "queue"); err != nil {
				t.Fatal(err)
			}
			var want []string
			for _, d := range tc.want {
				want = append(want, filepath.Join(root, d))
			}
			if !slices.Equal(*synced, want) {
				t.Fatalf("synced %v, want %v", *synced, want)
			}
		})
	}
}
