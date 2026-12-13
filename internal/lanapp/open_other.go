// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package lanapp

import "os"

// openNoFollow opens path for reading. The platform has no no-follow flag;
// the caller's Lstat and SameFile checks still refuse a link.
func openNoFollow(path string) (*os.File, error) {
	return os.Open(path)
}
