// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package gatewaystate

import (
	"fmt"
	"os"
)

// noFollow has no equivalent here; no state directory is ever opened.
const noFollow = 0

// LockDirectory refuses: a gateway that holds a directory runs on a unix
// host, where it can be held exclusively.
func LockDirectory(_, _, label string) (*os.File, error) {
	return nil, fmt.Errorf("%s directory locking is supported on unix hosts only", label)
}
