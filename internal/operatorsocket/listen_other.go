// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package operatorsocket

import (
	"context"
	"fmt"
)

// Listener serves the operator socket. gateway-operator-socket/v1 is
// specified for Linux only: on any other platform the gateway binds no
// operator socket.
type Listener struct{}

// The refusals on this platform. They are variables, as the Linux results
// are, so a caller's check reads the same on every platform.
var (
	errListenNotLinux  = fmt.Errorf("%w: the operator socket is served on Linux only", ErrUnavailable)
	errRequestNotLinux = fmt.Errorf("%w: the operator socket is served on Linux only", ErrUnverified)
)

// Listen binds nothing on this platform: ErrUnavailable.
func Listen(string, *Server) (*Listener, error) {
	return nil, errListenNotLinux
}

// Serve returns at once.
func (*Listener) Serve(context.Context) error { return nil }

// Close does nothing.
func (*Listener) Close() error { return nil }

// Request sends nothing on this platform: ErrUnverified.
func Request(context.Context, string, uint32, []byte) ([]byte, error) {
	return nil, errRequestNotLinux
}
