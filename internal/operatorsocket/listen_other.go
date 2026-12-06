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

// Listen binds nothing on this platform: ErrUnavailable.
func Listen(string, *Server) (*Listener, error) {
	return nil, fmt.Errorf("%w: the operator socket is served on Linux only", ErrUnavailable)
}

// Serve returns at once.
func (*Listener) Serve(context.Context) error { return nil }

// Close does nothing.
func (*Listener) Close() error { return nil }

// Request sends nothing on this platform: ErrUnverified.
func Request(context.Context, string, uint32, []byte) ([]byte, error) {
	return nil, fmt.Errorf("%w: the operator socket is served on Linux only", ErrUnverified)
}
