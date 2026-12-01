// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package mochitest closes an embedded mochi-mqtt test broker without the
// deadlock in its Server.Close. Only tests import it.
//
// mochi-mqtt v2.7.9's Server.Close reaches Clients.GetByListener, which takes
// the clients' read lock and then takes it again in Clients.Len. A
// disconnecting client's Clients.Delete waiting for the write lock between the
// two blocks both for ever.
package mochitest

import (
	"errors"
	"testing"
	"time"

	mqttsrv "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/listeners"
)

// Close ends tcp with no client sweep, so Server.Close skips
// Clients.GetByListener, then stops every client until Server.Close, which
// waits for them, returns. It reports a failure on t after 10 s rather than
// hang.
func Close(t testing.TB, srv *mqttsrv.Server, tcp *listeners.TCP) {
	t.Helper()
	tcp.Close(func(string) {})
	closed := make(chan struct{})
	go func() {
		_ = srv.Close()
		close(closed)
	}()
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		for _, client := range srv.Clients.GetAll() {
			client.Stop(errors.New("test broker closing"))
		}
		select {
		case <-closed:
			return
		case <-deadline.C:
			t.Error("the embedded mqtt test broker did not close within 10 s")
			return
		case <-tick.C:
		}
	}
}
