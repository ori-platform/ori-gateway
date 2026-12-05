// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package broker

import (
	"errors"
	"net"
	"net/url"
	"testing"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"

	"github.com/ori-platform/ori-gateway/internal/transportsec"
)

// TestAnMQTTSDialWithoutAConfigurationIsRefused: an mqtts endpoint is never
// dialled under the TLS library's defaults, whose groups lie outside the
// policy; the dial fails before any byte is sent.
func TestAnMQTTSDialWithoutAConfigurationIsRefused(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		if conn, err := listener.Accept(); err == nil {
			accepted <- struct{}{}
			conn.Close()
		}
	}()
	uri := &url.URL{Scheme: "mqtts", Host: listener.Addr().String()}
	if _, err := dialDirect(uri, mqtt.ClientOptions{ConnectTimeout: time.Second}); !errors.Is(err, transportsec.ErrNoConfig) {
		t.Fatalf("dial = %v, want ErrNoConfig", err)
	}
	select {
	case <-accepted:
		t.Fatal("a connection was opened")
	case <-time.After(100 * time.Millisecond):
	}
}
