// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package broker

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	mqttsrv "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/packets"

	"github.com/ori-platform/ori-gateway/internal/contracts"
)

// publishedTopics records the topic of every publish the broker takes.
type publishedTopics struct {
	mqttsrv.HookBase
	topics chan string
}

func (h *publishedTopics) ID() string { return "published-topics" }

func (h *publishedTopics) Provides(b byte) bool { return b == mqttsrv.OnPublished }

func (h *publishedTopics) OnPublished(_ *mqttsrv.Client, pk packets.Packet) {
	h.topics <- pk.TopicName
}

// TestPublishRefusesAFirmwareInboundTopic: a publish on any firmware node's
// inbound topic, for any device segment, is refused ErrFirmwareTopic before it
// reaches the broker, retained or not: the broker takes no publish until a
// gateway topic published after them.
func TestPublishRefusesAFirmwareInboundTopic(t *testing.T) {
	srv, brokerURL, stop := startTestBrokerServer(t)
	defer stop()
	seen := &publishedTopics{topics: make(chan string, 64)}
	if err := srv.AddHook(seen, nil); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	pub := testClient(t, brokerURL, "pub-fw", Options{})
	if err := pub.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer pub.Disconnect(ctx)
	received := seen.topics

	for _, suffix := range []string{"cmd", "provision", "runtime", "config"} {
		for _, device := range []string{"ori-fw-7c9f2b3a", "fw", "+", ""} {
			topic := "ori/fw/" + device + "/" + suffix
			for _, retain := range []bool{false, true} {
				if err := pub.Publish(ctx, topic, 1, retain, nil); !errors.Is(err, ErrFirmwareTopic) {
					t.Errorf("publish %q retain=%v: %v, want ErrFirmwareTopic", topic, retain, err)
				}
			}
		}
	}
	const control = "ori/device-a/reasoning/response"
	if err := pub.Publish(ctx, control, 1, false, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-received:
		if got != control {
			t.Fatalf("the broker carried %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the control publish")
	}
}

// TestPublishRefusesAFirmwareTopicWhileDisconnected: the refusal comes before
// the connection check, so it does not depend on the broker.
func TestPublishRefusesAFirmwareTopicWhileDisconnected(t *testing.T) {
	c := testClient(t, "tcp://127.0.0.1:1", "offline", Options{})
	if err := c.Publish(context.Background(), "ori/fw/x/cmd", 1, false, nil); !errors.Is(err, ErrFirmwareTopic) {
		t.Fatalf("got %v, want ErrFirmwareTopic", err)
	}
}

// TestFirmwareInboundTopicIsExact: only ori/fw/<device>/<suffix> with one of
// the four suffixes is refused; every gateway family, instantiated with the
// device fw, and near misses are not.
func TestFirmwareInboundTopicIsExact(t *testing.T) {
	for _, topic := range []string{"ori/fw/x/cmd", "ori/fw/x/provision", "ori/fw/x/runtime", "ori/fw/x/config", "ori/fw//cmd"} {
		if !firmwareInboundTopic(topic) {
			t.Errorf("%q is not refused", topic)
		}
	}
	for family := range contracts.PayloadMaxima {
		topic := strings.NewReplacer("{device_id}", "fw", "{request_id}", "req-1").Replace(family)
		if firmwareInboundTopic(topic) {
			t.Errorf("the gateway family %q, as %q, is refused", family, topic)
		}
	}
	for _, topic := range []string{
		"ori/fw/x/telemetry", "ori/fw/x/status", "ori/fw/x/manifest",
		"ori/fw/x/cmd/extra", "ori/fw/cmd", "ora/fw/x/cmd", "fw/fw/x/cmd", "/ori/fw/x/cmd", "ori/FW/x/cmd", "ori/fw/x/CMD", "ori/fw/x/cmd ",
	} {
		if firmwareInboundTopic(topic) {
			t.Errorf("%q is refused", topic)
		}
	}
}
