// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package broker

import (
	"context"
	"errors"
	"fmt"
	"github.com/ori-platform/ori-gateway/internal/contracts"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mqttsrv "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/hooks/auth"
	"github.com/mochi-mqtt/server/v2/listeners"
	"github.com/mochi-mqtt/server/v2/packets"

	"github.com/ori-platform/ori-gateway/internal/mochitest"
)

func startTestBroker(t *testing.T) (brokerURL string, stop func()) {
	t.Helper()
	_, brokerURL, stop = startTestBrokerServer(t)
	return brokerURL, stop
}

// startTestBrokerServer is startTestBroker, also returning the server so a
// test can wait on what the broker itself observes.
func startTestBrokerServer(t *testing.T) (srv *mqttsrv.Server, brokerURL string, stop func()) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}

	srv = mqttsrv.New(&mqttsrv.Options{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err := srv.AddHook(new(auth.AllowHook), nil); err != nil {
		t.Fatal(err)
	}
	tcp := listeners.NewTCP(listeners.Config{ID: "test", Address: addr})
	if err := srv.AddListener(tcp); err != nil {
		t.Fatal(err)
	}
	// AddListener has already bound the socket, and Serve starts its accept loop
	// before returning. A raw TCP readiness probe is unsafe here: teardown can
	// race the broker goroutine still attaching that probe as an MQTT client.
	if err := srv.Serve(); err != nil {
		t.Fatal(err)
	}

	return srv, "tcp://" + addr, func() { mochitest.Close(t, srv, tcp) }
}

func testClient(t *testing.T, brokerURL, clientID string, opts Options) *Client {
	t.Helper()
	opts.BrokerURL = brokerURL
	opts.ClientID = clientID
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	c, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNewValidation(t *testing.T) {
	if _, err := New(Options{BrokerURL: "", ClientID: "c1"}); err != ErrEmptyBrokerURL {
		t.Fatalf("got %v", err)
	}
	if _, err := New(Options{BrokerURL: "tcp://localhost:1883", ClientID: ""}); err != ErrEmptyClientID {
		t.Fatalf("got %v", err)
	}
}

func TestConnectAndPublish(t *testing.T) {
	brokerURL, stop := startTestBroker(t)
	defer stop()

	ctx := context.Background()
	sub := testClient(t, brokerURL, "sub-1", Options{})
	pub := testClient(t, brokerURL, "pub-1", Options{})

	if err := sub.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer sub.Disconnect(ctx)

	if err := pub.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer pub.Disconnect(ctx)

	const topic = "ori/device-a/reasoning/request"
	received := make(chan []byte, 1)
	handler := func(_ string, payload []byte) {
		received <- append([]byte(nil), payload...)
	}
	if err := sub.Subscribe(ctx, topic, QoSReasoning, handler); err != nil {
		t.Fatal(err)
	}

	want := []byte(`{"hello":"gateway"}`)
	if err := pub.Publish(ctx, topic, QoSReasoning, false, want); err != nil {
		t.Fatal(err)
	}

	select {
	case got := <-received:
		if string(got) != string(want) {
			t.Fatalf("payload = %q, want %q", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for published message")
	}
}

func TestPersistentSessionReceivesQoSOneMessagePublishedWhileDisconnected(t *testing.T) {
	srv, brokerURL, stop := startTestBrokerServer(t)
	defer stop()
	queued := &queuedHook{clientID: "persistent-evidence-sub", queued: make(chan struct{}, 1)}
	if err := srv.AddHook(queued, nil); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	sub := testClient(t, brokerURL, "persistent-evidence-sub", Options{PersistentSession: true})
	pub := testClient(t, brokerURL, "persistent-evidence-pub", Options{})
	if err := sub.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	received := make(chan []byte, 1)
	if err := sub.Subscribe(ctx, "ori/device-a/evidence/inbound/ack", QoSReasoning, func(_ string, payload []byte) {
		received <- append([]byte(nil), payload...)
	}); err != nil {
		t.Fatal(err)
	}
	if err := sub.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	// Disconnect returns before the broker has removed the client. Publish
	// only once the broker has, so the message is published while the
	// session is disconnected, as the test's name says.
	deadline := time.Now().Add(10 * time.Second)
	for atomic.LoadInt64(&srv.Info.ClientsConnected) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the broker never observed the subscriber disconnect")
		}
		time.Sleep(time.Millisecond)
	}
	if err := pub.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer pub.Disconnect(ctx)
	if err := pub.Publish(ctx, "ori/device-a/evidence/inbound/ack", QoSReasoning, false, []byte(`{"artifact":"authority"}`)); err != nil {
		t.Fatal(err)
	}
	// The embedded broker acknowledges the publisher before it fans the
	// message out, and a reconnect that takes the session over in between can
	// leave the message on the session it replaced. Reconnect only once the
	// message is queued on the subscriber's session.
	select {
	case <-queued.queued:
	case <-time.After(10 * time.Second):
		t.Fatal("the broker never queued the message for the disconnected session")
	}
	if err := sub.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer sub.Disconnect(ctx)
	select {
	case got := <-received:
		if string(got) != `{"artifact":"authority"}` {
			t.Fatalf("queued payload = %q", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("persistent evidence session lost QoS 1 message")
	}
}

func TestSubscribeReceives(t *testing.T) {
	brokerURL, stop := startTestBroker(t)
	defer stop()

	ctx := context.Background()
	c := testClient(t, brokerURL, "recv-1", Options{})
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer c.Disconnect(ctx)

	var count atomic.Int32
	handler := func(topic string, payload []byte) {
		if topic != "ori/device-a/runtime/heartbeat" {
			t.Errorf("unexpected topic %q", topic)
		}
		if string(payload) != `{"ok":true}` {
			t.Errorf("unexpected payload %q", payload)
		}
		count.Add(1)
	}
	if err := c.Subscribe(ctx, "ori/device-a/runtime/heartbeat", QoSHeartbeat, handler); err != nil {
		t.Fatal(err)
	}
	if err := c.Publish(ctx, "ori/device-a/runtime/heartbeat", QoSHeartbeat, false, []byte(`{"ok":true}`)); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for count.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if count.Load() == 0 {
		t.Fatal("handler was not invoked")
	}
}

func TestDisconnectClean(t *testing.T) {
	brokerURL, stop := startTestBroker(t)
	defer stop()

	ctx := context.Background()
	c := testClient(t, brokerURL, "disc-1", Options{})
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	if c.IsConnected() {
		t.Fatal("expected disconnected")
	}
	if err := c.Publish(ctx, "ori/gateway/health", QoSHeartbeat, false, nil); err != ErrNotConnected {
		t.Fatalf("publish err = %v, want ErrNotConnected", err)
	}
	if err := c.Subscribe(ctx, "ori/device-a/runtime/heartbeat", QoSHeartbeat, func(string, []byte) {}); err != ErrNotConnected {
		t.Fatalf("subscribe err = %v, want ErrNotConnected", err)
	}
}

func TestSubscribeBeforeConnect(t *testing.T) {
	brokerURL, stop := startTestBroker(t)
	defer stop()

	c := testClient(t, brokerURL, "pre-1", Options{})
	err := c.Subscribe(context.Background(), "ori/device-a/runtime/heartbeat", QoSHeartbeat, func(string, []byte) {})
	if err != ErrNotConnected {
		t.Fatalf("got %v, want ErrNotConnected", err)
	}
}

func TestPublishWhileDisconnected(t *testing.T) {
	brokerURL, stop := startTestBroker(t)
	defer stop()

	c := testClient(t, brokerURL, "pub-offline", Options{})
	err := c.Publish(context.Background(), "ori/gateway/health", QoSHeartbeat, false, []byte("x"))
	if err != ErrNotConnected {
		t.Fatalf("got %v, want ErrNotConnected", err)
	}
}

func TestDuplicateSubscribeIdempotent(t *testing.T) {
	brokerURL, stop := startTestBroker(t)
	defer stop()

	ctx := context.Background()
	c := testClient(t, brokerURL, "dup-1", Options{})
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer c.Disconnect(ctx)

	handler := func(string, []byte) {}
	topic := "ori/device-b/reasoning/request"
	if err := c.Subscribe(ctx, topic, QoSReasoning, handler); err != nil {
		t.Fatal(err)
	}
	if err := c.Subscribe(ctx, topic, QoSReasoning, handler); err != nil {
		t.Fatalf("duplicate subscribe should be no-op: %v", err)
	}

	other := func(string, []byte) {}
	if err := c.Subscribe(ctx, topic, QoSReasoning, other); err != ErrSubscriptionExists {
		t.Fatalf("got %v, want ErrSubscriptionExists", err)
	}
}

func TestHandlerPanicDoesNotBreakClient(t *testing.T) {
	brokerURL, stop := startTestBroker(t)
	defer stop()

	ctx := context.Background()
	c := testClient(t, brokerURL, "panic-1", Options{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer c.Disconnect(ctx)

	topic := "ori/panic-device/runtime/heartbeat"
	if err := c.Subscribe(ctx, topic, QoSReasoning, func(string, []byte) {
		panic("boom")
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.Publish(ctx, topic, QoSReasoning, false, []byte(`{"n":1}`)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if err := c.Publish(ctx, topic, QoSReasoning, false, []byte(`{"n":2}`)); err != nil {
		t.Fatalf("publish after handler panic failed: %v", err)
	}
}

func TestReconnectBackoffOptions(t *testing.T) {
	c, err := New(Options{BrokerURL: "tcp://127.0.0.1:1883", ClientID: "default-backoff"})
	if err != nil {
		t.Fatal(err)
	}
	if c.opts.ReconnectInitial != defaultReconnectInitial {
		t.Fatalf("default reconnect initial = %s, want %s", c.opts.ReconnectInitial, defaultReconnectInitial)
	}
	if c.opts.ReconnectMax != defaultReconnectMax {
		t.Fatalf("default reconnect max = %s, want %s", c.opts.ReconnectMax, defaultReconnectMax)
	}

	c, err = New(Options{
		BrokerURL:        "tcp://127.0.0.1:1883",
		ClientID:         "custom-backoff",
		ReconnectInitial: 200 * time.Millisecond,
		ReconnectMax:     500 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.opts.ReconnectInitial != 200*time.Millisecond {
		t.Fatalf("custom reconnect initial = %s", c.opts.ReconnectInitial)
	}
	if c.opts.ReconnectMax != 500*time.Millisecond {
		t.Fatalf("custom reconnect max = %s", c.opts.ReconnectMax)
	}
}

func TestReconnectIntegration(t *testing.T) {
	if os.Getenv("ORI_GATEWAY_MQTT_RECONNECT_INTEGRATION") == "" {
		t.Skip("set ORI_GATEWAY_MQTT_RECONNECT_INTEGRATION=1 to run broker restart reconnect integration test")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	brokerURL := "tcp://" + addr

	start := func() (func(), <-chan struct{}) {
		srv := mqttsrv.New(&mqttsrv.Options{
			Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		if err := srv.AddHook(new(auth.AllowHook), nil); err != nil {
			t.Fatal(err)
		}
		tcp := listeners.NewTCP(listeners.Config{ID: "test", Address: addr})
		if err := srv.AddListener(tcp); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			_ = srv.Serve()
			close(done)
		}()
		waitForTCP(t, addr)
		return func() { mochitest.Close(t, srv, tcp) }, done
	}

	closeSrv1, srv1Done := start()

	ctx := context.Background()
	c := testClient(t, brokerURL, "reconn-1", Options{
		ReconnectInitial: 200 * time.Millisecond,
		ReconnectMax:     500 * time.Millisecond,
	})
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer c.Disconnect(ctx)

	if err := c.Publish(ctx, "ori/gateway/health", QoSHeartbeat, false, []byte("before")); err != nil {
		t.Fatal(err)
	}

	closeSrv1()
	waitServerStopped(t, srv1Done)
	waitDisconnected(t, c, 3*time.Second)

	closeSrv2, srv2Done := start()
	defer func() {
		closeSrv2()
		waitServerStopped(t, srv2Done)
	}()

	deadline := time.Now().Add(30 * time.Second)
	var published atomic.Bool
	for time.Now().Before(deadline) {
		if err := c.Publish(ctx, "ori/gateway/health", QoSHeartbeat, false, []byte("after")); err == nil {
			published.Store(true)
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !published.Load() {
		t.Fatal("publish after reconnect never succeeded")
	}
	if !c.IsConnected() {
		t.Fatal("client publish succeeded after reconnect but connected flag was not restored")
	}
}

func TestConnectAlreadyConnected(t *testing.T) {
	brokerURL, stop := startTestBroker(t)
	defer stop()

	ctx := context.Background()
	c := testClient(t, brokerURL, "twice-1", Options{})
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer c.Disconnect(ctx)

	if err := c.Connect(ctx); err != ErrAlreadyConnected {
		t.Fatalf("got %v, want ErrAlreadyConnected", err)
	}
}

func TestQoSConstants(t *testing.T) {
	if QoSHeartbeat != 0 || QoSReasoning != 1 {
		t.Fatalf("unexpected qos constants: heartbeat=%d reasoning=%d", QoSHeartbeat, QoSReasoning)
	}
}

func waitDisconnected(t *testing.T, c *Client, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !c.IsConnected() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("expected disconnected")
}

func waitServerStopped(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("mqtt test broker shutdown timed out")
	}
}

func waitForTCP(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("broker at %s did not become ready", addr)
}

func TestDefaultClientID(t *testing.T) {
	id := DefaultClientID()
	if id == "" || len(id) < len("ori-gateway-") {
		t.Fatalf("unexpected client id: %q", id)
	}
}

func TestInvalidQoS(t *testing.T) {
	brokerURL, stop := startTestBroker(t)
	defer stop()

	ctx := context.Background()
	c := testClient(t, brokerURL, "qos-1", Options{})
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer c.Disconnect(ctx)

	if err := c.Publish(ctx, "t", 3, false, nil); err != ErrInvalidQoS {
		t.Fatalf("publish: got %v", err)
	}
}

func TestConcurrentSubscribePublish(t *testing.T) {
	brokerURL, stop := startTestBroker(t)
	defer stop()

	ctx := context.Background()
	c := testClient(t, brokerURL, fmt.Sprintf("conc-%d", time.Now().UnixNano()), Options{})
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer c.Disconnect(ctx)

	topic := "ori/concurrent/evidence/outbound"
	var wg sync.WaitGroup
	handler := func(string, []byte) { wg.Done() }
	if err := c.Subscribe(ctx, topic, QoSReasoning, handler); err != nil {
		t.Fatal(err)
	}

	wg.Add(1)
	if err := c.Publish(ctx, topic, QoSReasoning, false, []byte(`{"x":1}`)); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for handler")
	}
}

// stubToken implements mqtt.Token for waitToken unit tests.
type stubToken struct {
	waitOK bool
	err    error
	done   chan struct{}
}

func (s stubToken) Wait() bool { return s.waitOK }

func (s stubToken) WaitTimeout(_ time.Duration) bool { return s.waitOK }

func (s stubToken) Done() <-chan struct{} {
	if s.done == nil {
		s.done = make(chan struct{})
		if s.waitOK {
			close(s.done)
		}
	}
	return s.done
}

func (s stubToken) Error() error { return s.err }

type slowToken struct {
	release chan struct{}
}

func newSlowToken() slowToken {
	return slowToken{release: make(chan struct{})}
}

func (s slowToken) Wait() bool {
	<-s.release
	return true
}

func (s slowToken) WaitTimeout(d time.Duration) bool {
	select {
	case <-s.release:
		return true
	case <-time.After(d):
		return false
	}
}

func (s slowToken) Done() <-chan struct{} {
	ch := make(chan struct{})
	go func() {
		<-s.release
		close(ch)
	}()
	return ch
}

func (s slowToken) Error() error { return nil }

func TestWaitTokenCompleted(t *testing.T) {
	ctx := context.Background()
	if err := waitToken(ctx, stubToken{waitOK: true}); err != nil {
		t.Fatalf("waitToken: %v", err)
	}
}

func TestWaitTokenReturnsTokenError(t *testing.T) {
	want := errors.New("mqtt refused")
	err := waitToken(context.Background(), stubToken{waitOK: true, err: want})
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}

func TestWaitTokenDeadlineExceeded(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	err := waitToken(ctx, newSlowToken())
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want %v", err, context.DeadlineExceeded)
	}
}

func TestWaitTokenRespectsCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := waitToken(ctx, stubToken{waitOK: true})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want %v", err, context.Canceled)
	}
}

func TestConnectRespectsDeadline(t *testing.T) {
	// TEST-NET address with no broker; connect should not finish before ctx expires.
	c, err := New(Options{
		BrokerURL: "tcp://192.0.2.1:1883",
		ClientID:  "deadline-connect",
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	err = c.Connect(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Connect: got %v, want %v", err, context.DeadlineExceeded)
	}
	if c.IsConnected() {
		t.Fatal("client must not be connected after connect deadline")
	}
}

func TestPublishRespectsDeadline(t *testing.T) {
	brokerURL, stop := startTestBroker(t)
	defer stop()

	ctx := context.Background()
	c := testClient(t, brokerURL, "pub-deadline", Options{})
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer c.Disconnect(ctx)

	pubCtx, cancel := context.WithTimeout(context.Background(), 1*time.Nanosecond)
	defer cancel()
	time.Sleep(2 * time.Nanosecond)

	err := c.Publish(pubCtx, "ori/gateway/health", QoSHeartbeat, false, []byte("x"))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Publish: got %v, want %v", err, context.DeadlineExceeded)
	}
}

func TestSubscribeRespectsDeadline(t *testing.T) {
	brokerURL, stop := startTestBroker(t)
	defer stop()

	ctx := context.Background()
	c := testClient(t, brokerURL, "sub-deadline", Options{})
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer c.Disconnect(ctx)

	subCtx, cancel := context.WithTimeout(context.Background(), 1*time.Nanosecond)
	defer cancel()
	time.Sleep(2 * time.Nanosecond)

	err := c.Subscribe(subCtx, "ori/device-a/runtime/heartbeat", QoSHeartbeat, func(string, []byte) {})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Subscribe: got %v, want %v", err, context.DeadlineExceeded)
	}
}

type retainedTestMessage struct {
	topic    string
	payload  []byte
	retained bool
}

func (m retainedTestMessage) Duplicate() bool   { return false }
func (m retainedTestMessage) Qos() byte         { return QoSHeartbeat }
func (m retainedTestMessage) Retained() bool    { return m.retained }
func (m retainedTestMessage) Topic() string     { return m.topic }
func (m retainedTestMessage) MessageID() uint16 { return 1 }
func (m retainedTestMessage) Payload() []byte   { return m.payload }
func (m retainedTestMessage) Ack()              {}

func TestWrapHandlerRejectsRetainedMessages(t *testing.T) {
	c, err := New(Options{
		BrokerURL: "tcp://localhost:1883",
		ClientID:  "test-retained",
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	called := false
	handler := c.wrapHandler(gatedSubscription(t, c, "ori/dev-01/runtime/heartbeat", func(string, []byte) {
		called = true
	}))
	handler(nil, retainedTestMessage{topic: "ori/dev-01/runtime/heartbeat", payload: []byte("stale"), retained: true})
	if called {
		t.Fatal("retained message should not reach application handler")
	}
}

// TestWrapHandlerAdmitsRetainedOnlyForARetainedFamily: gateway-api/v2
// publishes the runtime posture and node-state records retained, so the
// broker's retained copy reaches its handler; every other received family
// still refuses one.
func TestWrapHandlerAdmitsRetainedOnlyForARetainedFamily(t *testing.T) {
	c, err := New(Options{
		BrokerURL: "tcp://localhost:1883",
		ClientID:  "test-retained-posture",
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"v":1}`)
	for family, topic := range ingressTopics {
		called := false
		handler := c.wrapHandler(gatedSubscription(t, c, topic, func(string, []byte) { called = true }))
		handler(nil, retainedTestMessage{topic: topic, payload: payload, retained: true})
		want := family == contracts.FamilyRuntimePosture || family == contracts.FamilyRuntimeNodeState
		if called != want {
			t.Errorf("%s: retained message reached its handler = %v, want %v", family, called, want)
		}
	}
}

func gatedSubscription(t *testing.T, c *Client, topic string, handler MessageHandler) subscription {
	t.Helper()
	gate, err := newIngressGate(topic, nil, c.ingress, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return subscription{qos: QoSReasoning, handler: handler, gate: gate}
}

func TestWaitTokenEndsWhenItsContextIsCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	token := newSlowToken()
	defer close(token.release)
	errs := make(chan error, 1)
	go func() { errs <- waitToken(ctx, token) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-errs:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want %v", err, context.Canceled)
		}
	case <-time.After(time.Second):
		t.Fatal("waitToken kept waiting after its context was cancelled")
	}
}

// readMQTTPacket reads one MQTT control packet: its type byte and body.
func readMQTTPacket(conn net.Conn) (byte, []byte, error) {
	var b [1]byte
	if _, err := io.ReadFull(conn, b[:]); err != nil {
		return 0, nil, err
	}
	kind, n, scale := b[0], 0, 1
	for {
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			return 0, nil, err
		}
		n += int(b[0]&127) * scale
		if b[0]&128 == 0 {
			break
		}
		scale *= 128
	}
	body := make([]byte, n)
	_, err := io.ReadFull(conn, body)
	return kind, body, err
}

// TestASubscribeEndsWhenItsContextIsCancelled subscribes through a local MQTT
// peer that accepts the connection but never acknowledges the subscribe, and
// cancels the subscribe's context, which has no deadline of its own: the
// subscribe returns at once and leaves no subscription recorded.
func TestASubscribeEndsWhenItsContextIsCancelled(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	subscribing := make(chan struct{})
	peerDone := make(chan struct{})
	go func() {
		defer close(peerDone)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if _, _, err := readMQTTPacket(conn); err != nil {
			return
		}
		if _, err := conn.Write([]byte{0x20, 2, 0, 0}); err != nil {
			return
		}
		for {
			kind, _, err := readMQTTPacket(conn)
			if err != nil {
				return
			}
			if kind>>4 == 8 {
				close(subscribing)
				_, _ = io.Copy(io.Discard, conn)
				return
			}
		}
	}()
	c := testClient(t, "tcp://"+ln.Addr().String(), "sub-cancel", Options{Devices: []string{"device-a"}})
	connectCtx, cancelConnect := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelConnect()
	if err := c.Connect(connectCtx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = c.Disconnect(context.Background())
		<-peerDone
	}()

	ctx, cancel := context.WithCancel(context.Background())
	errs := make(chan error, 1)
	go func() {
		errs <- c.Subscribe(ctx, "ori/device-a/runtime/heartbeat", QoSHeartbeat, func(string, []byte) {})
	}()
	select {
	case <-subscribing:
	case <-time.After(2 * time.Second):
		t.Fatal("the subscribe never reached the peer")
	}
	cancel()
	select {
	case err := <-errs:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Subscribe: got %v, want %v", err, context.Canceled)
		}
	case <-time.After(time.Second):
		t.Fatal("the subscribe kept waiting for an acknowledgement after its context was cancelled")
	}
	c.mu.Lock()
	_, recorded := c.subscriptions["ori/device-a/runtime/heartbeat"]
	c.mu.Unlock()
	if recorded {
		t.Fatal("a cancelled subscribe left its subscription recorded")
	}
}

// endingContext is a context that is live when first asked and done from
// then on, so a wait that checks it first finds it ended only once waiting.
type endingContext struct {
	context.Context
	asked atomic.Bool
}

func (c *endingContext) Err() error {
	if c.asked.Swap(true) {
		return context.Canceled
	}
	return nil
}

func (c *endingContext) Done() <-chan struct{} {
	done := make(chan struct{})
	close(done)
	return done
}

func TestWaitTokenTakesATokenThatCompletedAsItsContextEnded(t *testing.T) {
	want := errors.New("mqtt refused")
	for range 200 {
		ctx := &endingContext{Context: context.Background()}
		if err := waitToken(ctx, stubToken{waitOK: true, err: want}); !errors.Is(err, want) {
			t.Fatalf("got %v, want the completed token's %v", err, want)
		}
	}
}

func TestWaitTokenWithoutADeadlineIsBounded(t *testing.T) {
	saved := tokenWaitBound
	tokenWaitBound = 20 * time.Millisecond
	t.Cleanup(func() { tokenWaitBound = saved })
	token := newSlowToken()
	defer close(token.release)
	errs := make(chan error, 1)
	go func() { errs <- waitToken(context.Background(), token) }()
	select {
	case err := <-errs:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("got %v, want %v", err, context.DeadlineExceeded)
		}
	case <-time.After(time.Second):
		t.Fatal("a token wait without a deadline was not bounded")
	}
}

// queuedHook reports each QoS 1 or 2 message the broker queues on clientID's
// session, connected or not.
type queuedHook struct {
	mqttsrv.HookBase
	clientID string
	queued   chan struct{}
}

func (h *queuedHook) ID() string { return "queued-for-" + h.clientID }

func (h *queuedHook) Provides(b byte) bool { return b == mqttsrv.OnQosPublish }

func (h *queuedHook) OnQosPublish(cl *mqttsrv.Client, _ packets.Packet, _ int64, _ int) {
	if cl.ID != h.clientID {
		return
	}
	select {
	case h.queued <- struct{}{}:
	default:
	}
}
