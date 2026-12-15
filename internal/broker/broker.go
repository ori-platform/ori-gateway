// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package broker provides a thin MQTT transport wrapper for the gateway.
// Publish while disconnected fails immediately; messages are not queued.
package broker

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"

	"github.com/ori-platform/ori-gateway/internal/asynclog"
	"github.com/ori-platform/ori-gateway/internal/transportsec"
)

const (
	defaultReconnectInitial = 1 * time.Second
	defaultReconnectMax     = 30 * time.Second
	defaultDisconnectMS     = 250
)

// MessageHandler receives decoded MQTT payloads. Implementations must not panic;
// the broker recovers panics and logs a warning.
type MessageHandler func(topic string, payload []byte)

// Options configures a Client.
type Options struct {
	BrokerURL string
	ClientID  string
	Logger    *slog.Logger

	// Username and Password are the MQTT CONNECT credentials, used byte for
	// byte and never written into a URL. With Username empty the CONNECT
	// carries neither.
	Username string
	Password []byte

	// TLS is the client configuration for an mqtts endpoint: the gateway's
	// verification and trust. Nil for a plaintext endpoint.
	TLS *tls.Config

	// PersistentSession preserves QoS 1 subscriptions while this stable client
	// identity is disconnected. It is reserved for durable application
	// protocols whose own acknowledgements govern retirement.
	PersistentSession bool

	// ReconnectInitial and ReconnectMax tune Paho auto-reconnect backoff.
	// Zero values use 1s initial and 30s max.
	ReconnectInitial time.Duration
	ReconnectMax     time.Duration

	// Ingress counts every subscription's size and volume refusals. One value
	// is shared by every client of a process; nil gives the client its own.
	Ingress *IngressStats

	// Devices are the configured device IDs: a wildcard subscription keeps a
	// rate for each, and one shared by every other device segment.
	Devices []string
}

// Client wraps Eclipse Paho with explicit connection lifecycle and subscription tracking.
type Client struct {
	opts    Options
	log     *slog.Logger
	logs    *asynclog.Queue
	ingress *IngressStats

	mu            sync.Mutex
	connected     bool
	paho          mqtt.Client
	subscriptions map[string]subscription
}

type subscription struct {
	qos     byte
	handler MessageHandler
	gate    *ingressGate
	// admit, when set, reserves what the handler's family allows one device
	// to hold, after size and rate and before the member rule.
	admit Admit
}

// Admit is a handler's own bound on what one device may hold, checked for each
// message after its size and rate and before the Payload Member Rule reads
// it. It reads nothing of the message but its topic. A false ok drops the
// message: the callee has counted it (IngressStats.Drop) or refused it
// uncounted, and the message is never parsed, routed or answered. A true ok
// reserves a place that release frees. The wrapper calls release when the
// member rule refuses the message; the handler it then runs owns the place.
type Admit func(topic string) (release func(), ok bool)

type admitKey struct{}

// WithAdmit returns a context under which Subscribe checks admit for each
// message of the subscription it makes.
func WithAdmit(ctx context.Context, admit Admit) context.Context {
	return context.WithValue(ctx, admitKey{}, admit)
}

// AdmitFrom returns the Admit a Subscribe context carries, or nil.
func AdmitFrom(ctx context.Context) Admit {
	admit, _ := ctx.Value(admitKey{}).(Admit)
	return admit
}

// New validates options and constructs a Client. Call Connect before Subscribe or Publish.
func New(opts Options) (*Client, error) {
	if opts.BrokerURL == "" {
		return nil, ErrEmptyBrokerURL
	}
	if opts.ClientID == "" {
		return nil, ErrEmptyClientID
	}

	given := opts.Logger
	if given == nil {
		given = slog.Default()
	}
	// Records are written off paho's routing goroutine, so a logger that
	// blocks never holds the messages behind the one being logged.
	log, logs := asynclog.New(given.Handler(), "mqtt log lines dropped behind a logger that blocked")

	reconnectInitial := opts.ReconnectInitial
	if reconnectInitial == 0 {
		reconnectInitial = defaultReconnectInitial
	}
	reconnectMax := opts.ReconnectMax
	if reconnectMax == 0 {
		reconnectMax = defaultReconnectMax
	}
	opts.ReconnectInitial = reconnectInitial
	opts.ReconnectMax = reconnectMax

	pahoOpts := mqtt.NewClientOptions()
	pahoOpts.AddBroker(opts.BrokerURL)
	pahoOpts.SetClientID(opts.ClientID)
	if opts.Username != "" {
		pahoOpts.SetUsername(opts.Username)
		pahoOpts.SetPassword(string(opts.Password))
	}
	if opts.TLS != nil {
		pahoOpts.SetTLSConfig(opts.TLS)
	}
	// Every connection is dialled directly to the configured endpoint. Paho's
	// own dial would take a proxy from the environment, which would carry a
	// plaintext loopback connection, credentials included, off the host.
	pahoOpts.SetCustomOpenConnectionFn(dialDirect)
	pahoOpts.SetCleanSession(!opts.PersistentSession)
	pahoOpts.SetAutoReconnect(true)
	pahoOpts.SetConnectRetryInterval(reconnectInitial)
	pahoOpts.SetMaxReconnectInterval(reconnectMax)

	ingress := opts.Ingress
	if ingress == nil {
		ingress = NewIngressStats(given)
	}
	c := &Client{
		opts:          opts,
		log:           log,
		logs:          logs,
		ingress:       ingress,
		subscriptions: make(map[string]subscription),
	}

	pahoOpts.SetConnectionLostHandler(func(_ mqtt.Client, err error) {
		c.mu.Lock()
		c.connected = false
		c.mu.Unlock()
		if err != nil {
			c.log.Warn("mqtt connection lost", "error", err)
		} else {
			c.log.Warn("mqtt connection lost")
		}
	})

	pahoOpts.SetOnConnectHandler(func(_ mqtt.Client) {
		c.mu.Lock()
		c.connected = true
		c.mu.Unlock()
		c.resubscribeAll()
	})

	c.paho = mqtt.NewClient(pahoOpts)
	return c, nil
}

// Connect establishes the MQTT session. It is an error to call Connect while already connected.
func (c *Client) Connect(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	c.mu.Lock()
	if c.connected {
		c.mu.Unlock()
		return ErrAlreadyConnected
	}
	c.mu.Unlock()

	token := c.paho.Connect()
	if err := waitToken(ctx, token); err != nil {
		return fmt.Errorf("broker: connect: %w", err)
	}
	if token.Error() == nil {
		c.mu.Lock()
		c.connected = true
		c.mu.Unlock()
	}
	return token.Error()
}

// Disconnect closes the MQTT session. Further Subscribe and Publish calls return ErrNotConnected.
func (c *Client) Disconnect(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	c.mu.Lock()
	if !c.connected {
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()

	c.paho.Disconnect(defaultDisconnectMS)

	c.mu.Lock()
	c.connected = false
	c.mu.Unlock()
	return nil
}

// Subscribe registers a handler for topic. Duplicate subscribe with the same topic and qos is a no-op.
// A second subscribe for the same topic with a different handler returns ErrSubscriptionExists.
// A topic outside the gateway-api/v2 Payload Size table, or without an ingress
// rate, cannot be subscribed: every message is bounded before its handler runs.
func (c *Client) Subscribe(ctx context.Context, topic string, qos byte, handler MessageHandler) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if topic == "" {
		return ErrEmptyTopic
	}
	if err := validateQoS(qos); err != nil {
		return err
	}
	if handler == nil {
		return fmt.Errorf("broker: handler must not be nil")
	}
	gate, err := newIngressGate(topic, c.opts.Devices, c.ingress, time.Now)
	if err != nil {
		return err
	}

	c.mu.Lock()
	if !c.connected {
		c.mu.Unlock()
		return ErrNotConnected
	}
	if existing, ok := c.subscriptions[topic]; ok {
		if existing.qos == qos && handlersEqual(existing.handler, handler) {
			c.mu.Unlock()
			return nil
		}
		c.mu.Unlock()
		return ErrSubscriptionExists
	}
	sub := subscription{qos: qos, handler: handler, gate: gate, admit: AdmitFrom(ctx)}
	c.subscriptions[topic] = sub
	c.mu.Unlock()

	token := c.paho.Subscribe(topic, qos, c.wrapHandler(sub))
	if err := waitToken(ctx, token); err != nil {
		c.mu.Lock()
		delete(c.subscriptions, topic)
		c.mu.Unlock()
		return fmt.Errorf("broker: subscribe: %w", err)
	}
	if token.Error() != nil {
		c.mu.Lock()
		delete(c.subscriptions, topic)
		c.mu.Unlock()
	}
	return token.Error()
}

// firmwareInboundSuffixes are the last segments of a firmware node's inbound
// topics, ori/fw/<device_id>/<suffix>: cmd and provision (firmware-commands/v1
// MQTT Transport Binding), runtime (firmware-commands/v2 runtime liveness) and
// config (device-configuration/v1).
var firmwareInboundSuffixes = map[string]bool{"cmd": true, "provision": true, "runtime": true, "config": true}

// firmwareInboundTopic reports whether topic is a firmware node's inbound
// topic, for any device segment, the empty one included.
func firmwareInboundTopic(topic string) bool {
	parts := strings.Split(topic, "/")
	return len(parts) == 4 && parts[0] == "ori" && parts[1] == "fw" && firmwareInboundSuffixes[parts[3]]
}

// Publish sends payload to topic. Publish while disconnected returns
// ErrNotConnected immediately. A firmware node's inbound topic is refused
// ErrFirmwareTopic before anything reaches the client, connected or not.
func (c *Client) Publish(ctx context.Context, topic string, qos byte, retain bool, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if topic == "" {
		return ErrEmptyTopic
	}
	if firmwareInboundTopic(topic) {
		return ErrFirmwareTopic
	}
	if err := validateQoS(qos); err != nil {
		return err
	}

	c.mu.Lock()
	if !c.connected {
		c.mu.Unlock()
		return ErrNotConnected
	}
	c.mu.Unlock()

	token := c.paho.Publish(topic, qos, retain, payload)
	if err := waitToken(ctx, token); err != nil {
		return fmt.Errorf("broker: publish: %w", err)
	}
	return token.Error()
}

// IsConnected reports whether the client believes it has an active MQTT session.
func (c *Client) IsConnected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.connected
}

func (c *Client) wrapHandler(sub subscription) mqtt.MessageHandler {
	return func(_ mqtt.Client, msg mqtt.Message) {
		// Size, then rate, then the handler's bound on what a device may hold,
		// then the member rule, before anything else: a
		// refused payload is never routed, verified or answered, and is
		// recorded by family and size class or reason only (gateway-api/v2
		// Payload Size, Payload Volume and Payload Member Rule).
		if !sub.gate.admitVolume(msg.Topic(), len(msg.Payload())) {
			return
		}
		if msg.Retained() && !sub.gate.retained {
			c.log.Warn("mqtt retained message rejected", "topic", msg.Topic())
			return
		}
		var release func()
		if sub.admit != nil {
			var ok bool
			if release, ok = sub.admit(msg.Topic()); !ok {
				return
			}
		}
		if !sub.gate.admitMembers(msg.Payload()) {
			if release != nil {
				release()
			}
			return
		}
		defer func() {
			if r := recover(); r != nil {
				c.log.Warn("mqtt message handler panic", "topic", msg.Topic(), "recover", r)
			}
		}()
		sub.handler(msg.Topic(), msg.Payload())
	}
}

func (c *Client) resubscribeAll() {
	c.mu.Lock()
	subs := make([]struct {
		topic string
		sub   subscription
	}, 0, len(c.subscriptions))
	for topic, sub := range c.subscriptions {
		subs = append(subs, struct {
			topic string
			sub   subscription
		}{topic: topic, sub: sub})
	}
	c.mu.Unlock()

	for _, item := range subs {
		token := c.paho.Subscribe(item.topic, item.sub.qos, c.wrapHandler(item.sub))
		if !token.WaitTimeout(10 * time.Second) {
			c.log.Warn("mqtt resubscribe timed out", "topic", item.topic)
			continue
		}
		if err := token.Error(); err != nil {
			c.log.Warn("mqtt resubscribe failed", "topic", item.topic, "error", err)
		}
	}
}

// tokenWaitBound bounds a token wait whose context has no deadline.
var tokenWaitBound = 30 * time.Second

// waitToken waits for token within ctx, ending the wait as soon as ctx ends,
// cancelled or past its deadline. A context without a deadline waits
// tokenWaitBound at most. A token that completed is taken even when ctx ended
// at the same moment.
func waitToken(ctx context.Context, token mqtt.Token) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	var bound <-chan time.Time
	if _, ok := ctx.Deadline(); !ok {
		timer := time.NewTimer(tokenWaitBound)
		defer timer.Stop()
		bound = timer.C
	}
	select {
	case <-token.Done():
		return token.Error()
	case <-ctx.Done():
	case <-bound:
	}
	select {
	case <-token.Done():
		return token.Error()
	default:
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return context.DeadlineExceeded
}

func validateQoS(qos byte) error {
	if qos > 2 {
		return ErrInvalidQoS
	}
	return nil
}

func handlersEqual(a, b MessageHandler) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return fmt.Sprintf("%p", a) == fmt.Sprintf("%p", b)
}

// DefaultClientID returns a stable-ish client id for this process.
func DefaultClientID() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "unknown"
	}
	return "ori-gateway-" + host
}

// dialDirect opens the connection to the endpoint itself, never through a
// proxy: plaintext for tcp and mqtt, and for mqtts a TLS handshake under the
// client's own configuration, completed before any MQTT byte is sent.
func dialDirect(uri *url.URL, options mqtt.ClientOptions) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: options.ConnectTimeout}
	switch uri.Scheme {
	case "tcp", "mqtt":
		return dialer.Dial("tcp", uri.Host)
	case "mqtts":
		return transportsec.Dial(dialer, uri.Host, options.TLSConfig)
	default:
		return nil, fmt.Errorf("broker: scheme %q is not tcp, mqtt or mqtts", uri.Scheme)
	}
}
