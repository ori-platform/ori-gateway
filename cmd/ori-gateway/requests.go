// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"github.com/ori-platform/ori-gateway/internal/broker"
	"github.com/ori-platform/ori-gateway/internal/contracts"
)

// requestPool runs the handlers of the families it serves off the broker
// callback, so a provider call or a reply's publish never holds the client's
// ordered message delivery. A reply waits for its PUBACK, which paho cannot
// read while the callback that published it still holds delivery; every
// later message on the client, runtime heartbeats included, would wait with
// it.
//
// What a device holds of each family is bounded as the ingress rate is: each
// configured device has its own allowance, the family's burst, and every
// other device segment shares one, so no sender can take a configured
// device's. The broker's wrapper checks the bound through admit, after size and
// rate and before the Payload Member Rule, so a message over it is dropped
// unparsed and unanswered and counted as a volume drop (gateway-api/v2
// Payload Volume); its runtime times out and
// falls back, or keeps its bytes and carries them again. Each message is
// admitted through the callback gate as it is accepted, so none is accepted
// once the stop is decided and shutdown joins every one accepted (GW-15);
// one still waiting when the stop is decided is released without being
// handled. Its PUBACK was already sent, so the broker does not deliver it
// again: a runtime retries an unacknowledged carriage, falls back from an
// unanswered request, and carries a returned artifact whose acknowledgement
// was skipped again after the restart.
//
// An unordered pool runs each message on its own goroutine. An ordered pool
// runs each device's messages, of every family it serves, one at a time in
// the order they arrived, on a goroutine that lives while that device has
// messages waiting.
type requestPool struct {
	ordered    bool
	limits     map[string]int
	gate       *callbackGate
	ingress    *broker.IngressStats
	logger     *slog.Logger
	configured map[string]bool

	mu       sync.Mutex
	held     map[heldKey]int
	queued   map[string][]pendingRequest
	draining map[string]bool
}

type heldKey struct {
	device string
	family string
}

type pendingRequest struct {
	topic   string
	payload []byte
	family  string
	handle  broker.MessageHandler
	release func()
}

// newRequestPool returns an unordered pool for families.
func newRequestPool(devices []string, gate *callbackGate, ingress *broker.IngressStats, logger *slog.Logger, families ...string) *requestPool {
	configured := make(map[string]bool, len(devices))
	for _, deviceID := range devices {
		configured[deviceID] = true
	}
	limits := make(map[string]int, len(families))
	for _, family := range families {
		limits[family] = broker.IngressRates[family].Burst
	}
	return &requestPool{
		limits:     limits,
		gate:       gate,
		ingress:    ingress,
		logger:     logger,
		configured: configured,
		held:       make(map[heldKey]int),
		queued:     make(map[string][]pendingRequest),
		draining:   make(map[string]bool),
	}
}

// newOrderedRequestPool is newRequestPool for families whose messages from
// one device are handled one at a time, in arrival order across them all.
func newOrderedRequestPool(devices []string, gate *callbackGate, ingress *broker.IngressStats, logger *slog.Logger, families ...string) *requestPool {
	p := newRequestPool(devices, gate, ingress, logger, families...)
	p.ordered = true
	return p
}

// newEvidencePool is the pool for the evidence client: outbound carriages and
// inbound acknowledgements share one ordered queue per device, so a device's
// are handled in the order they arrived, as on the client, and each family
// keeps its own allowance.
func newEvidencePool(devices []string, gate *callbackGate, ingress *broker.IngressStats, logger *slog.Logger) *requestPool {
	return newOrderedRequestPool(devices, gate, ingress, logger,
		contracts.FamilyEvidenceOutbound, contracts.FamilyEvidenceInboundAck)
}

// subscribe subscribes topic on client with handle run through the pool. A
// topic outside the families the pool serves is refused.
func (p *requestPool) subscribe(ctx context.Context, client brokerClient, topic string, qos byte, handle broker.MessageHandler) error {
	family, ok := contracts.PayloadFamily(topic)
	if _, served := p.limits[family]; !ok || !served {
		return fmt.Errorf("request pool does not serve the family of %q", topic)
	}
	return client.Subscribe(broker.WithAdmit(ctx, p.admit(family)), topic, qos, p.handler(family, handle))
}

// heldKeyOf is the allowance topic's message counts against.
func (p *requestPool) heldKeyOf(family, topic string) heldKey {
	device := requestDeviceSegment(topic)
	if !p.configured[device] {
		device = ""
	}
	return heldKey{device: device, family: family}
}

// admit is the family's Admit: the broker's wrapper calls it for each message
// after size and rate and before the member rule, so a message over what its
// device may hold is dropped unparsed. A message after the decision to stop is
// refused at the callback gate (GW-15) before the bound: it reserves no place
// and adds no held-limit drop, though size and rate, judged before this hook,
// may already have counted it. The check
// and the place are one step under the pool's lock, so concurrent deliveries
// never exceed the allowance; the release it returns frees the place and
// the gate's admission, for a message the member rule then refuses.
func (p *requestPool) admit(family string) broker.Admit {
	return func(topic string) (func(), bool) {
		key := p.heldKeyOf(family, topic)
		p.mu.Lock()
		if !p.gate.enter() {
			p.mu.Unlock()
			return nil, false
		}
		if p.held[key] >= p.limits[family] {
			p.mu.Unlock()
			p.gate.running.Done()
			p.ingress.Drop(family, 0)
			return nil, false
		}
		p.held[key]++
		p.mu.Unlock()
		return func() {
			p.mu.Lock()
			p.unhold(key)
			p.mu.Unlock()
			p.gate.running.Done()
		}, true
	}
}

// unhold frees one place of key. The caller holds p.mu.
func (p *requestPool) unhold(key heldKey) {
	p.held[key]--
	if p.held[key] == 0 {
		delete(p.held, key)
	}
}

// handler runs handle for a message admit accepted, which owns its place and
// its admission from here.
func (p *requestPool) handler(family string, handle broker.MessageHandler) broker.MessageHandler {
	return func(topic string, payload []byte) {
		device := p.heldKeyOf(family, topic).device
		req := pendingRequest{topic: topic, payload: payload, family: family, handle: handle, release: p.gate.running.Done}
		if !p.ordered {
			go p.run(device, req)
			return
		}
		p.mu.Lock()
		p.queued[device] = append(p.queued[device], req)
		start := !p.draining[device]
		p.draining[device] = true
		p.mu.Unlock()
		if start {
			go p.drain(device)
		}
	}
}

// drain runs device's queued messages in order until none is left.
func (p *requestPool) drain(device string) {
	for {
		p.mu.Lock()
		req := p.queued[device][0]
		p.queued[device] = p.queued[device][1:]
		p.mu.Unlock()
		if last := p.run(device, req); last {
			return
		}
	}
}

// run handles req, unless the stop has been decided, and reports whether it was
// the last message an ordered pool held queued for device. Releasing req's
// admission is the last thing it does, so nothing touches the pool once the
// gate has joined every message.
func (p *requestPool) run(device string, req pendingRequest) (last bool) {
	defer func() {
		if r := recover(); r != nil {
			p.logger.Warn("mqtt message handler panic", "topic", req.topic, "recover", r)
		}
		key := heldKey{device: device, family: req.family}
		p.mu.Lock()
		p.unhold(key)
		if p.ordered && len(p.queued[device]) == 0 {
			delete(p.queued, device)
			delete(p.draining, device)
			last = true
		}
		p.mu.Unlock()
		req.release()
	}()
	if p.gate.refused() {
		return false
	}
	req.handle(req.topic, req.payload)
	return false
}

// requestDeviceSegment is the device segment of an ori/{device_id}/... topic.
func requestDeviceSegment(topic string) string {
	rest, ok := strings.CutPrefix(topic, "ori/")
	if !ok {
		return ""
	}
	deviceID, _, _ := strings.Cut(rest, "/")
	return deviceID
}
