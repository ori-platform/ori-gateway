// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package dispatcher routes validated runtime reasoning requests to a Tier 3
// provider and publishes exactly one correlated response for every valid request.
package dispatcher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sync"
	"time"

	"github.com/ori-platform/ori-gateway/internal/broker"
	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
	"github.com/ori-platform/ori-gateway/internal/provider"
	"github.com/ori-platform/ori-gateway/internal/providercap"
)

const defaultPublishTimeout = 5 * time.Second

// The site-wide bounds on reasoning provider calls, chosen for a Pi-class
// host and owned by the gateway: no request, payload or configuration raises
// them. A local single-slot model and a rate-limited cloud provider both
// serve a handful of calls at once at best, and each call holds a goroutine
// and a request payload, so four calls run at once and sixteen more may wait
// for a slot, the waiting bound being the gateway's whole backlog for the
// family. A request that finds both full is answered at once with the
// correlated error response.
const (
	maxProviderCalls   = 4
	maxWaitingRequests = 16
)

var (
	errProviderPanic = errors.New("provider panic")
	// Refused before any side effect and never answered on the response topic.
	errUnauthenticated = errors.New("unauthenticated reasoning request")
	// ErrPublishResponse is a reply the dispatcher could not publish for a
	// request it accepted: the one failure the gateway escalates under GW-6.
	// A request it refuses, malformed, unauthenticated or not fresh, is not.
	ErrPublishResponse = errors.New("dispatcher: publish response")
	// ErrRequestInFlight refuses a request whose request_id is already being
	// handled for the same device: it is not answered on its own, since the
	// request in flight answers that request_id, and it delivers nothing, so
	// it is neither a delivery failure nor a delivered reply.
	ErrRequestInFlight = errors.New("dispatcher: request_id already in flight")
)

// confidenceDecimals bounds `confidence` to four decimal places at emission.
// Go and CPython spell a non-zero float below 1e-4 differently, and the
// runtime verifies a signed response by re-serialising it, so an emitted
// value is either exactly 0 or at least 0.0001.
const confidenceDecimals = 1e4

// Publisher is the MQTT subset Dispatcher needs. broker.Client satisfies this.
type Publisher interface {
	Publish(ctx context.Context, topic string, qos byte, retain bool, payload []byte) error
}

// Dispatcher handles MQTT reasoning request payloads.
type Dispatcher struct {
	publisher       Publisher
	provider        provider.Provider
	providerTimeout time.Duration
	publishTimeout  time.Duration
	verifier        *mqttauth.Verifier
	creds           *mqttauth.Credentials
	now             func() time.Time
	signingClock    *mqttauth.SigningClock
	limiter         *providercap.Limiter

	mu       sync.Mutex
	inFlight map[inFlightKey]struct{}
}

// Options configures Dispatcher.
type Options struct {
	ProviderTimeoutMS int
	PublishTimeout    time.Duration
	// AuthVerifier verifies each request and Credentials sign each response,
	// both under the secret of the device the topic names; a previous
	// secret verifies and never signs.
	AuthVerifier *mqttauth.Verifier
	Credentials  *mqttauth.Credentials
	Now          func() time.Time
	// SigningClock issues every signed_at_ms; nil gives the component its own
	// in-process clock, which never repeats a value within the process.
	SigningClock *mqttauth.SigningClock
	// Logger receives the paced capacity log; nil gives slog.Default().
	Logger *slog.Logger
}

// New constructs a Dispatcher.
func New(publisher Publisher, reasoningProvider provider.Provider, opts Options) (*Dispatcher, error) {
	if publisher == nil {
		return nil, fmt.Errorf("dispatcher: publisher must not be nil")
	}
	if reasoningProvider == nil {
		return nil, fmt.Errorf("dispatcher: provider must not be nil")
	}
	if opts.ProviderTimeoutMS < 0 {
		return nil, fmt.Errorf("dispatcher: provider timeout must not be negative")
	}
	providerTimeout := time.Duration(opts.ProviderTimeoutMS) * time.Millisecond
	if opts.ProviderTimeoutMS == 0 {
		providerTimeout = time.Duration(config.DefaultProviderTimeoutMS) * time.Millisecond
	}
	publishTimeout := opts.PublishTimeout
	if publishTimeout == 0 {
		publishTimeout = defaultPublishTimeout
	}
	if publishTimeout < 0 {
		return nil, fmt.Errorf("dispatcher: publish timeout must not be negative")
	}
	// Every request is verified and every response signed (gateway-config/v3
	// gateway.auth).
	if opts.AuthVerifier == nil || opts.Credentials == nil {
		return nil, fmt.Errorf("dispatcher: auth verifier and credentials are required")
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &Dispatcher{
		publisher:       publisher,
		provider:        reasoningProvider,
		providerTimeout: providerTimeout,
		publishTimeout:  publishTimeout,
		verifier:        opts.AuthVerifier,
		creds:           opts.Credentials,
		now:             now,
		signingClock:    signingClockOrOwn(opts.SigningClock, now),
		limiter:         providercap.New(contracts.FamilyReasoningRequest, maxProviderCalls, maxWaitingRequests, opts.Logger),
		inFlight:        map[inFlightKey]struct{}{},
	}, nil
}

// HandleRequest validates payload, calls the provider, and publishes a response.
// Invalid payloads are returned as local errors because they may not contain a
// trustworthy device_id/request_id for response correlation.
func (d *Dispatcher) HandleRequest(ctx context.Context, topic string, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var req contracts.ReasoningRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		return fmt.Errorf("dispatcher: decode request: %w", err)
	}
	if err := contracts.ValidateRequest(req); err != nil {
		return fmt.Errorf("dispatcher: validate request: %w", err)
	}
	if req.TimeoutMS < 0 {
		return fmt.Errorf("dispatcher: validate request: timeout_ms must not be negative")
	}
	if err := validateRequestTopic(req, topic); err != nil {
		return err
	}
	// Verification precedes every side effect: the provider is never invoked
	// and nothing is published for a request the runtime did not sign. The
	// topic-device check above and this check each hold on their own.
	if _, err := d.verifier.VerifyJSON(payload, contracts.ReasoningRequestMessageType, req.DeviceID, req.RequestID); err != nil {
		return fmt.Errorf("dispatcher: %w: %v", errUnauthenticated, err)
	}
	req.Auth = nil
	key := inFlightKey{deviceID: req.DeviceID, requestID: req.RequestID}
	if !d.begin(key) {
		return ErrRequestInFlight
	}
	defer d.finish(key)

	resp, err := d.callProvider(ctx, req)
	if err != nil {
		resp = contracts.NewErrorResponse(req.RequestID, req.DeviceID, req.ActionTierHint, providerErrorMessage(err))
	} else {
		resp.DeviceID = req.DeviceID
		if err := contracts.ValidateResponseForRequest(req, resp); err != nil {
			resp = contracts.NewErrorResponse(req.RequestID, req.DeviceID, req.ActionTierHint, "provider returned invalid response")
		}
	}

	return d.publishResponse(req, resp)
}

// inFlightKey is a request's whole identity: request_id is unique only
// within its device, so two devices may use the same one at once.
type inFlightKey struct {
	deviceID  string
	requestID string
}

func (d *Dispatcher) begin(key inFlightKey) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, exists := d.inFlight[key]; exists {
		return false
	}
	d.inFlight[key] = struct{}{}
	return true
}

func (d *Dispatcher) finish(key inFlightKey) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.inFlight, key)
}

func validateRequestTopic(req contracts.ReasoningRequest, topic string) error {
	// Empty topic is allowed for direct/internal callers that already have a
	// decoded request. MQTT subscribers should pass the actual topic so the
	// dispatcher can verify topic/device correlation.
	if topic == "" {
		return nil
	}
	want, err := contracts.RequestTopic(req.DeviceID)
	if err != nil {
		return fmt.Errorf("dispatcher: request topic: %w", err)
	}
	if topic != want {
		return fmt.Errorf("dispatcher: request topic %q does not match device_id %q", topic, req.DeviceID)
	}
	return nil
}

func (d *Dispatcher) callProvider(ctx context.Context, req contracts.ReasoningRequest) (resp contracts.ReasoningResponse, err error) {
	providerTimeout := d.providerTimeout
	if req.TimeoutMS > 0 {
		requested := time.Duration(req.TimeoutMS) * time.Millisecond
		if requested < providerTimeout {
			providerTimeout = requested
		}
	}
	// The budget starts here, before a slot is taken: waiting for one and the
	// call spend the same deadline.
	providerCtx, cancel := context.WithTimeout(ctx, providerTimeout)
	defer cancel()

	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("%w: %v", errProviderPanic, recovered)
		}
	}()
	release, err := d.limiter.Acquire(ctx, providerCtx)
	if err != nil {
		return contracts.ReasoningResponse{}, err
	}
	defer release()
	return d.provider.Reason(providerCtx, req)
}

func (d *Dispatcher) publishResponse(req contracts.ReasoningRequest, resp contracts.ReasoningResponse) error {
	topic, err := contracts.ResponseTopic(req.DeviceID)
	if err != nil {
		return fmt.Errorf("dispatcher: response topic: %w", err)
	}
	payload, err := d.encodeResponse(req, resp)
	if err != nil {
		// A response that cannot be encoded, such as one carrying a NaN, is
		// answered by the family's error response, still correlated (GW-2).
		payload, err = d.encodeResponse(req, contracts.NewErrorResponse(req.RequestID, req.DeviceID, req.ActionTierHint, "provider returned invalid response"))
	} else if len(payload) > contracts.PayloadMaxima[contracts.FamilyReasoningResponse] {
		// A response over its topic's maximum is never published; the family's
		// error response goes in its place, so the runtime does not wait out
		// its timeout (gateway-api/v2 Payload Size).
		payload, err = d.encodeResponse(req, contracts.NewErrorResponse(req.RequestID, req.DeviceID, req.ActionTierHint, contracts.ErrorResponseTooLarge))
	}
	if err != nil {
		// No reply can be built for an accepted request: a delivery failure,
		// escalated under GW-6 like one that cannot be published.
		return fmt.Errorf("%w: %w", ErrPublishResponse, err)
	}
	publishCtx, cancel := context.WithTimeout(context.Background(), d.publishTimeout)
	defer cancel()
	if err := d.publisher.Publish(publishCtx, topic, broker.QoSReasoning, false, payload); err != nil {
		return fmt.Errorf("%w: %w", ErrPublishResponse, err)
	}
	return nil
}

func (d *Dispatcher) encodeResponse(req contracts.ReasoningRequest, resp contracts.ReasoningResponse) ([]byte, error) {
	// Every response carrying an error, whoever built it, goes out as the
	// family's error response: a bounded error and no other free-form content
	// (gateway-api/v2 Payload Size).
	if resp.Error != nil {
		resp = contracts.NewErrorResponse(req.RequestID, req.DeviceID, req.ActionTierHint, *resp.Error)
	}
	resp.Confidence = math.Round(resp.Confidence*confidenceDecimals) / confidenceDecimals
	resp.Auth = nil
	signedAt, err := d.signingClock.Next()
	if err != nil {
		return nil, fmt.Errorf("dispatcher: sign response: %w", err)
	}
	auth, err := d.creds.Sign(resp, contracts.ReasoningResponseMessageType, req.DeviceID, req.RequestID, signedAt)
	if err != nil {
		return nil, fmt.Errorf("dispatcher: sign response: %w", err)
	}
	resp.Auth = &auth
	payload, err := json.Marshal(resp)
	if err != nil {
		return nil, fmt.Errorf("dispatcher: encode response: %w", err)
	}
	return payload, nil
}

func providerErrorMessage(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "provider timeout"
	}
	if errors.Is(err, context.Canceled) {
		return "provider canceled"
	}
	if errors.Is(err, errProviderPanic) {
		return "provider panic"
	}
	return "provider error"
}

func signingClockOrOwn(clock *mqttauth.SigningClock, now func() time.Time) *mqttauth.SigningClock {
	if clock != nil {
		return clock
	}
	return mqttauth.NewSigningClock(now, nil)
}
