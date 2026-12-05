// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package enrichment handles advisory Tier C proposal enrichment over MQTT.
package enrichment

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/ori-platform/ori-gateway/internal/broker"
	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
	"github.com/ori-platform/ori-gateway/internal/providercap"
)

const defaultPublishTimeout = 5 * time.Second

// The site-wide bounds on enrichment provider calls, chosen for a Pi-class
// host and owned by the gateway: no request, payload or configuration raises
// them. Enrichment follows an operator's Tier C proposal, so it is rarer and
// slower than reasoning: two calls run at once and eight more may wait, the
// waiting bound being the gateway's whole backlog for the family. A request
// that finds both full is answered at once with the correlated error
// response.
const (
	maxProviderCalls   = 2
	maxWaitingRequests = 8
)

var (
	errProviderPanic = errors.New("provider panic")
	// Refused before any side effect and never answered on the response topic.
	errUnauthenticated = errors.New("unauthenticated enrichment request")
)

// Publisher is the MQTT subset Handler needs. broker.Client satisfies this.
type Publisher interface {
	Publish(ctx context.Context, topic string, qos byte, retain bool, payload []byte) error
}

// Provider generates advisory-only text for an existing Tier C proposal.
type Provider interface {
	EnrichTierC(ctx context.Context, req contracts.TierCEnrichmentRequest) (contracts.TierCEnrichmentResponse, error)
}

// Options configures Handler.
type Options struct {
	PublishTimeout time.Duration
	Logger         *slog.Logger
	// AuthVerifier and SigningSecret are set together; the previous secret
	// verifies through AuthVerifier and never signs.
	AuthVerifier  *mqttauth.Verifier
	SigningSecret string
	Now           func() time.Time
	// SigningClock issues every signed_at_ms; nil gives the component its own
	// in-process clock, which never repeats a value within the process.
	SigningClock *mqttauth.SigningClock
}

// Handler validates Tier C enrichment requests and publishes one correlated response.
type Handler struct {
	publisher      Publisher
	provider       Provider
	publishTimeout time.Duration
	logger         *slog.Logger
	verifier       *mqttauth.Verifier
	signingSecret  string
	now            func() time.Time
	signingClock   *mqttauth.SigningClock
	limiter        *providercap.Limiter
}

// NewHandler constructs a Tier C enrichment handler.
func NewHandler(publisher Publisher, provider Provider, opts Options) (*Handler, error) {
	if publisher == nil {
		return nil, fmt.Errorf("enrichment: publisher must not be nil")
	}
	if provider == nil {
		return nil, fmt.Errorf("enrichment: provider must not be nil")
	}
	publishTimeout := opts.PublishTimeout
	if publishTimeout == 0 {
		publishTimeout = defaultPublishTimeout
	}
	if publishTimeout < 0 {
		return nil, fmt.Errorf("enrichment: publish timeout must not be negative")
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	signingSecret := strings.TrimSpace(opts.SigningSecret)
	if (opts.AuthVerifier == nil) != (signingSecret == "") {
		return nil, fmt.Errorf("enrichment: auth verifier and signing secret must be configured together")
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &Handler{
		publisher:      publisher,
		provider:       provider,
		publishTimeout: publishTimeout,
		logger:         logger,
		verifier:       opts.AuthVerifier,
		signingSecret:  signingSecret,
		now:            now,
		signingClock:   signingClockOrOwn(opts.SigningClock, now),
		limiter:        providercap.New(contracts.FamilyEnrichmentRequest, maxProviderCalls, maxWaitingRequests, logger),
	}, nil
}

// HandleRequest verifies and validates payload, calls the provider, and publishes an
// advisory response. Malformed and unauthenticated requests return local errors and
// publish nothing; valid-but-rejected requests receive a correlated error response.
// The topic-device check and the signature check each hold alone, and verification
// precedes every side effect, including the correlated error response.
func (h *Handler) HandleRequest(ctx context.Context, topic string, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	deviceID, err := contracts.DeviceIDFromTierCEnrichmentRequestTopic(topic)
	if err != nil {
		return fmt.Errorf("enrichment: request topic: %w", err)
	}

	var req contracts.TierCEnrichmentRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		return fmt.Errorf("enrichment: decode request: %w", err)
	}
	if req.DeviceID != deviceID {
		return fmt.Errorf("enrichment: request topic %q does not match device_id %q", topic, req.DeviceID)
	}
	if h.verifier != nil {
		if _, err := h.verifier.VerifyJSON(payload, contracts.TierCEnrichmentRequestMessageType, deviceID, req.RequestID); err != nil {
			h.logger.Warn("tier c enrichment request refused", "device_id", deviceID, "error", err)
			return fmt.Errorf("enrichment: %w: %v", errUnauthenticated, err)
		}
	}
	req.Auth = nil
	// An error response echoes the correlation members, so it is sent only
	// when they hold their contract form and the reply fits the Payload Size
	// floor; any other request is refused unanswered.
	if !contracts.ValidRoutingID(req.RequestID) || !contracts.ValidRoutingID(req.ProposalID) {
		return fmt.Errorf("enrichment: request_id or proposal_id outside its contract form")
	}
	if err := contracts.ValidateTierCEnrichmentRequest(req); err != nil {
		return h.publishError(req, validationErrorMessage(err))
	}

	resp, err := h.callProvider(ctx, req)
	if err != nil {
		return h.publishError(req, providerErrorMessage(err))
	}
	resp.RequestID = req.RequestID
	resp.ProposalID = req.ProposalID
	resp.DeviceID = req.DeviceID
	if err := contracts.ValidateTierCEnrichmentResponseForRequest(req, resp); err != nil {
		h.logger.Warn("tier c enrichment provider returned invalid response", "request_id", req.RequestID, "error", err)
		return h.publishError(req, "provider returned invalid response")
	}
	return h.publishResponse(req, resp)
}

func (h *Handler) callProvider(ctx context.Context, req contracts.TierCEnrichmentRequest) (resp contracts.TierCEnrichmentResponse, err error) {
	providerTimeout := time.Duration(req.TimeoutMS) * time.Millisecond
	// The budget starts here, before a slot is taken: waiting for one and the
	// call spend the same deadline.
	providerCtx, cancel := context.WithTimeout(ctx, providerTimeout)
	defer cancel()

	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("%w: %v", errProviderPanic, recovered)
		}
	}()
	release, err := h.limiter.Acquire(ctx, providerCtx)
	if err != nil {
		return contracts.TierCEnrichmentResponse{}, err
	}
	defer release()
	return h.provider.EnrichTierC(providerCtx, req)
}

func (h *Handler) publishError(req contracts.TierCEnrichmentRequest, message string) error {
	resp := contracts.NewTierCEnrichmentErrorResponse(req.RequestID, req.ProposalID, req.DeviceID, message)
	return h.publishResponse(req, resp)
}

func (h *Handler) publishResponse(req contracts.TierCEnrichmentRequest, resp contracts.TierCEnrichmentResponse) error {
	topic, err := contracts.TierCEnrichmentResponseTopic(req.DeviceID)
	if err != nil {
		return fmt.Errorf("enrichment: response topic: %w", err)
	}
	payload, err := h.encodeResponse(req, resp)
	if err != nil {
		return err
	}
	if len(payload) > contracts.PayloadMaxima[contracts.FamilyEnrichmentResponse] {
		// A response over its topic's maximum is never published; the family's
		// error response goes in its place (gateway-api/v2 Payload Size).
		payload, err = h.encodeResponse(req, contracts.NewTierCEnrichmentErrorResponse(req.RequestID, req.ProposalID, req.DeviceID, contracts.ErrorResponseTooLarge))
		if err != nil {
			return err
		}
	}
	publishCtx, cancel := context.WithTimeout(context.Background(), h.publishTimeout)
	defer cancel()
	if err := h.publisher.Publish(publishCtx, topic, broker.QoSReasoning, false, payload); err != nil {
		return fmt.Errorf("enrichment: publish response: %w", err)
	}
	return nil
}

func (h *Handler) encodeResponse(req contracts.TierCEnrichmentRequest, resp contracts.TierCEnrichmentResponse) ([]byte, error) {
	// Every response carrying an error, whoever built it, goes out as the
	// family's error response: a bounded error and no other free-form content
	// (gateway-api/v2 Payload Size).
	if resp.Error != nil {
		resp = contracts.NewTierCEnrichmentErrorResponse(req.RequestID, req.ProposalID, req.DeviceID, *resp.Error)
	}
	resp.Auth = nil
	if h.signingSecret != "" {
		signedAt, err := h.signingClock.Next()
		if err != nil {
			return nil, fmt.Errorf("enrichment: sign response: %w", err)
		}
		auth, err := mqttauth.Sign(
			resp,
			contracts.TierCEnrichmentResponseMessageType,
			req.DeviceID,
			req.RequestID,
			signedAt,
			h.signingSecret,
		)
		if err != nil {
			return nil, fmt.Errorf("enrichment: sign response: %w", err)
		}
		resp.Auth = &auth
	}
	payload, err := json.Marshal(resp)
	if err != nil {
		return nil, fmt.Errorf("enrichment: encode response: %w", err)
	}
	return payload, nil
}

func validationErrorMessage(error) string {
	return "invalid enrichment request"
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
