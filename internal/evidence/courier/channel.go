// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/ori-platform/ori-gateway/internal/evidence/custody"
	"github.com/ori-platform/ori-gateway/internal/evidence/refusal"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"
)

const (
	ingestPath         = "/v1/evidence/artifacts"
	ingestDomain       = "ori.evidence_ingest_request.v1"
	ingestKeyIDSalt    = "ori.evidence_ingest_key_id.v1"
	ingestKeyIDInfo    = "evidence_ingest"
	ingestKeyIDPrefix  = "hkdf-sha256:"
	maxResponseBytes   = 1 << 20
	defaultHTTPTimeout = 10 * time.Second
)

type HTTPChannelOptions struct {
	Endpoint   string
	ClientID   string
	Secret     string
	HTTPClient *http.Client
	// AuthorityCAs, when set, is the only trust the channel extends to the
	// authority's certificate, in place of the system trust store.
	AuthorityCAs *x509.CertPool
	Now          func() time.Time
	Nonce        func([]byte) error
}

type HTTPChannel struct {
	endpoint *url.URL
	clientID string
	keyID    string
	secret   []byte
	client   *http.Client
	now      func() time.Time
	nonce    func([]byte) error
}

func NewHTTPChannel(opts HTTPChannelOptions) (*HTTPChannel, error) {
	endpoint, err := url.Parse(strings.TrimSpace(opts.Endpoint))
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" || endpoint.Path != ingestPath || endpoint.RawQuery != "" || endpoint.User != nil {
		return nil, fmt.Errorf("evidence: channel endpoint must be an exact HTTPS ingest URL")
	}
	if !validIngestClientID(opts.ClientID) {
		return nil, fmt.Errorf("evidence: ingest client id must be 1-128 printable ASCII characters")
	}
	keyID, err := DeriveIngestKeyID(opts.Secret)
	if err != nil {
		return nil, err
	}
	client := opts.HTTPClient
	if client != nil && opts.AuthorityCAs != nil {
		return nil, fmt.Errorf("evidence: a channel takes either an HTTP client or authority CAs, not both")
	}
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
		if opts.AuthorityCAs != nil {
			transport := http.DefaultTransport.(*http.Transport).Clone()
			transport.TLSClientConfig = &tls.Config{
				RootCAs:    opts.AuthorityCAs,
				MinVersion: tls.VersionTLS12,
			}
			client.Transport = transport
		}
	}
	clientCopy := *client
	clientCopy.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	nonce := opts.Nonce
	if nonce == nil {
		nonce = func(out []byte) error {
			_, err := rand.Read(out)
			return err
		}
	}
	return &HTTPChannel{
		endpoint: endpoint,
		clientID: opts.ClientID,
		keyID:    keyID,
		secret:   []byte(opts.Secret),
		client:   &clientCopy,
		now:      now,
		nonce:    nonce,
	}, nil
}

func DeriveIngestKeyID(secret string) (string, error) {
	if len(secret) < 32 || strings.TrimSpace(secret) != secret {
		return "", fmt.Errorf("evidence: ingest secret must be exact UTF-8 with at least 32 bytes")
	}
	material, err := hkdf.Key(
		sha256.New,
		[]byte(secret),
		[]byte(ingestKeyIDSalt),
		ingestKeyIDInfo,
		16,
	)
	if err != nil {
		return "", fmt.Errorf("evidence: derive ingest key id: %w", err)
	}
	return ingestKeyIDPrefix + hex.EncodeToString(material), nil
}

func (c *HTTPChannel) Deliver(ctx context.Context, artifact QueuedArtifact) (DeliveryResult, error) {
	if c == nil {
		return DeliveryResult{}, fmt.Errorf("evidence: nil channel")
	}
	digest := sha256.Sum256(artifact.Payload)
	artifactDigest := "sha256:" + hex.EncodeToString(digest[:])
	nonceBytes := make([]byte, 16)
	if err := c.nonce(nonceBytes); err != nil {
		return DeliveryResult{}, localFailure(localCauseNonce, err)
	}
	sentAtMS := c.now().UnixMilli()
	if sentAtMS <= 0 || sentAtMS > custody.MaxSafeInteger {
		return DeliveryResult{}, localFailure(localCauseClockOutOfRange, fmt.Errorf("ingest clock is outside the D-011 integer zone"))
	}
	nonce := hex.EncodeToString(nonceBytes)
	preimage, err := ingestPreimage(c.clientID, c.keyID, artifact.Type, artifactDigest, sentAtMS, nonce)
	if err != nil {
		return DeliveryResult{}, localFailure(localCausePreimage, err)
	}
	mac := hmac.New(sha256.New, c.secret)
	_, _ = mac.Write(preimage)
	authorization := "Ori-Evidence-HMAC hmac-sha256:" + hex.EncodeToString(mac.Sum(nil))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint.String(), bytes.NewReader(artifact.Payload))
	if err != nil {
		return DeliveryResult{}, localFailure(localCauseRequest, err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Ori-Evidence-Client", c.clientID)
	req.Header.Set("X-Ori-Evidence-Key-Id", c.keyID)
	req.Header.Set("X-Ori-Evidence-Sent-At-Ms", strconv.FormatInt(sentAtMS, 10))
	req.Header.Set("X-Ori-Evidence-Nonce", nonce)
	req.Header.Set("X-Ori-Evidence-Artifact-Type", string(artifact.Type))
	req.Header.Set("X-Ori-Evidence-Artifact-Digest", artifactDigest)
	req.Header.Set("Authorization", authorization)

	resp, err := c.client.Do(req)
	if err != nil {
		return DeliveryResult{}, fmt.Errorf("evidence: ingest request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return DeliveryResult{}, fmt.Errorf("evidence: ingest response unavailable")
	}
	// Everything below is a response the authority did send. One that falls
	// outside the refusal policy is an unrecognised outcome: retained, backed
	// off, never retired and never held.
	if len(body) > maxResponseBytes {
		return DeliveryResult{}, unrecognised("oversized response")
	}
	mediaType, _, mediaErr := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if mediaErr != nil || mediaType != "application/json" {
		return DeliveryResult{}, unrecognised("wrong content type")
	}
	var wire channelResponse
	if err := refuseAmbiguousMembers(body, &wire); err != nil {
		return DeliveryResult{}, unrecognised("ambiguous response member")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return DeliveryResult{}, unrecognised("malformed response body")
	}
	if wire.V != 1 {
		return DeliveryResult{}, unrecognised("unsupported response version")
	}
	if resp.StatusCode != http.StatusOK {
		return c.refusedDeliveryResult(resp, wire, artifact, artifactDigest)
	}
	// Only a 200 meeting every acceptance requirement retires an entry.
	if wire.Outcome != "accepted" || wire.Reason != "" || wire.Retriable || wire.ArtifactDigest != artifactDigest || wire.Retention != nil {
		return DeliveryResult{}, unrecognised("malformed acceptance")
	}
	authority, err := decodeAuthorityArtifacts(wire.AuthorityArtifacts)
	if err != nil {
		return DeliveryResult{}, err
	}
	stop, err := c.verifiedStop(wire.Stop, artifact, artifactDigest, authority)
	if err != nil {
		return DeliveryResult{}, err
	}
	return DeliveryResult{Accepted: true, AuthorityArtifacts: authority, Stop: stop}, nil
}

// verifiedStop verifies a response's stop member, when present, against the
// request and the authority artifacts the same response carries
// (evidence-transport/v2, Stopped scopes). A stop that does not verify makes
// the response an unrecognised outcome, which stops nothing.
func (c *HTTPChannel) verifiedStop(raw json.RawMessage, artifact QueuedArtifact, artifactDigest string, authority []AuthorityArtifact) (*Stop, error) {
	if raw == nil {
		return nil, nil
	}
	stop, err := verifyStop(raw, stopBinding{
		deviceID: recordDevice(artifact.Payload), artifactDigest: artifactDigest, keyID: c.keyID,
		dispositions: dispositionDigests(authority),
	}, c.secret)
	if err != nil {
		return nil, unrecognised("stop does not verify")
	}
	return &stop, nil
}

// decodeAuthorityArtifacts decodes a response's authority_artifacts to their
// exact bytes, in order.
func decodeAuthorityArtifacts(returned []channelAuthorityArtifact) ([]AuthorityArtifact, error) {
	authority := make([]AuthorityArtifact, 0, len(returned))
	for _, entry := range returned {
		kind := AuthorityArtifactType(entry.ArtifactType)
		if !validAuthorityArtifactType(kind) {
			return nil, unrecognised("unknown authority artifact type")
		}
		payload, err := base64.StdEncoding.Strict().DecodeString(entry.ArtifactB64)
		if err != nil || len(payload) == 0 {
			return nil, unrecognised("malformed authority artifact bytes")
		}
		authority = append(authority, AuthorityArtifact{Type: kind, Payload: payload})
	}
	return authority, nil
}

// The closed causes of a local delivery failure: one that ends an attempt
// before the channel is contacted, so says nothing about the channel.
const (
	localCauseNonce           = "nonce"
	localCauseClockOutOfRange = "clock_out_of_range"
	localCausePreimage        = "preimage"
	localCauseRequest         = "request"
)

// localDeliveryError is a local delivery failure. cause is one of the
// localCause values and is safe to log; the wrapped error is not, since it
// may carry an endpoint or other detail.
type localDeliveryError struct {
	cause string
	err   error
}

func (e *localDeliveryError) Error() string {
	return "evidence: delivery not attempted (" + e.cause + "): " + e.err.Error()
}

func (e *localDeliveryError) Unwrap() []error { return []error{errLocalDelivery, e.err} }

func localFailure(cause string, err error) error {
	return &localDeliveryError{cause: cause, err: err}
}

func unrecognised(detail string) error {
	return fmt.Errorf("%w: %s", ErrUnrecognisedOutcome, detail)
}

// refusedDeliveryResult checks that a non-200 response is well formed for its
// status, then takes its class from refusal.Policy, the evidence-transport/v2
// refusal policy table. The reason is not part of the well-formedness check: a
// missing or unadmitted reason is recorded as unrecognised and takes the
// status's fail-closed action. The retriable flag is never used to select a
// well-formed refusal's class.
func (c *HTTPChannel) refusedDeliveryResult(resp *http.Response, wire channelResponse, artifact QueuedArtifact, artifactDigest string) (DeliveryResult, error) {
	recorded := refusal.RecordedReason(resp.StatusCode, wire.Reason)
	result := DeliveryResult{
		Accepted: false, RefusalStatus: resp.StatusCode, RefusalReason: recorded,
	}
	// refused_retained is admitted only at a row that archives, bound to its
	// digest, and carrying a retention that verifies; it is read as a
	// refusal at that row once verified. A retention on any other response,
	// and a refused_retained that fails any of this, is an unrecognised
	// outcome (evidence-transport/v2, Retained refusals).
	if wire.Outcome == "refused_retained" {
		if !refusal.Archives(resp.StatusCode, wire.Reason) || wire.ArtifactDigest != artifactDigest || wire.Retention == nil {
			return DeliveryResult{}, unrecognised("unadmitted retained refusal")
		}
		retained, err := verifyRetention(wire.Retention, retentionBinding{
			artifactDigest: artifactDigest, artifactType: artifact.Type, deviceID: recordDevice(artifact.Payload),
			status: resp.StatusCode, reason: wire.Reason,
		}, c.secret)
		if err != nil {
			return DeliveryResult{}, unrecognised("retention does not verify")
		}
		result.Retained = &retained
		wire.Outcome = "refused"
	} else if wire.Retention != nil {
		return DeliveryResult{}, unrecognised("retention on a response that retains nothing")
	}
	switch resp.StatusCode {
	case http.StatusBadRequest, http.StatusForbidden, http.StatusConflict, http.StatusUnprocessableEntity,
		http.StatusInsufficientStorage:
		// A 400 may omit the digest: evidence-transport/v2 refuses malformed
		// requests before authentication, and unauthenticated responses omit
		// it. Every other refusal here is authenticated and bound to the digest.
		digestBound := wire.ArtifactDigest == artifactDigest ||
			(resp.StatusCode == http.StatusBadRequest && wire.ArtifactDigest == "")
		if wire.Outcome != "refused" || !digestBound {
			return DeliveryResult{}, unrecognised("malformed refusal")
		}
		// evidence-transport/v2 carries the device's return set only on an
		// authenticated response that passed device authorisation, and
		// unauthenticated responses MUST omit authority_artifacts. One on a
		// 400 without its digest (unauthenticated) or on a 403 (which failed
		// device authorisation) is an invalid body: an unrecognised outcome,
		// backed off, never staged.
		if len(wire.AuthorityArtifacts) != 0 {
			if wire.ArtifactDigest == "" || resp.StatusCode == http.StatusForbidden {
				return DeliveryResult{}, unrecognised("malformed refusal")
			}
			authority, err := decodeAuthorityArtifacts(wire.AuthorityArtifacts)
			if err != nil {
				return DeliveryResult{}, err
			}
			result.AuthorityArtifacts = authority
		}
		// A stop accompanies a disposition in authority_artifacts, so it is
		// verified against them; with none, it names nothing and fails.
		stop, err := c.verifiedStop(wire.Stop, artifact, artifactDigest, result.AuthorityArtifacts)
		if err != nil {
			return DeliveryResult{}, err
		}
		result.Stop = stop
	case http.StatusUnauthorized:
		if wire.Outcome != "refused" || wire.ArtifactDigest != "" || len(wire.AuthorityArtifacts) != 0 || wire.Stop != nil {
			return DeliveryResult{}, unrecognised("malformed authentication refusal")
		}
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		digestBound := wire.ArtifactDigest == artifactDigest
		preAuthUnavailable := resp.StatusCode == http.StatusServiceUnavailable && wire.ArtifactDigest == ""
		if wire.Outcome != "pending" || (!digestBound && !preAuthUnavailable) || len(wire.AuthorityArtifacts) != 0 || wire.Stop != nil {
			return DeliveryResult{}, unrecognised("malformed backpressure")
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			retryAfter, ok := parseRetryAfter(resp.Header.Get("Retry-After"))
			// A 429 MUST carry Retry-After: a rate_limited or
			// pending_registration_limit without a positive integer one is
			// missing retry metadata, an unrecognised outcome. Any other 429
			// backs off, waiting no less than a parseable Retry-After.
			if (recorded == "rate_limited" || recorded == "pending_registration_limit") && !ok {
				return DeliveryResult{}, unrecognised("rate limit without Retry-After")
			}
			result.RetryAfter = retryAfter
		}
	default:
		return DeliveryResult{}, unrecognised("status outside the refusal policy")
	}
	class := refusal.Policy(resp.StatusCode, wire.Reason)
	result.Retriable = class == refusal.Backoff
	result.ReceiverState = class == refusal.Handoff
	return result, nil
}

// parseRetryAfter reads a Retry-After given in whole seconds.
func parseRetryAfter(value string) (time.Duration, bool) {
	seconds, err := strconv.ParseUint(strings.TrimSpace(value), 10, 31)
	if err != nil || seconds == 0 {
		return 0, false
	}
	return time.Duration(seconds) * time.Second, true
}

type channelResponse struct {
	V                  int                        `json:"v"`
	ArtifactDigest     string                     `json:"artifact_digest"`
	Outcome            string                     `json:"outcome"`
	Reason             string                     `json:"reason"`
	Retriable          bool                       `json:"retriable"`
	AuthorityArtifacts []channelAuthorityArtifact `json:"authority_artifacts"`
	// Retention is the raw retention member, nil when absent.
	Retention json.RawMessage `json:"retention"`
	// Stop is the raw stop projection member, nil when absent.
	Stop json.RawMessage `json:"stop"`
}

type channelAuthorityArtifact struct {
	ArtifactType string `json:"artifact_type"`
	ArtifactB64  string `json:"artifact_b64"`
}

// UnmarshalJSON decodes one returned artifact entry exactly: each member named
// once, spelled exactly, and no member it does not know.
func (a *channelAuthorityArtifact) UnmarshalJSON(raw []byte) error {
	type entry channelAuthorityArtifact
	var decoded entry
	if err := refuseAmbiguousMembers(raw, &decoded); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decoded); err != nil {
		return err
	}
	*a = channelAuthorityArtifact(decoded)
	return nil
}

func ingestPreimage(clientID, keyID string, kind ArtifactType, artifactDigest string, sentAtMS int64, nonce string) ([]byte, error) {
	canonical, err := canonicaljson.Marshal(map[string]any{
		"artifact_digest": artifactDigest,
		"artifact_type":   string(kind),
		"client_id":       clientID,
		"key_id":          keyID,
		"method":          http.MethodPost,
		"nonce":           nonce,
		"path":            ingestPath,
		"sent_at_ms":      json.Number(strconv.FormatInt(sentAtMS, 10)),
	})
	if err != nil {
		return nil, fmt.Errorf("evidence: canonicalize ingest authentication: %w", err)
	}
	out := make([]byte, 0, len(ingestDomain)+1+len(canonical))
	out = append(out, ingestDomain...)
	out = append(out, 0)
	return append(out, canonical...), nil
}

func validIngestClientID(value string) bool {
	if len(value) < 1 || len(value) > 128 {
		return false
	}
	for _, char := range []byte(value) {
		if char < 0x20 || char > 0x7e {
			return false
		}
	}
	return true
}
