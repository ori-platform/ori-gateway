// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package alertdelivery

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ori-platform/ori-gateway/internal/logpace"
	"github.com/ori-platform/ori-gateway/internal/transportsec"
)

// The forwarding hop's bounds, alert-delivery-transport/v2 *Bounds*.
const (
	// MaxForwardRequests is the most requests in flight at once.
	MaxForwardRequests = 4
	// ForwardDeadline bounds one exchange, response body included.
	ForwardDeadline = 60 * time.Second
	// backoffFloor is the first back-off; each later one doubles.
	backoffFloor = time.Second
	// backoffCeiling bounds the back-off after a failure or a keep.
	backoffCeiling = 300 * time.Second
	// longBackoffCeiling bounds the back-off after retry_later with a reason,
	// and a Retry-After.
	longBackoffCeiling = 3600 * time.Second
	// forwardTick is how often custody is scanned for a record due.
	forwardTick = time.Second
)

// ForwarderOptions configure a Forwarder.
type ForwarderOptions struct {
	// Endpoint is the receiver's HTTPS origin: scheme https, a host and an
	// optional port, with no path, userinfo, query or fragment.
	Endpoint string
	// ClientID is the gateway's forwarding client identifier.
	ClientID string
	// Secret is the alert_delivery_forward secret.
	Secret string
	Store  *Store
	// HTTPClient replaces the gateway.alert_delivery client; tests only.
	HTTPClient *http.Client
	// Now is the wall clock for sent-at and the back-off; nil is time.Now.
	Now func() time.Time
	// Logger receives the paced outcome lines; nil is slog.Default.
	Logger *slog.Logger
}

// Forwarder sends each record in custody to the receiver, and retires,
// keeps, holds or rejects it on the answer, under
// alert-delivery-transport/v2. It shares nothing with the evidence courier,
// fleet or reporting.
type Forwarder struct {
	url      string
	clientID string
	keyID    string
	secret   string
	store    *Store
	client   *http.Client
	now      func() time.Time
	// deadline bounds one exchange; tests shorten it.
	deadline time.Duration
	// lines writes one paced line per outcome.
	lines *logpace.Pacer

	// mu guards the dispatch state. dispatch holds it while it asks the
	// store about holds, so it can wait on a store write.
	mu       sync.Mutex
	pending  map[string]*attempt
	inFlight map[string]bool

	// unauthMu guards unauth alone, so site health, which reads it, never
	// waits behind mu.
	unauthMu sync.Mutex
	unauth   map[string]int64
}

// attempt is one record's retry state, for this run.
type attempt struct {
	next    time.Time
	backoff time.Duration
}

// ErrForwardConfig refuses forwarding settings the contract does not admit.
var ErrForwardConfig = errors.New("alertdelivery: forwarding settings refused")

// NewForwarder checks the forwarding settings and builds the hop's client,
// which follows no redirect.
func NewForwarder(opts ForwarderOptions) (*Forwarder, error) {
	origin, err := forwardOrigin(opts.Endpoint)
	if err != nil {
		return nil, err
	}
	if !validForwardClientID(opts.ClientID) {
		return nil, fmt.Errorf("%w: the client identifier must be 1 to 128 printable ASCII characters", ErrForwardConfig)
	}
	if opts.Secret == "" {
		return nil, fmt.Errorf("%w: the forwarding secret is empty", ErrForwardConfig)
	}
	if opts.Store == nil {
		return nil, fmt.Errorf("%w: no custody store", ErrForwardConfig)
	}
	keyID, err := ForwardKeyID(opts.Secret)
	if err != nil {
		return nil, err
	}
	client := opts.HTTPClient
	if client == nil {
		// gateway.alert_delivery, under the release's transport policy.
		client = transportsec.NewHTTPClient(ForwardDeadline, nil)
	}
	clientCopy := *client
	clientCopy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &Forwarder{
		url: origin + ForwardPath, clientID: opts.ClientID, keyID: keyID, secret: opts.Secret,
		store: opts.Store, client: &clientCopy, now: now, deadline: ForwardDeadline,
		lines:   logpace.New(opts.Logger, "alert-delivery log lines dropped behind a logger that blocked"),
		pending: map[string]*attempt{}, inFlight: map[string]bool{}, unauth: map[string]int64{},
	}, nil
}

// forwardOrigin checks endpoint is an HTTPS origin and returns it.
func forwardOrigin(endpoint string) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil ||
		u.Path != "" || u.RawPath != "" || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || strings.Contains(endpoint, "#") {
		return "", fmt.Errorf("%w: the endpoint must be an HTTPS origin, with no path, userinfo, query or fragment", ErrForwardConfig)
	}
	return "https://" + u.Host, nil
}

func validForwardClientID(id string) bool {
	if len(id) < 1 || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x20 || id[i] > 0x7e {
			return false
		}
	}
	return true
}

// Run forwards until ctx ends, then waits for the requests in flight, which
// ctx cancels.
func (f *Forwarder) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	defer wg.Wait()
	ticker := time.NewTicker(forwardTick)
	defer ticker.Stop()
	for {
		f.store.ExpireRejected()
		f.dispatch(ctx, &wg)
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// dispatch starts a send for each record due, oldest first, while fewer
// than MaxForwardRequests are in flight. Every record's hold is judged in the
// one store section Entries takes: a store section per record would rebuild
// the store's site-health view once for each.
func (f *Forwarder) dispatch(ctx context.Context, wg *sync.WaitGroup) {
	entries := f.store.Entries()
	now := f.now()
	f.mu.Lock()
	defer f.mu.Unlock()
	live := make(map[string]bool, len(entries))
	for _, e := range entries {
		live[e.Digest] = true
	}
	for digest := range f.pending {
		if !live[digest] && !f.inFlight[digest] {
			delete(f.pending, digest)
		}
	}
	for _, e := range entries {
		if ctx.Err() != nil || len(f.inFlight) >= MaxForwardRequests {
			return
		}
		if f.inFlight[e.Digest] {
			continue
		}
		if a := f.pending[e.Digest]; a != nil && now.Before(a.next) {
			// A hold ends at its deadline, not at the next send its
			// back-off allows.
			if !e.HoldEnded {
				continue
			}
		}
		f.inFlight[e.Digest] = true
		wg.Add(1)
		go func(e Entry) {
			defer wg.Done()
			f.forward(ctx, e)
			f.mu.Lock()
			delete(f.inFlight, e.Digest)
			f.mu.Unlock()
		}(e)
	}
}

// forward sends one record and acts on the answer. Nothing but a retire
// answer, a reject answer or a hold that has ended moves it out of custody.
// Each outcome writes one paced line: the device, the outcome, and the status
// and reason a table row names, never the endpoint, client identifier,
// secret, record body or transport error.
func (f *Forwarder) forward(ctx context.Context, e Entry) {
	// A hold whose deadline has passed ends at the deadline, whether or not
	// the receiver answers again.
	if ended, reason := f.store.HoldEnded(e.Digest); ended {
		if f.store.Reject(e.Digest, reason, 0) != nil {
			f.backoff(e, causeStoreUnavailable, 0, backoffCeiling, 0)
			return
		}
		f.expired(e, reason)
		return
	}
	payload, err := f.store.Payload(e.Digest)
	if err != nil {
		f.backoff(e, causeStoreUnavailable, 0, backoffCeiling, 0)
		return
	}
	status, header, body, err := f.exchange(ctx, payload)
	if err != nil {
		f.backoff(e, causeExchangeFailed, 0, backoffCeiling, 0)
		return
	}
	verdict := ClassifyForwardResponse(status, body, RecordDigest(payload))
	switch verdict.Action {
	case ForwardRetire:
		if f.store.Retire(e.Digest) != nil {
			f.backoff(e, causeStoreUnavailable, status, backoffCeiling, 0)
			return
		}
		f.lines.Log(slog.LevelInfo, "alert delivery: forward stored",
			[]slog.Attr{slog.String("device_id", e.Device), slog.String("outcome", verdict.Outcome)},
			slog.String("record_digest", e.Digest), slog.Int("status", status))
		return
	case ForwardReject:
		if f.store.Reject(e.Digest, verdict.Reason, status) != nil {
			f.backoff(e, causeStoreUnavailable, status, backoffCeiling, 0)
			return
		}
		f.lines.Log(slog.LevelWarn, "alert delivery: forward rejected into the rejected store",
			[]slog.Attr{slog.String("device_id", e.Device), slog.Int("status", status), slog.String("reason", verdict.Reason)},
			slog.String("record_digest", e.Digest))
		return
	}
	switch verdict.Class {
	case ClassHeldBack:
		ended, err := f.store.Hold(e.Digest, verdict.Reason)
		if err == nil && ended {
			if f.store.Reject(e.Digest, verdict.Reason, status) == nil {
				f.expired(e, verdict.Reason)
				return
			}
		}
		f.backoff(e, string(verdict.Class), status, longBackoffCeiling, 0)
	case ClassRetryLater:
		f.backoff(e, string(verdict.Class), status, longBackoffCeiling, 0)
	case ClassBackpressure:
		f.backoff(e, string(verdict.Class), status, backoffCeiling, retryAfter(header.Get("Retry-After")))
	case ClassUnauthenticated:
		if status == http.StatusBadRequest {
			f.unauthMu.Lock()
			f.unauth[e.Device]++
			f.unauthMu.Unlock()
		}
		f.backoff(e, string(verdict.Class), status, backoffCeiling, 0)
	default:
		f.backoff(e, string(verdict.Class), status, backoffCeiling, 0)
	}
}

// Back-off causes outside the response classes.
const (
	causeStoreUnavailable = "store_unavailable"
	causeExchangeFailed   = "exchange_failed"
)

// expired logs a record rejected at the end of its 7-day hold.
func (f *Forwarder) expired(e Entry, reason string) {
	f.lines.Log(slog.LevelWarn, "alert delivery: hold ended, record rejected",
		[]slog.Attr{slog.String("device_id", e.Device), slog.String("reason", reason)},
		slog.String("record_digest", e.Digest))
}

// exchange sends one signed request and reads at most
// MaxForwardResponseBytes of the answer, all inside ForwardDeadline. An
// answer longer than that is no answer.
func (f *Forwarder) exchange(ctx context.Context, payload []byte) (int, http.Header, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, f.deadline)
	defer cancel()
	nonce, err := ForwardNonce()
	if err != nil {
		return 0, nil, nil, err
	}
	signed, err := SignForward(f.secret, f.clientID, f.keyID, f.now().UnixMilli(), nonce, payload)
	if err != nil {
		return 0, nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.url, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, nil, err
	}
	for _, h := range signed.Headers() {
		req.Header.Set(h[0], h[1])
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return 0, nil, nil, errForwardTransport
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxForwardResponseBytes+1))
	if err != nil || len(body) > MaxForwardResponseBytes {
		return 0, nil, nil, errForwardTransport
	}
	return resp.StatusCode, resp.Header, body, nil
}

// errForwardTransport is every transport failure, reduced: nothing of the
// endpoint or the request reaches a log or status through it.
var errForwardTransport = errors.New("alertdelivery: forwarding exchange failed")

// backoff schedules digest's next send: after wait when it is positive,
// within the long ceiling; otherwise after its back-off, which doubles from
// one second up to ceiling.
//
// cause is a response class or a closed local cause; status is the response's,
// or 0 when there was none.
func (f *Forwarder) backoff(e Entry, cause string, status int, ceiling, wait time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := f.pending[e.Digest]
	if a == nil {
		a = &attempt{}
		f.pending[e.Digest] = a
	}
	switch {
	case a.backoff == 0:
		a.backoff = backoffFloor
	default:
		a.backoff = min(a.backoff*2, ceiling)
	}
	delay := a.backoff
	if wait > 0 {
		delay = min(wait, longBackoffCeiling)
	}
	a.next = f.now().Add(delay)
	// The key is the device and the cause, each from a closed set. The
	// status is detail: under some classes it is whatever the receiver sent,
	// and a key it chose would let it unpace the log.
	detail := []slog.Attr{slog.String("record_digest", e.Digest), slog.Duration("retry_in", delay)}
	if status != 0 {
		detail = append(detail, slog.Int("status", status))
	}
	f.lines.Log(slog.LevelInfo, "alert delivery: forward backed off",
		[]slog.Attr{slog.String("device_id", e.Device), slog.String("cause", cause)}, detail...)
}

// retryAfter reads a Retry-After of delta seconds; any other form, or none,
// is zero, and the back-off applies.
func retryAfter(value string) time.Duration {
	if value == "" || strings.Trim(value, "0123456789") != "" || len(value) > 6 {
		return 0
	}
	n, err := strconv.Atoi(value)
	if err != nil {
		return 0
	}
	return time.Duration(n) * time.Second
}

// UnauthenticatedRefusals is the number of device's sends this run answered
// with an unauthenticated 400.
func (f *Forwarder) UnauthenticatedRefusals(device string) int64 {
	if f == nil {
		return 0
	}
	f.unauthMu.Lock()
	defer f.unauthMu.Unlock()
	return f.unauth[device]
}
