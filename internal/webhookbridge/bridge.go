// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package webhookbridge

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/transportsec"
)

const signaturePrefix = "hmac-sha256:"

type Options struct {
	Now        func() time.Time
	Nonce      func() (string, error)
	Getenv     func(string) string
	HTTPClient *http.Client
	Logger     *slog.Logger
	// Refusals counts volume refusals for site health; nil gives the server
	// its own.
	Refusals *Refusals
	// Admit, when set, is asked before a request is read: one it refuses is
	// answered 503 and never read, signed or forwarded, as once the gateway
	// has decided to stop. An admitted request calls release once answered.
	Admit func() (release func(), admitted bool)
}

type Server struct {
	listenAddr       string
	path             string
	targetURL        string
	providerPrefixes []netip.Prefix
	loopbackOnly     bool
	runtimeToken     string
	hmacSecret       string
	maxBodyBytes     int64
	httpClient       *http.Client
	logger           *slog.Logger
	// forwardErr, when set, receives a failed forward's raw transport error,
	// which is never logged; only in-package tests set it.
	forwardErr func(error)
	now        func() time.Time
	nonce      func() (string, error)
	limiter    *limiter
	refusals   *Refusals
	refusalLog refusalLog
	admit      func() (release func(), admitted bool)
}

func New(cfg config.WebhookBridgeConfig, opts Options) (*Server, error) {
	if !cfg.Enabled {
		return nil, fmt.Errorf("webhook bridge is disabled")
	}
	getenv := opts.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	runtimeToken := getenv(cfg.RuntimeTokenEnv)
	if runtimeToken == "" {
		return nil, fmt.Errorf("webhook_bridge.runtime_token_env %q is empty", cfg.RuntimeTokenEnv)
	}
	if edged(runtimeToken) {
		return nil, errors.New("webhook_bridge.runtime_token_env names a value that begins or ends with whitespace or a control character")
	}
	hmacSecret := getenv(cfg.HMACSecretEnv)
	if hmacSecret == "" {
		return nil, fmt.Errorf("webhook_bridge.hmac_secret_env %q is empty", cfg.HMACSecretEnv)
	}
	if edged(hmacSecret) {
		return nil, errors.New("webhook_bridge.hmac_secret_env names a value that begins or ends with whitespace or a control character")
	}
	if !ascii(hmacSecret) {
		return nil, errors.New("webhook_bridge.hmac_secret_env names a value that is not ASCII")
	}
	if _, err := url.ParseRequestURI(cfg.TargetURL); err != nil {
		// The parse error echoes the URL (GW-16), so it is not wrapped.
		return nil, errors.New("webhook_bridge.target_url is invalid")
	}
	prefixes := make([]netip.Prefix, 0, len(cfg.ProviderSourceCIDRs))
	for _, cidr := range cfg.ProviderSourceCIDRs {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			return nil, fmt.Errorf("parse provider CIDR %q: %w", cidr, err)
		}
		prefixes = append(prefixes, prefix)
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	nonce := opts.Nonce
	if nonce == nil {
		nonce = randomNonce
	}
	client := opts.HTTPClient
	if client == nil {
		// gateway.webhook_forward, under the release's transport policy.
		client = transportsec.NewHTTPClient(time.Duration(cfg.RequestTimeoutMS)*time.Millisecond, nil)
	}
	// A redirect is never followed: it would carry the signed body and the
	// runtime token to a target the configuration never judged (GW-16). A
	// 3xx is answered as any other non-2xx.
	clientCopy := *client
	clientCopy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client = &clientCopy
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.SenderPerMinute <= 0 || cfg.SenderBurst <= 0 || cfg.GlobalPerMinute <= 0 || cfg.GlobalBurst <= 0 || cfg.MaxSenders <= 0 {
		return nil, fmt.Errorf("webhook bridge rate limits must be positive")
	}
	limit, err := newLimiter(cfg.SenderPerMinute, cfg.SenderBurst, cfg.GlobalPerMinute, cfg.GlobalBurst, cfg.MaxSenders, now())
	if err != nil {
		return nil, fmt.Errorf("webhook bridge sender key: %w", err)
	}
	refusals := opts.Refusals
	if refusals == nil {
		refusals = NewRefusals()
	}
	return &Server{
		limiter:          limit,
		refusals:         refusals,
		listenAddr:       cfg.ListenAddr,
		path:             cfg.Path,
		targetURL:        cfg.TargetURL,
		providerPrefixes: prefixes,
		loopbackOnly:     len(prefixes) == 0,
		runtimeToken:     runtimeToken,
		hmacSecret:       hmacSecret,
		maxBodyBytes:     cfg.MaxBodyBytes,
		httpClient:       client,
		logger:           logger,
		now:              now,
		nonce:            nonce,
		admit:            opts.Admit,
	}, nil
}

func (s *Server) Run(ctx context.Context) error {
	server := &http.Server{
		Addr:              s.listenAddr,
		Handler:           s,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		err := server.ListenAndServe()
		if err != nil && err != http.ErrServerClosed {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			_ = server.Close()
			<-errCh
			return fmt.Errorf("shutdown webhook bridge: %w", err)
		}
		<-errCh
		return ctx.Err()
	case err := <-errCh:
		return err
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.admit != nil {
		release, admitted := s.admit()
		if !admitted {
			http.Error(w, "stopping", http.StatusServiceUnavailable)
			return
		}
		defer release()
	}
	if r.URL.Path != s.path {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.sourceAllowed(r.RemoteAddr) {
		s.logger.Warn("webhook bridge rejected source", "remote_addr", redactHost(r.RemoteAddr))
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	defer r.Body.Close()
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.maxBodyBytes))
	if err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	// Volume is cut after the source check and before anything is signed or
	// forwarded. The sender is read only to key the limiter; the body goes on
	// unchanged.
	switch s.limiter.admit(senderOf(r.Header.Get("Content-Type"), body), s.now()) {
	case refusedBySender:
		s.refusals.sender.Add(1)
		s.refusalLog.note(s.logger, s.now(), "sender")
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	case refusedByGlobal:
		s.refusals.global.Add(1)
		s.refusalLog.note(s.logger, s.now(), "global")
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	signedAtMS := s.now().UnixMilli()
	nonce, err := s.nonce()
	if err != nil {
		s.logger.Error("webhook bridge nonce generation failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	forwardReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, s.targetURL, bytes.NewReader(body))
	if err != nil {
		// The error can name the target URL (GW-16), so none is logged.
		s.logger.Error("webhook bridge request construction failed")
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if contentType := r.Header.Get("Content-Type"); contentType != "" {
		forwardReq.Header.Set("Content-Type", contentType)
	}
	forwardReq.Header.Set("X-Ori-Webhook-Token", s.runtimeToken)
	forwardReq.Header.Set("X-Ori-Webhook-Signature", signBody(body, s.hmacSecret, signedAtMS, nonce))
	forwardReq.Header.Set("X-Ori-Webhook-Timestamp", fmt.Sprintf("%d", signedAtMS))
	forwardReq.Header.Set("X-Ori-Webhook-Nonce", nonce)

	resp, err := s.httpClient.Do(forwardReq)
	if err != nil {
		// The transport error names the target URL (GW-16), so only a closed
		// cause is logged.
		s.logger.Warn("webhook bridge runtime forward failed", "cause", forwardFailureCause(err))
		if s.forwardErr != nil {
			s.forwardErr(err)
		}
		http.Error(w, "runtime webhook unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		s.logger.Warn("webhook bridge runtime rejected request", "status", resp.StatusCode)
		http.Error(w, "runtime webhook rejected request", http.StatusBadGateway)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

// refusalLog writes at most one line a second for each limit, counting the
// refusals since the last; refusals inside the interval are flushed when it
// ends, so none goes unlogged. No line carries a sender, hash or body.
type refusalLog struct {
	mu       sync.Mutex
	last     map[string]time.Time
	pending  map[string]int
	flushing map[string]bool
}

func (r *refusalLog) note(logger *slog.Logger, now time.Time, limit string) {
	r.mu.Lock()
	if r.last == nil {
		r.last, r.pending, r.flushing = map[string]time.Time{}, map[string]int{}, map[string]bool{}
	}
	r.pending[limit]++
	if wait := time.Second - now.Sub(r.last[limit]); wait > 0 {
		if !r.flushing[limit] {
			r.flushing[limit] = true
			time.AfterFunc(wait, func() { r.flush(logger, limit) })
		}
		r.mu.Unlock()
		return
	}
	count := r.pending[limit]
	r.pending[limit], r.last[limit] = 0, now
	r.mu.Unlock()
	logger.Warn("webhook bridge refused requests over its rate", "limit", limit, "refused", count)
}

func (r *refusalLog) flush(logger *slog.Logger, limit string) {
	r.mu.Lock()
	count := r.pending[limit]
	r.pending[limit], r.flushing[limit] = 0, false
	r.last[limit] = r.last[limit].Add(time.Second)
	r.mu.Unlock()
	if count > 0 {
		logger.Warn("webhook bridge refused requests over its rate", "limit", limit, "refused", count)
	}
}

func (s *Server) sourceAllowed(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	if s.loopbackOnly {
		return addr.IsLoopback()
	}
	for _, prefix := range s.providerPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// edged reports whether a configured value begins or ends with whitespace or
// a control character. webhook-bridge/v1 (*Configured values*) rules both
// out: the bridge and the runtime trim different sets of characters, so a
// value either trims would sign under one key and verify under another.
func edged(value string) bool {
	first, _ := utf8.DecodeRuneInString(value)
	last, _ := utf8.DecodeLastRuneInString(value)
	return unicode.IsSpace(first) || unicode.IsControl(first) || unicode.IsSpace(last) || unicode.IsControl(last)
}

// ascii reports whether every byte of value is ASCII, as webhook-bridge/v1
// requires of the shared secret.
func ascii(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func signBody(body []byte, secret string, signedAtMS int64, nonce string) string {
	signed := bytes.Join([][]byte{
		fmt.Appendf(nil, "%d", signedAtMS),
		[]byte(nonce),
		body,
	}, []byte("\n"))
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(signed)
	return signaturePrefix + hex.EncodeToString(mac.Sum(nil))
}

func randomNonce() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func redactHost(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return "invalid"
	}
	return host
}

// forwardFailureCause reduces a failed forward's transport error to a closed
// cause that names no endpoint: timeout or unreachable.
func forwardFailureCause(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	if netErr, ok := errors.AsType[net.Error](err); ok && netErr.Timeout() {
		return "timeout"
	}
	return "unreachable"
}
