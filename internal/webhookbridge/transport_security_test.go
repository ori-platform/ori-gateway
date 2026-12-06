// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package webhookbridge

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/transportsec/transportsectest"
)

// errorRecorder keeps the error of each forward failure the bridge logs.
type errorRecorder struct {
	mu   sync.Mutex
	errs []error
}

func (r *errorRecorder) Enabled(context.Context, slog.Level) bool { return true }
func (r *errorRecorder) WithAttrs([]slog.Attr) slog.Handler       { return r }
func (r *errorRecorder) WithGroup(string) slog.Handler            { return r }
func (r *errorRecorder) Handle(_ context.Context, record slog.Record) error {
	record.Attrs(func(attr slog.Attr) bool {
		if err, ok := attr.Value.Any().(error); ok {
			r.mu.Lock()
			r.errs = append(r.errs, err)
			r.mu.Unlock()
		}
		return true
	})
	return nil
}

// take returns the last error logged since the previous take.
func (r *errorRecorder) take() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.errs) == 0 {
		return nil
	}
	err := r.errs[len(r.errs)-1]
	r.errs = nil
	return err
}

// TestTheForwardMakesTheReleaseOffer runs the offer-mode probes through the
// bridge's own client for gateway.webhook_forward, one bridge per target. It
// trusts the platform store alone, so the probes are judged up to its
// certificate check, from the forward error the bridge logs.
func TestTheForwardMakesTheReleaseOffer(t *testing.T) {
	release := []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}
	bridges := map[string]*Server{}
	logs := map[string]*errorRecorder{}
	transportsectest.RunProbes(t, transportsectest.NewCA(t, "unrelated CA"), release, transportsectest.Probe{
		Attempt: func(t testing.TB, addr string) (tls.ConnectionState, error) {
			bridge, ok := bridges[addr]
			if !ok {
				logs[addr] = &errorRecorder{}
				var err error
				bridge, err = New(testConfig("https://"+addr+"/webhooks/sms"), Options{
					Now:    func() time.Time { return time.UnixMilli(1_700_000_000_123) },
					Nonce:  func() (string, error) { return "nonce-1", nil },
					Logger: slog.New(logs[addr]),
					Getenv: func(name string) string {
						return map[string]string{"RUNTIME_TOKEN": "runtime-token", "WEBHOOK_HMAC_SECRET": "bridge-secret"}[name]
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				bridges[addr] = bridge
			}
			req := httptest.NewRequest(http.MethodPost, "/webhooks/sms/africastalking", strings.NewReader("from=x"))
			req.RemoteAddr = "127.0.0.1:55123"
			rr := httptest.NewRecorder()
			bridge.ServeHTTP(rr, req)
			if rr.Code == http.StatusOK {
				return tls.ConnectionState{}, nil
			}
			if err := logs[addr].take(); err != nil {
				return tls.ConnectionState{}, err
			}
			return tls.ConnectionState{}, errors.New("the forward failed with no error logged")
		},
	})
}
