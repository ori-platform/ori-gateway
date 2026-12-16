// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package webhookbridge

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

type signingCase struct {
	ID          string `json:"id"`
	Secret      string `json:"secret"`
	Timestamp   string `json:"timestamp"`
	Nonce       string `json:"nonce"`
	BodyB64     string `json:"body_b64"`
	Tag         string `json:"tag"`
	RuntimeOnly bool   `json:"runtime_only"`
}

// TestBridgeSignsEveryWebhookBridgeV1SigningCase recomputes each signing case
// of webhook-bridge/v1 with the bridge's own signer. A runtime_only case has
// an input the bridge never produces (an empty nonce) and is not the
// bridge's to sign.
func TestBridgeSignsEveryWebhookBridgeV1SigningCase(t *testing.T) {
	raw, err := specvectors.Read("webhook-bridge/vectors/signing-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Signing []signingCase `json:"signing"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	bridgeCases := 0
	for _, c := range corpus.Signing {
		if c.RuntimeOnly {
			continue
		}
		bridgeCases++
		t.Run(c.ID, func(t *testing.T) {
			body, err := base64.StdEncoding.DecodeString(c.BodyB64)
			if err != nil {
				t.Fatal(err)
			}
			signedAt, err := strconv.ParseInt(c.Timestamp, 10, 64)
			if err != nil || strconv.FormatInt(signedAt, 10) != c.Timestamp {
				t.Fatalf("timestamp %q is not the bridge's own spelling", c.Timestamp)
			}
			if got := signBody(body, c.Secret, signedAt, c.Nonce); got != c.Tag {
				t.Fatalf("tag = %s, want %s", got, c.Tag)
			}
		})
	}
	if bridgeCases == 0 {
		t.Fatal("the corpus holds no case the bridge signs")
	}
}

// TestTheForwardedRequestCarriesWhatV1Signs sends one request through the
// real handler and checks that the forwarded headers carry the timestamp
// and nonce the tag covers, spelled as webhook-bridge/v1 requires: the
// timestamp as unsigned decimal milliseconds, the nonce as 32 lowercase
// hexadecimal digits from the bridge's own source.
func TestTheForwardedRequestCarriesWhatV1Signs(t *testing.T) {
	var got http.Header
	var gotBody []byte
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		gotBody, _ = io.ReadAll(r.Body)
	}))
	defer target.Close()
	bridge, err := New(testConfig(target.URL), Options{Getenv: func(name string) string {
		return map[string]string{"RUNTIME_TOKEN": "runtime-token", "WEBHOOK_HMAC_SECRET": "bridge-secret"}[name]
	}})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/webhooks/sms/africastalking", strings.NewReader("from=x&text=YES"))
	req.RemoteAddr = "127.0.0.1:55123"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer provider-credential")
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	req.Header.Set("X-Provider-Signature", "provider-signed")
	rr := httptest.NewRecorder()
	bridge.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d", rr.Code)
	}
	if got.Get("X-Ori-Webhook-Token") != "runtime-token" || got.Get("Content-Type") != "application/x-www-form-urlencoded" {
		t.Fatalf("token %q and Content-Type %q, want the runtime token and the provider's Content-Type", got.Get("X-Ori-Webhook-Token"), got.Get("Content-Type"))
	}
	for _, name := range []string{"Authorization", "X-Forwarded-For", "X-Provider-Signature"} {
		if got.Get(name) != "" {
			t.Fatalf("the provider header %s reached the runtime", name)
		}
	}
	timestamp, nonce := got.Get("X-Ori-Webhook-Timestamp"), got.Get("X-Ori-Webhook-Nonce")
	signedAt, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || signedAt <= 0 || strconv.FormatInt(signedAt, 10) != timestamp {
		t.Fatalf("timestamp %q is not unsigned decimal milliseconds", timestamp)
	}
	if len(nonce) != 32 || strings.Trim(nonce, "0123456789abcdef") != "" {
		t.Fatalf("nonce %q is not 32 lowercase hexadecimal digits", nonce)
	}
	if got.Get("X-Ori-Webhook-Signature") != signBody(gotBody, "bridge-secret", signedAt, nonce) {
		t.Fatal("the signature does not cover the forwarded timestamp, nonce and body")
	}
}

// TestNewRefusesASecretOrTokenV1RulesOut: webhook-bridge/v1 requires an ASCII
// shared secret, and neither the secret nor the runtime token may begin or
// end with whitespace or a control character. The bridge refuses each at
// start, rather than trimming it, naming the setting but neither the value
// nor its environment variable.
func TestNewRefusesASecretOrTokenV1RulesOut(t *testing.T) {
	const goodToken, goodSecret = "runtime-token", "bridge-secret"
	cases := []struct {
		name, token, secret, want string
	}{
		{"secret leading space", goodToken, " bridge-secret", "hmac_secret_env"},
		{"secret trailing newline", goodToken, "bridge-secret\n", "hmac_secret_env"},
		{"secret trailing tab", goodToken, "bridge-secret\t", "hmac_secret_env"},
		{"secret leading NUL", goodToken, "\x00bridge-secret", "hmac_secret_env"},
		{"secret trailing DEL", goodToken, "bridge-secret\x7f", "hmac_secret_env"},
		{"secret trailing unit separator", goodToken, "bridge-secret\x1f", "hmac_secret_env"},
		{"secret trailing no-break space", goodToken, "bridge-secret ", "hmac_secret_env"},
		{"secret trailing next line", goodToken, "bridge-secret\u0085", "hmac_secret_env"},
		{"secret whitespace only", goodToken, "   ", "hmac_secret_env"},
		{"secret not ASCII inside", goodToken, "bridge-sécret", "hmac_secret_env"},
		{"secret not UTF-8", goodToken, "bridge-\xffsecret", "hmac_secret_env"},
		{"secret first byte past ASCII", goodToken, "bridge-\x80secret", "hmac_secret_env"},
		{"token leading space", " runtime-token", goodSecret, "runtime_token_env"},
		{"token trailing CR", "runtime-token\r", goodSecret, "runtime_token_env"},
		{"token trailing ideographic space", "runtime-token　", goodSecret, "runtime_token_env"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := New(testConfig("http://127.0.0.1:8080/webhook"), Options{Getenv: func(name string) string {
				return map[string]string{"RUNTIME_TOKEN": c.token, "WEBHOOK_HMAC_SECRET": c.secret}[name]
			}})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("New = %v, want a refusal naming %s", err, c.want)
			}
			for _, value := range []string{c.token, c.secret, "RUNTIME_TOKEN", "WEBHOOK_HMAC_SECRET"} {
				if trimmed := strings.TrimSpace(value); trimmed != "" && strings.Contains(err.Error(), trimmed) {
					t.Fatalf("the refusal %q carries a configured value or variable name", err)
				}
			}
		})
	}

	// A token that is not ASCII is not ruled out, and ASCII punctuation at
	// either end of the secret is not whitespace.
	_, err := New(testConfig("http://127.0.0.1:8080/webhook"), Options{Getenv: func(name string) string {
		return map[string]string{"RUNTIME_TOKEN": "jeton-é", "WEBHOOK_HMAC_SECRET": "!s3cr3t~"}[name]
	}})
	if err != nil {
		t.Fatalf("New refused values v1 admits: %v", err)
	}
}

// TestAdmissionAnswersTheFirstCheckFailedInV1Order sends, for each row of
// webhook-bridge/v1's admission table, a request that fails that check and
// every later one it can, and expects that row's answer. The bridge-wide
// ceiling is spent first, so every request that reaches the rate check is
// refused there.
func TestAdmissionAnswersTheFirstCheckFailedInV1Order(t *testing.T) {
	r := newLimitRig(t, nil)
	for i := range config.DefaultWebhookBridgeGlobalBurst {
		if code := r.send(fmt.Sprintf("id=ATX-%d&status=Success", i)); code != http.StatusOK {
			t.Fatalf("filling the ceiling: request %d = %d", i, code)
		}
	}
	admitting := true
	r.bridge.admit = func() (func(), bool) { return func() {}, admitting }
	oversized := strings.Repeat("x", 257)

	type request struct {
		stopping bool
		path     string
		method   string
		remote   string
		body     io.Reader
	}
	cases := []struct {
		name string
		req  request
		want int
	}{
		{"stopping", request{true, "/elsewhere", http.MethodGet, "10.0.0.1:1", strings.NewReader(oversized)}, http.StatusServiceUnavailable},
		{"path", request{false, "/elsewhere", http.MethodGet, "10.0.0.1:1", strings.NewReader(oversized)}, http.StatusNotFound},
		{"method", request{false, "/webhooks/sms/africastalking", http.MethodGet, "10.0.0.1:1", strings.NewReader(oversized)}, http.StatusMethodNotAllowed},
		{"source", request{false, "/webhooks/sms/africastalking", http.MethodPost, "10.0.0.1:1", strings.NewReader(oversized)}, http.StatusForbidden},
		{"body size", request{false, "/webhooks/sms/africastalking", http.MethodPost, "127.0.0.1:1", strings.NewReader(oversized)}, http.StatusRequestEntityTooLarge},
		{"body unreadable", request{false, "/webhooks/sms/africastalking", http.MethodPost, "127.0.0.1:1", failingReader{}}, http.StatusBadRequest},
		{"rate", request{false, "/webhooks/sms/africastalking", http.MethodPost, "127.0.0.1:1", strings.NewReader("id=ATX-x&status=Success")}, http.StatusTooManyRequests},
		// The path is compared percent-decoded: any spelling of the configured
		// path passes the path check, and reaches the rate check here.
		{"path percent-encoded letter", request{false, "/webhooks/sms/africast%61lking", http.MethodPost, "127.0.0.1:1", strings.NewReader("id=ATX-y&status=Success")}, http.StatusTooManyRequests},
		{"path percent-encoded slash", request{false, "/webhooks/sms%2Fafricastalking", http.MethodPost, "127.0.0.1:1", strings.NewReader("id=ATX-z&status=Success")}, http.StatusTooManyRequests},
		{"path percent-encoded other", request{false, "/webhooks/sms/africast%62lking", http.MethodPost, "127.0.0.1:1", strings.NewReader("id=ATX-w&status=Success")}, http.StatusNotFound},
	}
	before := r.runtime.count()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			admitting = !c.req.stopping
			req := httptest.NewRequest(c.req.method, c.req.path, c.req.body)
			req.RemoteAddr = c.req.remote
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()
			r.bridge.ServeHTTP(rr, req)
			if rr.Code != c.want {
				t.Fatalf("status = %d, want %d", rr.Code, c.want)
			}
		})
	}
	if forwarded := r.runtime.count() - before; forwarded != 0 {
		t.Fatalf("%d refused requests reached the runtime", forwarded)
	}
}
