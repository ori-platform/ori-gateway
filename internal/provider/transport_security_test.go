// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"crypto/tls"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/transportsec/transportsectest"
)

// TestTheReasoningProvidersMakeTheReleaseOffer runs the offer-mode probes
// through the factory's clients for gateway.cloud_llm (each implemented
// vendor) and gateway.llama_cpp, and through each provider's own default
// client, one provider per server. Each trusts the platform store alone, so
// the probes are judged up to the certificate check.
func TestTheReasoningProvidersMakeTheReleaseOffer(t *testing.T) {
	t.Setenv("PROBE_API_KEY", "probe-key")
	release := []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}
	for _, tc := range []struct {
		name string
		// handshakes per Reason: llama.cpp asks /props for the model first.
		handshakes int
		build      func(addr string) (Provider, error)
	}{
		{"factory cloud_llm claude", 1, func(addr string) (Provider, error) {
			return NewFromConfig(config.ProviderConfig{Name: config.ProviderCloudLLM, CloudLLM: config.CloudLLMConfig{
				Vendor: config.CloudVendorClaude, APIKeyEnv: "PROBE_API_KEY", Model: "claude-sonnet-4-5", BaseURL: "https://" + addr,
			}})
		}},
		{"factory cloud_llm gemini", 1, func(addr string) (Provider, error) {
			return NewFromConfig(config.ProviderConfig{Name: config.ProviderCloudLLM, CloudLLM: config.CloudLLMConfig{
				Vendor: config.CloudVendorGemini, APIKeyEnv: "PROBE_API_KEY", Model: "gemini-2.5-flash", BaseURL: "https://" + addr,
			}})
		}},
		{"factory llama_cpp", 2, func(addr string) (Provider, error) {
			return NewFromConfig(config.ProviderConfig{Name: config.ProviderLlamaCpp, LlamaCpp: config.LlamaCppConfig{
				URL: "https://" + addr, Model: "probe-model",
			}})
		}},
		{"cloud_llm default client", 1, func(addr string) (Provider, error) {
			return NewCloudLLMProvider(CloudLLMOptions{Vendor: config.CloudVendorClaude, APIKey: "probe-key", Model: "claude-sonnet-4-5", BaseURL: "https://" + addr})
		}},
		{"llama_cpp default client", 2, func(addr string) (Provider, error) {
			return NewLlamaCppProvider(LlamaCppOptions{URL: "https://" + addr, ModelFallback: "probe-model"})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			providers := map[string]Provider{}
			transportsectest.RunProbes(t, transportsectest.NewCA(t, "unrelated CA"), release, transportsectest.Probe{
				Handshakes: tc.handshakes,
				Attempt: func(t testing.TB, addr string) (tls.ConnectionState, error) {
					p, ok := providers[addr]
					if !ok {
						var err error
						if p, err = tc.build(addr); err != nil {
							t.Fatal(err)
						}
						providers[addr] = p
					}
					_, err := p.Reason(context.Background(), validReasoningRequest())
					return tls.ConnectionState{}, err
				},
			})
		})
	}
}
