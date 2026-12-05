// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/transportsec/transportsectest"
)

// TestTheReasoningProvidersMakeTheReleaseOffer: the factory's clients for
// gateway.cloud_llm (each implemented vendor) and gateway.llama_cpp, and each
// provider's own default client, offer exactly the release's groups and
// verify the server.
func TestTheReasoningProvidersMakeTheReleaseOffer(t *testing.T) {
	t.Setenv("PROBE_API_KEY", "probe-key")
	for _, tc := range []struct {
		name  string
		build func(addr string) (Provider, error)
	}{
		{"factory cloud_llm claude", func(addr string) (Provider, error) {
			return NewFromConfig(config.ProviderConfig{Name: config.ProviderCloudLLM, CloudLLM: config.CloudLLMConfig{
				Vendor: config.CloudVendorClaude, APIKeyEnv: "PROBE_API_KEY", Model: "claude-sonnet-4-5", BaseURL: "https://" + addr,
			}})
		}},
		{"factory cloud_llm gemini", func(addr string) (Provider, error) {
			return NewFromConfig(config.ProviderConfig{Name: config.ProviderCloudLLM, CloudLLM: config.CloudLLMConfig{
				Vendor: config.CloudVendorGemini, APIKeyEnv: "PROBE_API_KEY", Model: "gemini-2.5-flash", BaseURL: "https://" + addr,
			}})
		}},
		{"factory llama_cpp", func(addr string) (Provider, error) {
			return NewFromConfig(config.ProviderConfig{Name: config.ProviderLlamaCpp, LlamaCpp: config.LlamaCppConfig{
				URL: "https://" + addr, Model: "probe-model",
			}})
		}},
		{"cloud_llm default client", func(addr string) (Provider, error) {
			return NewCloudLLMProvider(CloudLLMOptions{Vendor: config.CloudVendorClaude, APIKey: "probe-key", Model: "claude-sonnet-4-5", BaseURL: "https://" + addr})
		}},
		{"llama_cpp default client", func(addr string) (Provider, error) {
			return NewLlamaCppProvider(LlamaCppOptions{URL: "https://" + addr, ModelFallback: "probe-model"})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hellos, err := transportsectest.CaptureOffer(t, func(addr string) error {
				p, err := tc.build(addr)
				if err != nil {
					t.Fatal(err)
				}
				_, err = p.Reason(context.Background(), validReasoningRequest())
				return err
			})
			// llama_cpp asks for the model's name first, so it makes more
			// than one handshake; each must make the same offer.
			transportsectest.AssertCapturedOffer(t, hellos, err)
		})
	}
}
