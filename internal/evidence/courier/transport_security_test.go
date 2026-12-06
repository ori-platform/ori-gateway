// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"crypto/tls"
	"strings"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/transportsec/transportsectest"
)

// TestTheChannelMakesTheReleaseOffer runs the offer-mode probes through the
// HTTP client the channel builds for gateway.evidence_courier under its
// authority CA bundle, one client across every call as delivery retries use.
func TestTheChannelMakesTheReleaseOffer(t *testing.T) {
	ca := transportsectest.NewCA(t, "authority CA")
	channel, err := NewHTTPChannel(HTTPChannelOptions{
		Endpoint:     "https://127.0.0.1:1" + ingestPath,
		ClientID:     "gateway-test-01",
		Secret:       strings.Repeat("s", 32),
		AuthorityCAs: ca.Pool,
	})
	if err != nil {
		t.Fatal(err)
	}
	release := []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}
	transportsectest.RunOfferProbes(t, ca, release, func(t testing.TB, addr string) (tls.ConnectionState, error) {
		resp, err := channel.client.Get("https://" + addr + ingestPath)
		if err != nil {
			return tls.ConnectionState{}, err
		}
		defer resp.Body.Close()
		channel.client.CloseIdleConnections()
		return *resp.TLS, nil
	})
}

// TestTheChannelWithoutABundleMakesTheReleaseOffer: with no bundle the
// channel trusts the platform store alone, so the probes are judged up to
// its certificate check.
func TestTheChannelWithoutABundleMakesTheReleaseOffer(t *testing.T) {
	channel, err := NewHTTPChannel(HTTPChannelOptions{
		Endpoint: "https://127.0.0.1:1" + ingestPath,
		ClientID: "gateway-test-01",
		Secret:   strings.Repeat("s", 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	release := []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}
	transportsectest.RunProbes(t, transportsectest.NewCA(t, "unrelated CA"), release, transportsectest.Probe{
		Attempt: func(t testing.TB, addr string) (tls.ConnectionState, error) {
			resp, err := channel.client.Get("https://" + addr + ingestPath)
			if err != nil {
				return tls.ConnectionState{}, err
			}
			resp.Body.Close()
			return *resp.TLS, nil
		},
	})
}
