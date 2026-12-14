// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package cloudhop

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/transportsec/transportsectest"
)

var release = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}

// TestTheSenderMakesTheReleaseOffer runs the offer-mode probes through
// NewSender's own client for gateway.cloud_hop, one sender per server as
// production keeps one. No HTTPClient is supplied, so the client is the one
// the sender builds for itself. It trusts the platform store alone, so the
// probes are judged up to its certificate check.
func TestTheSenderMakesTheReleaseOffer(t *testing.T) {
	senders := map[string]*Sender{}
	transportsectest.RunProbes(t, transportsectest.NewCA(t, "unrelated CA"), release, transportsectest.Probe{
		Attempt: func(t testing.TB, addr string) (tls.ConnectionState, error) {
			s, ok := senders[addr]
			if !ok {
				var err error
				if s, err = NewSender(Options{Endpoint: "https://" + addr, ClientID: testClientID, Secret: testSecret}); err != nil {
					t.Fatal(err)
				}
				senders[addr] = s
			}
			// The sender's own client, called directly: exchange reduces
			// every transport error on purpose, which would hide the
			// certificate check the probes judge by.
			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, s.origin+KindSiteHealth.Path(), strings.NewReader(`{}`))
			if err != nil {
				t.Fatal(err)
			}
			resp, err := s.client.Do(req)
			if err == nil {
				_ = resp.Body.Close()
			}
			return tls.ConnectionState{}, err
		},
	})
}

// TestTheSenderOffersHTTP1Only: gateway-cloud-hop/v1 *Endpoint* names
// HTTP/1.1. NewSender's own client, against a receiver that offers HTTP/2,
// offers nothing but HTTP/1.1 in its ClientHello. It trusts the platform store
// alone, so the exchange then fails at its certificate check, after the
// offer is seen; transportsec's own test shows the same client speaking
// HTTP/1.1 to a trusted HTTP/2 receiver.
func TestTheSenderOffersHTTP1Only(t *testing.T) {
	offered := make(chan []string, 4)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.EnableHTTP2 = true
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	if !slices.Contains(server.TLS.NextProtos, "h2") {
		t.Fatalf("the receiver offers %v, not HTTP/2", server.TLS.NextProtos)
	}
	server.TLS.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		offered <- slices.Clone(hello.SupportedProtos)
		return nil, nil
	}
	s, err := NewSender(Options{Endpoint: server.URL, ClientID: testClientID, Secret: testSecret})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, s.origin+KindSiteHealth.Path(), strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := s.client.Do(req); err == nil {
		_ = resp.Body.Close()
		t.Fatal("the platform store trusted the test receiver")
	}
	select {
	case protos := <-offered:
		// An HTTP/1.1-only client sends no ALPN, or http/1.1 alone.
		if slices.ContainsFunc(protos, func(p string) bool { return p != "http/1.1" }) {
			t.Fatalf("the sender offered %v, want HTTP/1.1 alone", protos)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no ClientHello arrived")
	}
}
