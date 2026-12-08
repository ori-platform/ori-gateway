// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package alertdelivery

import (
	"context"
	"crypto/tls"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/transportsec/transportsectest"
)

var release = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}

// TestTheForwarderMakesTheReleaseOffer runs the offer-mode probes through
// NewForwarder's own client for gateway.alert_delivery, one forwarder per
// server as production keeps one. No HTTPClient is supplied, so the client
// is the one the forwarder builds for itself. It trusts the platform store
// alone, so the probes are judged up to its certificate check.
func TestTheForwarderMakesTheReleaseOffer(t *testing.T) {
	forwarders := map[string]*Forwarder{}
	transportsectest.RunProbes(t, transportsectest.NewCA(t, "unrelated CA"), release, transportsectest.Probe{
		Attempt: func(t testing.TB, addr string) (tls.ConnectionState, error) {
			fwd, ok := forwarders[addr]
			if !ok {
				store, err := Open(filepath.Join(t.TempDir(), "q"), 4, time.Now)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = store.Close() })
				if fwd, err = NewForwarder(ForwarderOptions{
					Endpoint: "https://" + addr, ClientID: "gateway-site-a", Secret: testForwardSecret, Store: store,
				}); err != nil {
					t.Fatal(err)
				}
				forwarders[addr] = fwd
			}
			// The forwarder's own client, called directly: exchange reduces
			// every transport error on purpose, which would hide the
			// certificate check the probes judge by.
			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, fwd.url, strings.NewReader(`{"v":1}`))
			if err != nil {
				t.Fatal(err)
			}
			resp, err := fwd.client.Do(req)
			if err == nil {
				_ = resp.Body.Close()
			}
			return tls.ConnectionState{}, err
		},
	})
}
