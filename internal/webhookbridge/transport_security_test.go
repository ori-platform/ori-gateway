// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package webhookbridge

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/transportsec/transportsectest"
)

// TestTheForwardMakesTheReleaseOffer: gateway.webhook_forward's default
// client offers exactly the release's groups to an https target. The target
// answers any request it receives, so the bridge's 502 shows the client
// refused its certificate, which only an unrelated CA certifies.
func TestTheForwardMakesTheReleaseOffer(t *testing.T) {
	hellos, _ := transportsectest.CaptureOffer(t, func(addr string) error {
		bridge := newTestServer(t, "https://"+addr+"/webhooks/sms")
		req := httptest.NewRequest(http.MethodPost, "/webhooks/sms/africastalking", strings.NewReader("from=x"))
		req.RemoteAddr = "127.0.0.1:55123"
		rr := httptest.NewRecorder()
		bridge.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502 for a target the bridge cannot verify", rr.Code)
		}
		return nil
	})
	transportsectest.AssertOffered(t, hellos)
}
