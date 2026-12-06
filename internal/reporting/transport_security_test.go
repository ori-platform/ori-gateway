// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package reporting

import (
	"context"
	"crypto/tls"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/transportsec/transportsectest"
)

var release = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}

// TestTheGeminiReportClientMakesTheReleaseOffer runs the offer-mode probes
// through NewGeminiProvider's own client for gateway.gemini, one provider per
// server as production keeps one. It trusts the platform store alone, so
// the probes are judged up to its certificate check.
func TestTheGeminiReportClientMakesTheReleaseOffer(t *testing.T) {
	providers := map[string]*GeminiProvider{}
	transportsectest.RunProbes(t, transportsectest.NewCA(t, "unrelated CA"), release, transportsectest.Probe{
		Attempt: func(t testing.TB, addr string) (tls.ConnectionState, error) {
			provider, ok := providers[addr]
			if !ok {
				var err error
				if provider, err = NewGeminiProvider(GeminiOptions{APIKey: "probe-key", Model: "gemini-2.5-flash", BaseURL: "https://" + addr}); err != nil {
					t.Fatal(err)
				}
				providers[addr] = provider
			}
			_, err := provider.GenerateWeeklyReport(context.Background(), WeeklyReportInput{SiteName: "Site A"})
			return tls.ConnectionState{}, err
		},
	})
}

// TestTheCloudDelivererMakesTheReleaseOffer runs the offer-mode probes
// through NewCloudDeliverer's own client for gateway.weekly_report, judged
// up to its certificate check.
func TestTheCloudDelivererMakesTheReleaseOffer(t *testing.T) {
	deliverers := map[string]*CloudDeliverer{}
	transportsectest.RunProbes(t, transportsectest.NewCA(t, "unrelated CA"), release, transportsectest.Probe{
		Attempt: func(t testing.TB, addr string) (tls.ConnectionState, error) {
			deliverer, ok := deliverers[addr]
			if !ok {
				var err error
				if deliverer, err = NewCloudDeliverer("https://"+addr+"/v1/reports", "probe-key", CloudDelivererOptions{}); err != nil {
					t.Fatal(err)
				}
				deliverers[addr] = deliverer
			}
			return tls.ConnectionState{}, deliverer.Deliver(context.Background(), WeeklyReportArtifact{DeviceID: "site-a-edge-01", SiteName: "Site A", Text: "report"})
		},
	})
}
