// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package reporting

import (
	"context"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/transportsec/transportsectest"
)

// TestTheGeminiReportClientMakesTheReleaseOffer: gateway.gemini's default
// client offers exactly the release's groups, verifying the server.
func TestTheGeminiReportClientMakesTheReleaseOffer(t *testing.T) {
	hellos, err := transportsectest.CaptureOffer(t, func(addr string) error {
		provider, err := NewGeminiProvider(GeminiOptions{APIKey: "probe-key", Model: "gemini-2.5-flash", BaseURL: "https://" + addr})
		if err != nil {
			t.Fatal(err)
		}
		_, err = provider.GenerateWeeklyReport(context.Background(), WeeklyReportInput{SiteName: "Site A"})
		return err
	})
	transportsectest.AssertCapturedOffer(t, hellos, err)
}

// TestTheCloudDelivererMakesTheReleaseOffer: gateway.weekly_report's default
// client offers exactly the release's groups, verifying the server.
func TestTheCloudDelivererMakesTheReleaseOffer(t *testing.T) {
	hellos, err := transportsectest.CaptureOffer(t, func(addr string) error {
		deliverer, err := NewCloudDeliverer("https://"+addr+"/v1/reports", "probe-key", CloudDelivererOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return deliverer.Deliver(context.Background(), WeeklyReportArtifact{DeviceID: "site-a-edge-01", SiteName: "Site A", Text: "report"})
	})
	transportsectest.AssertCapturedOffer(t, hellos, err)
}
