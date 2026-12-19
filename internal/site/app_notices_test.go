// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package site

import (
	"encoding/json"
	"testing"
	"time"
)

// app_notices is absent while lan_app is disabled, and otherwise one member
// per device, each exactly its state; only unavailable degrades the site.
func TestAppNoticesMemberAndSeverity(t *testing.T) {
	p := NewProjector(NewRegistry(), ProjectOptions{NodeTTL: 5 * time.Second})
	project := func(stores map[string]AppNoticeStore) (map[string]json.RawMessage, SiteHealth) {
		t.Helper()
		gateway := healthyGateway()
		gateway.AppNotices = stores
		h := p.Project(time.UnixMilli(10000), gateway)
		raw, err := json.Marshal(h)
		if err != nil {
			t.Fatal(err)
		}
		var body struct {
			Gateway map[string]json.RawMessage `json:"gateway"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Fatal(err)
		}
		return body.Gateway, h
	}
	if gateway, h := project(nil); gateway["app_notices"] != nil || h.Status != SiteStatusHealthy {
		t.Fatalf("disabled: %s %s", gateway["app_notices"], h.Status)
	}
	gateway, h := project(map[string]AppNoticeStore{"edge-01": {State: AppNoticeFull}, "edge-02": {State: AppNoticeAvailable}})
	if string(gateway["app_notices"]) != `{"edge-01":{"state":"full"},"edge-02":{"state":"available"}}` || h.Status != SiteStatusHealthy {
		t.Fatalf("full: %s %s", gateway["app_notices"], h.Status)
	}
	if _, h := project(map[string]AppNoticeStore{"edge-01": {State: AppNoticeUnavailable}}); h.Status != SiteStatusDegraded {
		t.Fatalf("unavailable: %s", h.Status)
	}
}
