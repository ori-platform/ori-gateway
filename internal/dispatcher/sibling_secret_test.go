// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package dispatcher

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
	"github.com/ori-platform/ori-gateway/internal/mqttauth/mqttauthtest"
)

// TestASiblingsSecretNeverReachesTheProvider: gateway-api/v3 per-device
// credentials, through the dispatcher's entry point. A request on site-b's
// topic signed under site-a's own, valid secret is dropped unanswered, and
// site-b's own request is answered under site-b's secret alone.
func TestASiblingsSecretNeverReachesTheProvider(t *testing.T) {
	pub := &fakePublisher{}
	prov := &fakeProvider{}
	d := newAuthenticatedDispatcher(t, pub, prov)

	req := validRequest(func(r *contracts.ReasoningRequest) { r.DeviceID = "site-b" })
	auth, err := mqttauth.Sign(req, contracts.ReasoningRequestMessageType, "site-b", req.RequestID, fixedNow().UnixMilli()+signSeq.Add(1), deviceSecretOf(currentSecret, "site-a"))
	if err != nil {
		t.Fatal(err)
	}
	req.Auth = &auth
	forged, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	assertDropped(t, d.HandleRequest(context.Background(), "ori/site-b/reasoning/request", forged), pub, prov)

	own := signedPayload(t, currentSecret, func(r *contracts.ReasoningRequest) { r.DeviceID = "site-b" })
	if err := d.HandleRequest(context.Background(), "ori/site-b/reasoning/request", own); err != nil {
		t.Fatal(err)
	}
	payload := pub.onlyPayload(t)
	if _, err := newVerifier(t, currentSecret, "").VerifyJSON(payload, contracts.ReasoningResponseMessageType, "site-b", req.RequestID); err != nil {
		t.Fatalf("site-b's reply does not verify under its own secret: %v", err)
	}
	underSibling, err := mqttauth.NewVerifier(mqttauth.Config{
		Credentials: mqttauthtest.One(t, "site-b", deviceSecretOf(currentSecret, "site-a"), ""),
		Now:         fixedNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := underSibling.VerifyJSON(payload, contracts.ReasoningResponseMessageType, "site-b", req.RequestID); err == nil {
		t.Fatal("site-b's reply verifies under site-a's secret")
	}
}
