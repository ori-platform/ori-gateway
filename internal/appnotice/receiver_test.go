// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package appnotice

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/appnotice/appnoticetest"
	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
	"github.com/ori-platform/ori-gateway/internal/mqttauth/mqttauthtest"
)

const (
	currentSecret  = "current-secret-for-app-notices-0123456789"
	previousSecret = "previous-secret-for-app-notices-0123456789"
	noticeTopic    = "ori/" + corpusDevice + "/runtime/app-notice"
	ackTopic       = noticeTopic + "/ack"
)

type published struct {
	topic    string
	qos      byte
	retained bool
	payload  []byte
}

type receiverRig struct {
	r     *Receiver
	store *Store
	now   time.Time
	mu    sync.Mutex
	sent  []published
	fail  error
}

func newReceiverRig(t *testing.T) *receiverRig {
	t.Helper()
	rig := &receiverRig{now: time.UnixMilli(1787000000500)}
	rig.store = Open(t.TempDir(), func() time.Time { return rig.now })
	clock := mqttauth.NewSigningClock(func() time.Time { return rig.now }, nil)
	t.Cleanup(clock.Close)
	r, err := NewReceiver(Options{
		Store: rig.store, Devices: []string{corpusDevice}, Credentials: mqttauthtest.One(t, corpusDevice, currentSecret, previousSecret),
		Clock: clock, Now: func() time.Time { return rig.now },
		Publish: func(_ context.Context, topic string, qos byte, retained bool, payload []byte) error {
			rig.mu.Lock()
			defer rig.mu.Unlock()
			rig.sent = append(rig.sent, published{topic, qos, retained, payload})
			return rig.fail
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	rig.r = r
	return rig
}

func (rig *receiverRig) acks() []published {
	rig.mu.Lock()
	defer rig.mu.Unlock()
	return slices.Clone(rig.sent)
}

// signed signs members as the runtime would, under secret, at signedAt, with
// alertID as the request_id.
func signed(t *testing.T, members map[string]any, alertID, secret string, signedAt int64) []byte {
	t.Helper()
	auth, err := mqttauth.Sign(members, contracts.AppNoticeMessageType, corpusDevice, alertID, signedAt, secret)
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]any, len(members)+1)
	maps.Copy(out, members)
	out["auth"] = auth
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// example is the corpus's first notice case, decoded with its numbers as
// written.
func example(t *testing.T) map[string]any {
	t.Helper()
	return decodeNumbers(t, loadCorpus(t).NoticeCases[0].Notice)
}

// readAck verifies an acknowledgement as the runtime would, under the
// current secret, and returns its members.
func readAck(t *testing.T, p published, alertID string) map[string]any {
	t.Helper()
	if p.topic != ackTopic || p.qos != 1 || p.retained {
		t.Fatalf("acknowledgement on %s qos %d retained %v", p.topic, p.qos, p.retained)
	}
	if len(p.payload) > contracts.PayloadMaxima[contracts.FamilyRuntimeAppNoticeAck] {
		t.Fatalf("acknowledgement of %d bytes", len(p.payload))
	}
	if err := contracts.AdmitPayload(contracts.FamilyRuntimeAppNoticeAck, p.payload); err != nil {
		t.Fatal(err)
	}
	v, err := mqttauth.NewVerifier(mqttauth.Config{Credentials: mqttauthtest.One(t, corpusDevice, currentSecret, ""), Now: func() time.Time { return time.UnixMilli(1787000000500) }})
	if err != nil {
		t.Fatal(err)
	}
	var members map[string]any
	if err := v.VerifyJSONCorrelatedThenDecide(p.payload, contracts.AppNoticeAckMessageType, corpusDevice, "alert_id", alertID,
		func(m map[string]any) (bool, error) { members = m; return true, nil }); err != nil {
		t.Fatalf("the acknowledgement does not verify: %v", err)
	}
	keys := make([]string, 0, len(members))
	for k := range members {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if want := []string{"acknowledged_at_ms", "alert_id", "device_id", "message_type", "outcome", "reason", "v"}; !slices.Equal(keys, want) {
		t.Fatalf("acknowledgement members %v", keys)
	}
	if members["message_type"] != contracts.AppNoticeAckMessageType || members["device_id"] != corpusDevice || members["alert_id"] != alertID ||
		members["v"] != json.Number("1") || members["acknowledged_at_ms"] != json.Number("1787000000500") {
		t.Fatalf("acknowledgement %v", members)
	}
	return members
}

// A signed notice is committed and answered accepted, in an envelope the
// runtime verifies under the alert_id; its republication, newly signed, is
// answered accepted and changes nothing.
func TestASignedNoticeIsAcceptedAndAcknowledged(t *testing.T) {
	rig := newReceiverRig(t)
	m := example(t)
	alertID := m["alert_id"].(string)
	if err := rig.r.Handle(t.Context(), noticeTopic, signed(t, m, alertID, currentSecret, 1787000000600)); err != nil {
		t.Fatal(err)
	}
	acks := rig.acks()
	if len(acks) != 1 {
		t.Fatalf("%d acknowledgements", len(acks))
	}
	if ack := readAck(t, acks[0], alertID); ack["outcome"] != OutcomeAccepted || ack["reason"] != "" {
		t.Fatalf("%v", ack)
	}
	if page, _ := rig.store.Page(corpusDevice, 0, pageBound); len(page.Notices) != 1 || page.Notices[0].ReceivedAtMS != 1787000000500 {
		t.Fatalf("%+v", page)
	}
	m = withRecordBody(m, alertID, "text", "Other text.")
	if err := rig.r.Handle(t.Context(), noticeTopic, signed(t, m, alertID, previousSecret, 1787000000650)); err != nil {
		t.Fatal(err)
	}
	acks = rig.acks()
	if len(acks) != 2 || readAck(t, acks[1], alertID)["outcome"] != OutcomeAccepted {
		t.Fatalf("republication: %d acknowledgements", len(acks))
	}
	if page, _ := rig.store.Page(corpusDevice, 0, pageBound); len(page.Notices) != 1 || page.Notices[0].Text == "Other text." {
		t.Fatalf("%+v", page)
	}
}

// Checks 3 and 4 answer nothing and change nothing: another device, no
// envelope, a wrong secret, a stale or replayed envelope, another device_id
// in the payload, and an alert_id that is not the envelope's.
func TestARefusalBeforeTheEnvelopeIsTrustedIsNotAnswered(t *testing.T) {
	rig := newReceiverRig(t)
	m := example(t)
	alertID := m["alert_id"].(string)
	good := signed(t, m, alertID, currentSecret, 1787000000600)
	other := withMember(m, "device_id", "site-b-edge-09")
	cases := map[string]struct {
		topic   string
		payload []byte
	}{
		"unconfigured device":  {"ori/site-b-edge-09/runtime/app-notice", good},
		"no envelope":          {noticeTopic, mustJSON(t, m)},
		"wrong secret":         {noticeTopic, signed(t, m, alertID, "another-secret-entirely-0123456789", 1787000000600)},
		"stale":                {noticeTopic, signed(t, m, alertID, currentSecret, 1787000000600-10*60*1000)},
		"device mismatch":      {noticeTopic, signed(t, other, alertID, currentSecret, 1787000000600)},
		"alert_id not signed":  {noticeTopic, signed(t, withMember(m, "alert_id", "AAAAAAAAAAAAAAAAAAAA"), alertID, currentSecret, 1787000000600)},
		"alert_id missing":     {noticeTopic, signed(t, withMember(m, "alert_id", nil), "", currentSecret, 1787000000600)},
		"alert_id out of form": {noticeTopic, signed(t, withMember(m, "alert_id", "short"), "short", currentSecret, 1787000000600)},
		"alert_id before version": {noticeTopic, signed(t, withMember(withMember(m, "alert_id", "AAAAAAAAAAAAAAA"), "v", 2), "AAAAAAAAAAAAAAA",
			currentSecret, 1787000000600)},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if err := rig.r.Handle(t.Context(), c.topic, c.payload); err != nil && name != "unconfigured device" {
				t.Fatal(err)
			}
			if n := len(rig.acks()); n != 0 {
				t.Fatalf("%d acknowledgements", n)
			}
		})
	}
	if page, _ := rig.store.Page(corpusDevice, 0, pageBound); len(page.Notices) != 0 {
		t.Fatalf("a refused notice was held: %+v", page)
	}
	// The good envelope, then its replay: one answer.
	for range 2 {
		if err := rig.r.Handle(t.Context(), noticeTopic, good); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(rig.acks()); n != 1 {
		t.Fatalf("%d acknowledgements for an envelope and its replay", n)
	}
}

// Check 5's refusals are answered refused, signed, and hold nothing.
func TestAFormRefusalIsAnsweredRefused(t *testing.T) {
	rig := newReceiverRig(t)
	m := example(t)
	alertID := m["alert_id"].(string)
	for i, c := range []struct {
		payload map[string]any
		reason  string
	}{
		{withMember(m, "v", 2), ReasonUnsupportedVersion},
		{withRecordBody(m, alertID, "text", ""), ReasonMalformed},
		{withRecordBody(m, alertID, "notice", KindTierD), ReasonMalformed},
	} {
		if err := rig.r.Handle(t.Context(), noticeTopic, signed(t, c.payload, alertID, currentSecret, int64(1787000000600+i))); err != nil {
			t.Fatal(err)
		}
		acks := rig.acks()
		if ack := readAck(t, acks[len(acks)-1], alertID); ack["outcome"] != OutcomeRefused || ack["reason"] != c.reason {
			t.Fatalf("case %d: %v", i, ack)
		}
	}
	if page, _ := rig.store.Page(corpusDevice, 0, pageBound); len(page.Notices) != 0 {
		t.Fatalf("%+v", page)
	}
}

// A publish that fails is returned, after the commit: the notice is held,
// and its republication is answered accepted.
func TestAFailedPublishIsReturned(t *testing.T) {
	rig := newReceiverRig(t)
	rig.fail = errors.New("broker gone")
	m := example(t)
	alertID := m["alert_id"].(string)
	if err := rig.r.Handle(t.Context(), noticeTopic, signed(t, m, alertID, currentSecret, 1787000000600)); err == nil || !strings.Contains(err.Error(), "publish") {
		t.Fatalf("error %v", err)
	}
	if page, _ := rig.store.Page(corpusDevice, 0, pageBound); len(page.Notices) != 1 {
		t.Fatalf("%+v", page)
	}
}

// withMember returns a copy of m with name set to value, or removed when
// value is nil.
// withRecordBody is m carrying a record of alertID whose body member name
// holds value.
func withRecordBody(m map[string]any, alertID, name string, value any) map[string]any {
	body := appnoticetest.OptionalBody(alertID)
	body[name] = value
	return withMember(m, "record_b64", base64.StdEncoding.EncodeToString(appnoticetest.Record(corpusDevice, 1, body)))
}

func withMember(m map[string]any, name string, value any) map[string]any {
	out := make(map[string]any, len(m))
	maps.Copy(out, m)
	if value == nil {
		delete(out, name)
	} else {
		out[name] = value
	}
	return out
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Check 3 alone refuses a device outside gateway.device_ids: a notice signed
// under the shared secret for that device, on its own topic, with its own
// device_id, is not answered and not held.
func TestANoticeFromAnUnconfiguredDeviceIsNotAnswered(t *testing.T) {
	const other = "site-z-edge-09"
	rig := newReceiverRig(t)
	m := withMember(example(t), "device_id", other)
	alertID := m["alert_id"].(string)
	auth, err := mqttauth.Sign(m, contracts.AppNoticeMessageType, other, alertID, 1787000000600, currentSecret)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(withMember(m, "auth", auth))
	if err != nil {
		t.Fatal(err)
	}
	if err := rig.r.Handle(t.Context(), "ori/"+other+"/runtime/app-notice", raw); err != nil {
		t.Fatal(err)
	}
	if acks := rig.acks(); len(acks) != 0 {
		t.Fatalf("%d acknowledgements", len(acks))
	}
	if page, _ := rig.store.Page(other, 0, pageBound); len(page.Notices) != 0 {
		t.Fatalf("held %+v", page)
	}
}

// A refused commit whose undo is not yet durable is not answered: nothing is
// published, so the runtime sees silence, never a refusal that may prove
// false.
func TestARefusalNotYetUndoneIsNotAnswered(t *testing.T) {
	rig := newReceiverRig(t)
	rig.store.syncDir = func(string) error { return errors.New("sync failed") }
	rig.store.remove = func(string) error { return errors.New("remove failed") }
	m := example(t)
	alertID := m["alert_id"].(string)
	if err := rig.r.Handle(t.Context(), noticeTopic, signed(t, m, alertID, currentSecret, 1787000000600)); err != nil {
		t.Fatal(err)
	}
	if acks := rig.acks(); len(acks) != 0 {
		t.Fatalf("%d acknowledgements", len(acks))
	}
}
