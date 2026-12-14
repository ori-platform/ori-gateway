// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanapp

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/lanrelay"
)

// fakeReplies is an outbox that records what it queues, and refuses while
// fail is set.
type fakeReplies struct {
	mu        sync.Mutex
	committed [][]byte
	fail      bool
}

func (f *fakeReplies) CommitReply(unsigned []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return lanrelay.ErrOutboxUnavailable
	}
	f.committed = append(f.committed, bytes.Clone(unsigned))
	return nil
}

func (f *fakeReplies) commits() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]byte(nil), f.committed...)
}

func (f *fakeReplies) set(fail bool) {
	f.mu.Lock()
	f.fail = fail
	f.mu.Unlock()
}

const replyNonce = "EBESExQVFhcYGRobHB0eHw=="

// replyBody is a lan-app-api/v2 reply for edge-01 at site-a, with the
// members edit changes.
func replyBody(t *testing.T, edit func(map[string]any)) []byte {
	t.Helper()
	m := map[string]any{
		"v": 2, "site_id": "site-a", "device_id": "edge-01", "identity_epoch": fixtureEpoch,
		"proposal_id": "AB12CD34", "authority_snapshot_digest": fixtureProposal.AuthoritySnapshotDigest,
		"reply": "yes", "client_nonce": replyNonce, "app_signatures": []string{"ed25519:AAAA"},
	}
	if edit != nil {
		edit(m)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type replyFixture struct {
	*readFixture
	replies *fakeReplies
}

func startReplies(t *testing.T, replies ReplyRelay) *replyFixture {
	t.Helper()
	f := &readFixture{healthy: true}
	f.r = startServer(t, Options{DeviceIDs: []string{"edge-01"}, Replies: replies})
	f.app = newApp(t, f.r, nil)
	fake, _ := replies.(*fakeReplies)
	return &replyFixture{readFixture: f, replies: fake}
}

// post sends a reply as app under bearer to the proposal's reply path.
func (f *replyFixture) post(t *testing.T, app appClient, proposalID, bearer string, body []byte) (int, http.Header, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, "https://"+f.r.addr+"/lan/v1/proposals/"+proposalID+"/replies", bytes.NewReader(body))
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := app.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, raw
}

func refusalOf(raw []byte) string {
	var body struct{ Refusal string }
	_ = json.Unmarshal(raw, &body)
	return body.Refusal
}

// TestReplyIsQueuedNeverApproved: a reply is committed once, as its relay
// with the client certificate's SPKI, and answered exactly queued.
func TestReplyIsQueuedNeverApproved(t *testing.T) {
	replies := &fakeReplies{}
	f := startReplies(t, replies)
	bearer := f.session(t, SessionProposal)
	body := replyBody(t, nil)
	status, header, raw := f.post(t, f.app, "AB12CD34", bearer, body)
	if status != http.StatusOK || header.Get("Content-Type") != "application/json" || header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %v %s", status, header, raw)
	}
	if !sameJSON(t, raw, json.RawMessage(`{"status":"queued","proposal_id":"AB12CD34","client_nonce":"`+replyNonce+`"}`)) {
		t.Fatalf("answered %s", raw)
	}
	commits := replies.commits()
	if len(commits) != 1 {
		t.Fatalf("%d commits", len(commits))
	}
	want, err := lanrelay.UnsignedReply(body, f.app.spki)
	if err != nil || !bytes.Equal(commits[0], want) {
		t.Fatalf("committed %s, want %s (%v)", commits[0], want, err)
	}
	if !bytes.Contains(commits[0], []byte(`"app_spki_b64":"`+base64.StdEncoding.EncodeToString(f.app.spki)+`"`)) {
		t.Fatal("the relay does not carry the client certificate's SPKI")
	}
}

// TestReplyRetries: an exact retry on the same session and key is answered
// from the stored result with no second relay, even after the outbox has
// become unavailable; any change under the same nonce is nonce_reused; a
// retry under another key or path is refused before the lookup.
func TestReplyRetries(t *testing.T) {
	replies := &fakeReplies{}
	f := startReplies(t, replies)
	bearer := f.session(t, SessionProposal)
	body := replyBody(t, nil)
	if status, _, raw := f.post(t, f.app, "AB12CD34", bearer, body); status != http.StatusOK {
		t.Fatalf("%d %s", status, raw)
	}
	replies.set(true)
	status, _, raw := f.post(t, f.app, "AB12CD34", bearer, body)
	if status != http.StatusOK || !sameJSON(t, raw, json.RawMessage(`{"status":"queued","proposal_id":"AB12CD34","client_nonce":"`+replyNonce+`"}`)) {
		t.Fatalf("exact retry: %d %s", status, raw)
	}
	if n := len(replies.commits()); n != 1 {
		t.Fatalf("a retry was relayed again: %d commits", n)
	}
	// The same members re-encoded are other request bytes.
	spaced := append([]byte(" "), body...)
	for name, retry := range map[string][]byte{
		"changed reply": replyBody(t, func(m map[string]any) { m["reply"] = "no" }),
		"changed bytes": spaced,
	} {
		if status, _, raw := f.post(t, f.app, "AB12CD34", bearer, retry); status != http.StatusConflict || refusalOf(raw) != ReasonNonceReused {
			t.Errorf("%s: %d %s", name, status, raw)
		}
	}
	if status, _, raw := f.post(t, f.app, "AB12CD35", bearer, body); status != http.StatusForbidden || refusalOf(raw) != ReasonProposalMismatch {
		t.Errorf("retry on another path: %d %s", status, raw)
	}
	other := newApp(t, f.r, nil)
	if status, _, raw := f.post(t, other, "AB12CD34", bearer, body); status != http.StatusUnauthorized || refusalOf(raw) != ReasonUnauthenticated {
		t.Errorf("retry under another key: %d %s", status, raw)
	}
	// Another session of the same key keeps its own nonces.
	replies.set(false)
	second := f.session(t, SessionProposal)
	if status, _, raw := f.post(t, f.app, "AB12CD34", second, body); status != http.StatusOK {
		t.Errorf("the same nonce on another session: %d %s", status, raw)
	}
}

// TestReplyRefusalsInOrder holds lan-app-api/v1's reply checks in order:
// shape, session, key, binding, then the outbox.
func TestReplyRefusalsInOrder(t *testing.T) {
	replies := &fakeReplies{}
	f := startReplies(t, replies)
	bearer := f.session(t, SessionProposal)
	expired := base64.StdEncoding.EncodeToString(make([]byte, 32))
	other := newApp(t, f.r, nil)
	over := replyBody(t, func(m map[string]any) {
		m["app_signatures"] = []string{strings.Repeat("x", lanrelay.MaxReplyBody)}
	})
	for _, tc := range []struct {
		name   string
		app    appClient
		path   string
		bearer string
		body   []byte
		status int
		reason string
	}{
		{"v1 reply", f.app, "AB12CD34", bearer, replyBody(t, func(m map[string]any) {
			m["v"] = 1
			delete(m, "app_signatures")
			m["app_signature"] = "AAAA"
		}), 400, ReasonMalformed},
		{"v 1 with a set", f.app, "AB12CD34", bearer, replyBody(t, func(m map[string]any) { m["v"] = 1 }), 400, ReasonMalformed},
		{"no app_signatures", f.app, "AB12CD34", bearer, replyBody(t, func(m map[string]any) { delete(m, "app_signatures") }), 400, ReasonMalformed},
		{"an extra member", f.app, "AB12CD34", bearer, replyBody(t, func(m map[string]any) { m["approved"] = true }), 400, ReasonMalformed},
		{"a case-variant member", f.app, "AB12CD34", bearer, replyBody(t, func(m map[string]any) { m["app_signatures"] = []any{map[string]any{"Reply": 1}} }), 400, ReasonMalformed},
		{"reply maybe", f.app, "AB12CD34", bearer, replyBody(t, func(m map[string]any) { m["reply"] = "maybe" }), 400, ReasonMalformed},
		{"short nonce", f.app, "AB12CD34", bearer, replyBody(t, func(m map[string]any) { m["client_nonce"] = "AAAA" }), 400, ReasonMalformed},
		{"bad epoch", f.app, "AB12CD34", bearer, replyBody(t, func(m map[string]any) { m["identity_epoch"] = "x" }), 400, ReasonMalformed},
		{"bad digest", f.app, "AB12CD34", bearer, replyBody(t, func(m map[string]any) { m["authority_snapshot_digest"] = "sha256:AB" }), 400, ReasonMalformed},
		{"lowercase proposal", f.app, "AB12CD34", bearer, replyBody(t, func(m map[string]any) { m["proposal_id"] = "ab12cd34" }), 400, ReasonMalformed},
		{"over the body bound", f.app, "AB12CD34", bearer, over, 400, ReasonMalformed},
		{"malformed path", f.app, "AB12", bearer, replyBody(t, nil), 400, ReasonMalformed},
		{"malformed before the session", f.app, "AB12CD34", expired, []byte(`{}`), 400, ReasonMalformed},
		{"no session", f.app, "AB12CD34", "", replyBody(t, nil), 401, ReasonUnauthenticated},
		{"expired session", f.app, "AB12CD34", expired, replyBody(t, nil), 401, ReasonSessionExpired},
		{"expired session and another key", other, "AB12CD34", expired, replyBody(t, nil), 401, ReasonSessionExpired},
		{"another key", other, "AB12CD34", bearer, replyBody(t, nil), 401, ReasonUnauthenticated},
		{"another site", f.app, "AB12CD34", bearer, replyBody(t, func(m map[string]any) { m["site_id"] = "site-b" }), 403, ReasonProposalMismatch},
		{"another device", f.app, "AB12CD34", bearer, replyBody(t, func(m map[string]any) { m["device_id"] = "edge-02" }), 403, ReasonProposalMismatch},
		{"another path proposal", f.app, "AB12CD35", bearer, replyBody(t, nil), 403, ReasonProposalMismatch},
	} {
		status, header, raw := f.post(t, tc.app, tc.path, tc.bearer, tc.body)
		if status != tc.status || refusalOf(raw) != tc.reason || header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d %s, want %d %s", tc.name, status, raw, tc.status, tc.reason)
		}
	}
	if n := len(replies.commits()); n != 0 {
		t.Fatalf("a refused reply was relayed: %d commits", n)
	}
	// The outbox: unavailable is relay_unavailable, and nothing is kept, so
	// the same write succeeds once the outbox does.
	replies.set(true)
	if status, _, raw := f.post(t, f.app, "AB12CD34", bearer, replyBody(t, nil)); status != 503 || refusalOf(raw) != ReasonRelayUnavailable {
		t.Fatalf("outbox unavailable: %d %s", status, raw)
	}
	replies.set(false)
	if status, _, raw := f.post(t, f.app, "AB12CD34", bearer, replyBody(t, nil)); status != 200 {
		t.Fatalf("after the outbox recovered: %d %s", status, raw)
	}
	if status, _, _ := f.post(t, f.app, "AB12CD34", bearer, nil); status != 400 {
		t.Fatalf("an empty body: %d", status)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://"+f.r.addr+"/lan/v1/proposals/AB12CD34/replies", nil)
	resp, err := f.app.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != http.MethodPost {
		t.Fatalf("GET on the reply path: %d", resp.StatusCode)
	}
}

// TestReplyWithoutRelayIsUnavailable: with no relay, as with gateway.auth
// off, every new reply is relay_unavailable.
func TestReplyWithoutRelayIsUnavailable(t *testing.T) {
	f := startReplies(t, nil)
	bearer := f.session(t, SessionProposal)
	if status, _, raw := f.post(t, f.app, "AB12CD34", bearer, replyBody(t, nil)); status != 503 || refusalOf(raw) != ReasonRelayUnavailable {
		t.Fatalf("%d %s", status, raw)
	}
}

// TestReplyProposalBound: new relays for one proposal are bounded across
// sessions, answered a bare 429; an exact retry is not a new relay.
func TestReplyProposalBound(t *testing.T) {
	replies := &fakeReplies{}
	f := startReplies(t, replies)
	nonces := make([]string, ProposalReplyBurst+1)
	for i := range nonces {
		raw := make([]byte, 16)
		_, _ = rand.Read(raw)
		nonces[i] = base64.StdEncoding.EncodeToString(raw)
	}
	for i := range ProposalReplyBurst {
		bearer := f.session(t, SessionProposal)
		body := replyBody(t, func(m map[string]any) { m["client_nonce"] = nonces[i] })
		if status, _, raw := f.post(t, f.app, "AB12CD34", bearer, body); status != 200 {
			t.Fatalf("reply %d: %d %s", i, status, raw)
		}
	}
	bearer := f.session(t, SessionProposal)
	body := replyBody(t, func(m map[string]any) { m["client_nonce"] = nonces[ProposalReplyBurst] })
	if status, _, raw := f.post(t, f.app, "AB12CD34", bearer, body); status != http.StatusTooManyRequests || len(raw) != 0 {
		t.Fatalf("over the proposal bound: %d %s", status, raw)
	}
	other := replyBody(t, func(m map[string]any) {
		m["client_nonce"] = nonces[ProposalReplyBurst]
		m["proposal_id"] = "AB12CD35"
	})
	if status, _, raw := f.post(t, f.app, "AB12CD35", bearer, other); status != 200 {
		t.Fatalf("another proposal: %d %s", status, raw)
	}
}

// TestSessionReplyRecordsAreBounded: a session keeps at most
// MaxSessionReplies replies, and a reply beyond it is refused before the
// outbox.
func TestSessionReplyRecordsAreBounded(t *testing.T) {
	s := newSessions()
	id := []byte("session-one")
	now := time.Now()
	if !s.open(id, SessionProposal, "site-a", sha256.Sum256([]byte("key")), now) {
		t.Fatal("not opened")
	}
	for i := range MaxSessionReplies {
		if !s.replyRoom(id) {
			t.Fatalf("no room at %d", i)
		}
		s.recordReply(id, string(rune('a'+i)), storedReply{proposalID: "AB12CD34"})
	}
	if s.replyRoom(id) {
		t.Fatal("room beyond MaxSessionReplies")
	}
	if s.replyRoom([]byte("no-such-session")) {
		t.Fatal("room on no session")
	}
	if _, _, live := s.reply([]byte("no-such-session"), "a"); live {
		t.Fatal("a missing session reads live")
	}
}

// TestReplyQueuedOnlyAfterTheCommit: a commit that is refused leaves no
// stored result, so a session never answers queued for a relay the outbox
// does not hold.
func TestReplyQueuedOnlyAfterTheCommit(t *testing.T) {
	replies := &fakeReplies{fail: true}
	f := startReplies(t, replies)
	bearer := f.session(t, SessionProposal)
	for range 2 {
		if status, _, raw := f.post(t, f.app, "AB12CD34", bearer, replyBody(t, nil)); status != 503 || refusalOf(raw) != ReasonRelayUnavailable {
			t.Fatalf("%d %s", status, raw)
		}
	}
	if n := len(replies.commits()); n != 0 {
		t.Fatalf("%d commits", n)
	}
}
