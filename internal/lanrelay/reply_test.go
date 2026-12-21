// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanrelay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/evidence/durable"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
	"github.com/ori-platform/ori-gateway/internal/mqttauth/mqttauthtest"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

const replyCorpus = "lan-app-api/reply-vectors-v2.json"

// replyVectors is what the tests read of lan-app-api/v2's reply corpus.
type replyVectors struct {
	Sizes struct {
		HTTPBound    int `json:"http_bound"`
		RelayBound   int `json:"relay_bound"`
		LargestReply struct {
			Bytes  int    `json:"bytes"`
			SHA256 string `json:"sha256"`
		} `json:"largest_reply"`
		LargestRelay struct {
			BodyBytes  int                     `json:"body_bytes"`
			BodySHA256 string                  `json:"body_sha256"`
			Auth       contracts.HeartbeatAuth `json:"auth"`
			Bytes      int                     `json:"bytes"`
		} `json:"largest_relay"`
	} `json:"sizes"`
	Cases []struct {
		Name  string `json:"name"`
		Relay struct {
			Reply      json.RawMessage `json:"reply"`
			AppSPKIB64 string          `json:"app_spki_b64"`
		} `json:"relay"`
	} `json:"cases"`
}

func readReplyVectors(t *testing.T) replyVectors {
	t.Helper()
	raw, err := specvectors.Read(replyCorpus)
	if err != nil {
		t.Fatalf("the lan-app-api/v2 reply vectors are required: %v", err)
	}
	var v replyVectors
	if err := json.Unmarshal(raw, &v); err != nil || len(v.Cases) == 0 {
		t.Fatalf("reply vectors: %v", err)
	}
	return v
}

func compacted(t *testing.T, raw []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := json.Compact(&out, raw); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func sha(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// TestRelayCarriesTheCorpusSizes rebuilds the corpus's two measurements
// through the gateway's own construction: the largest reply it accepts, and
// the relay of a body at the HTTP bound with the longest auth, which must be
// the corpus's 8,461 bytes and under the topic's maximum.
func TestRelayCarriesTheCorpusSizes(t *testing.T) {
	v := readReplyVectors(t)
	if v.Sizes.HTTPBound != MaxReplyBody || v.Sizes.RelayBound != contracts.PayloadMaxima[contracts.FamilyLanReply] {
		t.Fatalf("bounds %d and %d, the gateway holds %d and %d", v.Sizes.HTTPBound, v.Sizes.RelayBound, MaxReplyBody, contracts.PayloadMaxima[contracts.FamilyLanReply])
	}
	if v.Sizes.LargestRelay.Auth != longestAuth {
		t.Fatalf("the corpus's longest auth %+v is not the gateway's %+v", v.Sizes.LargestRelay.Auth, longestAuth)
	}
	i := slices.IndexFunc(v.Cases, func(c struct {
		Name  string `json:"name"`
		Relay struct {
			Reply      json.RawMessage `json:"reply"`
			AppSPKIB64 string          `json:"app_spki_b64"`
		} `json:"relay"`
	}) bool {
		return c.Name == "largest_reply"
	})
	if i < 0 {
		t.Fatal("no largest_reply case")
	}
	largest := compacted(t, v.Cases[i].Relay.Reply)
	if len(largest) != v.Sizes.LargestReply.Bytes || sha(largest) != v.Sizes.LargestReply.SHA256 {
		t.Fatalf("largest reply %d bytes %s, the corpus measures %d %s", len(largest), sha(largest), v.Sizes.LargestReply.Bytes, v.Sizes.LargestReply.SHA256)
	}
	// The corpus pads app_signatures, its last member, with one string of x.
	if !bytes.HasSuffix(largest, []byte(`"]}`)) {
		t.Fatal("app_signatures is not the reply's last member")
	}
	head := string(largest[:len(largest)-2]) + `,"`
	pad := MaxReplyBody - len(head) - len(`"]}`)
	body := []byte(head + strings.Repeat("x", pad) + `"]}`)
	if len(body) != v.Sizes.LargestRelay.BodyBytes || sha(body) != v.Sizes.LargestRelay.BodySHA256 {
		t.Fatalf("padded body %d bytes %s, the corpus's %d %s", len(body), sha(body), v.Sizes.LargestRelay.BodyBytes, v.Sizes.LargestRelay.BodySHA256)
	}
	spki, err := base64.StdEncoding.DecodeString(v.Cases[i].Relay.AppSPKIB64)
	if err != nil {
		t.Fatal(err)
	}
	unsigned, err := UnsignedReply(body, spki)
	if err != nil {
		t.Fatalf("the largest relay is refused: %v", err)
	}
	relay, err := withAuth(unsigned, v.Sizes.LargestRelay.Auth)
	if err != nil {
		t.Fatal(err)
	}
	if len(relay) != v.Sizes.LargestRelay.Bytes {
		t.Fatalf("the largest relay is %d bytes, the corpus measures %d", len(relay), v.Sizes.LargestRelay.Bytes)
	}
}

// TestRelayIsTheReplyAsReceived holds every v2 corpus reply to the relay
// construction: the relay's members are exactly the reply's, unchanged, with
// message_type and app_spki_b64, and the relay passes the reply topic's
// Payload Member Rule.
func TestRelayIsTheReplyAsReceived(t *testing.T) {
	v := readReplyVectors(t)
	checked := 0
	for _, c := range v.Cases {
		var reply map[string]json.RawMessage
		if err := json.Unmarshal(c.Relay.Reply, &reply); err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if string(reply["v"]) != "2" {
			continue
		}
		spki, err := base64.StdEncoding.DecodeString(c.Relay.AppSPKIB64)
		if err != nil {
			continue
		}
		unsigned, err := UnsignedReply(c.Relay.Reply, spki)
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		var relay map[string]json.RawMessage
		if err := json.Unmarshal(unsigned, &relay); err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if len(relay) != len(reply)+2 || string(relay["message_type"]) != `"lan_customer_reply"` ||
			string(relay["app_spki_b64"]) != `"`+c.Relay.AppSPKIB64+`"` {
			t.Errorf("%s: relay members %v", c.Name, keys(relay))
		}
		for name, value := range reply {
			if !bytes.Equal(compacted(t, value), relay[name]) {
				t.Errorf("%s: member %s changed", c.Name, name)
			}
		}
		checked++
	}
	if checked < 10 {
		t.Fatalf("only %d corpus replies checked", checked)
	}
}

func keys(m map[string]json.RawMessage) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// testReply is a v2 reply body, its app_signatures as given.
func testReply(nonce, signatures string) []byte {
	return []byte(`{"v":2,"site_id":"site-a","device_id":"edge-01","identity_epoch":"` + testEpoch +
		`","proposal_id":"AB12CD34","authority_snapshot_digest":"` + snapDigest + `","reply":"yes","client_nonce":"` + nonce +
		`","app_signatures":` + signatures + `}`)
}

var testSPKI = append([]byte{0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00}, bytes.Repeat([]byte{7}, 32)...)

const testNonce = "EBESExQVFhcYGRobHB0eHw=="

// TestUnsignedReplyKeepsTheBodysOwnEncoding: a string the body escapes, or
// does not, reaches the relay byte for byte; only insignificant whitespace
// goes.
func TestUnsignedReplyKeepsTheBodysOwnEncoding(t *testing.T) {
	body := testReply(testNonce, "[ \"ed25519:\\u003c<&>\\/\" ,\n \"ml-dsa-65:é\" ]")
	unsigned, err := UnsignedReply(body, testSPKI)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(unsigned, []byte("\"app_signatures\":[\"ed25519:\\u003c<&>\\/\",\"ml-dsa-65:\u00e9\"]")) {
		t.Fatalf("relay %s", unsigned)
	}
}

// TestUnsignedReplyRefusals: a relay the gateway could not publish is
// ErrReplyMalformed, never truncated.
func TestUnsignedReplyRefusals(t *testing.T) {
	for name, body := range map[string][]byte{
		"over the HTTP leg's maximum": testReply(testNonce, `["`+strings.Repeat("x", MaxReplyBody)+`"]`),
		"a case-variant member":       testReply(testNonce, `[{"Auth":1}]`),
		"not JSON":                    []byte(`{"v":2,`),
		"not an object":               []byte(`["v",2]`),
	} {
		if _, err := UnsignedReply(body, testSPKI); !errors.Is(err, ErrReplyMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := UnsignedReply(testReply(testNonce, `[]`), nil); !errors.Is(err, ErrReplyMalformed) {
		t.Errorf("no SPKI: %v", err)
	}
	// A body within its own bound whose relay, with its SPKI, would exceed
	// the reply topic's maximum.
	if _, err := UnsignedReply(testReply(testNonce, `[]`), bytes.Repeat([]byte{1}, 12300)); !errors.Is(err, ErrReplyMalformed) {
		t.Errorf("relay over the topic's maximum: %v", err)
	}
	maximum := contracts.PayloadMaxima[contracts.FamilyLanReply]
	if _, err := withAuth(append(bytes.Repeat([]byte{' '}, maximum), '}'), longestAuth); !errors.Is(err, ErrReplyMalformed) {
		t.Errorf("withAuth over the topic's maximum: %v", err)
	}
}

func openOutbox(t *testing.T, dir string) *Outbox {
	t.Helper()
	o, err := OpenOutbox(dir)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func unsignedFor(t *testing.T, nonce string) []byte {
	t.Helper()
	unsigned, err := UnsignedReply(testReply(nonce, `["ed25519:AA=="]`), testSPKI)
	if err != nil {
		t.Fatal(err)
	}
	return unsigned
}

func nonce(i int) string {
	raw := make([]byte, 16)
	raw[0], raw[1] = byte(i), byte(i>>8)
	return base64.StdEncoding.EncodeToString(raw)
}

// TestOutboxIsDurable: a committed relay is a file named by its digest,
// holding its exact bytes, and a reopened outbox holds it; a staged file is
// removed and a file that does not match its name is left and not held.
func TestOutboxIsDurable(t *testing.T) {
	dir := t.TempDir()
	o := openOutbox(t, dir)
	unsigned := unsignedFor(t, testNonce)
	if err := o.Commit(unsigned); err != nil {
		t.Fatal(err)
	}
	if err := o.Commit(unsigned); err != nil || o.Len() != 1 {
		t.Fatalf("a second commit of the same relay: %v, %d held", err, o.Len())
	}
	path := filepath.Join(dir, sha(unsigned)+entrySuffix)
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, unsigned) {
		t.Fatalf("entry %q: %v", got, err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Fatalf("entry mode %v", info.Mode())
	}
	staged := filepath.Join(dir, stagedPrefix+"left")
	forged := filepath.Join(dir, strings.Repeat("a", 64)+entrySuffix)
	_ = os.WriteFile(staged, []byte("x"), 0o600)
	_ = os.WriteFile(forged, []byte("not its digest"), 0o600)
	reopened := openOutbox(t, dir)
	digest, payload, ok, err := reopened.first()
	if !ok || err != nil || digest != sha(unsigned) || !bytes.Equal(payload, unsigned) || reopened.Len() != 1 {
		t.Fatalf("reopened: %s %v %v, %d held", digest, ok, err, reopened.Len())
	}
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Fatal("a staged file survived the open")
	}
	if _, err := os.Stat(forged); err != nil {
		t.Fatal("a file that does not match its name was removed")
	}
}

// TestOutboxIsBounded: a relay beyond MaxOutboxEntries is refused, and one
// the outbox cannot write is refused and leaves nothing.
func TestOutboxIsBounded(t *testing.T) {
	dir := t.TempDir()
	o := openOutbox(t, dir)
	for i := range MaxOutboxEntries {
		if err := o.Commit(unsignedFor(t, nonce(i))); err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
	}
	if err := o.Commit(unsignedFor(t, nonce(MaxOutboxEntries))); !errors.Is(err, ErrOutboxUnavailable) {
		t.Fatalf("over the bound: %v", err)
	}
}

// TestAFailedCommitIsUndoneOrCounted: a commit whose directory sync fails
// after the entry is named is refused, and its file is removed; a file that
// cannot be removed durably stays counted, set aside and never answered
// queued, so no run of failures exceeds the bound on disk or at reopen.
func TestAFailedCommitIsUndoneOrCounted(t *testing.T) {
	// One failure, then the disk recovers: the file is removed again, its
	// slot counted until a sync succeeds, and the same relay then commits.
	dir := t.TempDir()
	o := openOutbox(t, dir)
	failures := 1
	o.syncDir = func(d string) error {
		if failures > 0 {
			failures--
			return errors.New("directory sync failed")
		}
		return nil
	}
	unsigned := unsignedFor(t, testNonce)
	if err := o.Commit(unsigned); !errors.Is(err, ErrOutboxUnavailable) || o.Len() != 1 || o.unsureLen() != 1 {
		t.Fatalf("a failed commit: %v, %d slots, %d unsure", err, o.Len(), o.unsureLen())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("a failed commit left %d files", len(entries))
	}
	if err := o.Commit(unsigned); err != nil || o.Len() != 1 || o.unsureLen() != 0 {
		t.Fatalf("the same relay after recovery: %v, %d slots, %d unsure", err, o.Len(), o.unsureLen())
	}

	// The disk keeps failing: every removal that is not durable stays
	// counted, none is answered queued, and the bound holds on disk, for any
	// file a crash could restore, and at reopen.
	dir = t.TempDir()
	o = openOutbox(t, dir)
	o.syncDir = func(string) error { return errors.New("directory sync failed") }
	for i := range MaxOutboxEntries + 8 {
		if err := o.Commit(unsignedFor(t, nonce(i))); !errors.Is(err, ErrOutboxUnavailable) {
			t.Fatalf("commit %d under a failing disk: %v", i, err)
		}
	}
	if err := o.Commit(unsignedFor(t, nonce(0))); !errors.Is(err, ErrOutboxUnavailable) {
		t.Fatalf("a set-aside relay was answered queued: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) > o.Len() || o.Len() != MaxOutboxEntries {
		t.Fatalf("%d files on disk, %d slots counted, bound %d", len(entries), o.Len(), MaxOutboxEntries)
	}
	if _, _, ok, _ := o.first(); ok {
		t.Fatal("a set-aside relay is published")
	}
	if reopened := openOutbox(t, dir); reopened.Len() > MaxOutboxEntries {
		t.Fatalf("reopen holds %d relays", reopened.Len())
	}
}

// TestAFailedRetirementFreesItsSlot: once a published relay's file is gone,
// its slot is free even when the directory sync fails, and the outbox admits
// a relay in its place without a restart; a file that is gone when it is read
// is forgotten, not set aside.
func TestAFailedRetirementFreesItsSlot(t *testing.T) {
	r := newReplyRig(t, t.TempDir())
	var mu sync.Mutex
	failed := false
	r.outbox.syncDir = func(string) error {
		mu.Lock()
		defer mu.Unlock()
		if !failed && r.outbox.Len() == 1 && len(r.published()) == 1 {
			failed = true
			return errors.New("directory sync failed after unlink")
		}
		return nil
	}
	unsigned := unsignedFor(t, testNonce)
	if err := r.outbox.Commit(unsigned); err != nil {
		t.Fatal(err)
	}
	r.run(t)
	eventually(t, "the slot is freed", func() bool { return r.outbox.Len() == 0 })
	mu.Lock()
	if !failed {
		t.Fatal("the retirement's sync never failed")
	}
	mu.Unlock()
	if _, err := os.Stat(filepath.Join(r.dir, sha(unsigned)+entrySuffix)); !os.IsNotExist(err) {
		t.Fatalf("the retired file remains: %v", err)
	}
	if err := r.outbox.Commit(unsignedFor(t, nonce(3))); err != nil {
		t.Fatalf("no admission after the freed slot: %v", err)
	}
	// The same bytes again are a new commit with a file of their own, never
	// a success from bookkeeping alone.
	if err := r.outbox.Commit(unsigned); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the recommitted relay is published", func() bool { return len(r.published()) >= 3 })

	o := openOutbox(t, t.TempDir())
	if err := o.Commit(unsigned); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(o.dir, sha(unsigned)+entrySuffix))
	digest, _, _, err := o.first()
	o.unreadable(digest, err)
	if o.Len() != 0 {
		t.Fatalf("a vanished file holds %d slots", o.Len())
	}
}

// TestOutboxStopWaitsForItsWrites: Stop refuses later writes at once and
// reports idle only once a write in progress has ended.
func TestOutboxStopWaitsForItsWrites(t *testing.T) {
	o := openOutbox(t, t.TempDir())
	entered, release := make(chan struct{}), make(chan struct{})
	o.syncDir = func(string) error {
		close(entered)
		<-release
		return nil
	}
	done := make(chan error, 1)
	go func() { done <- o.Commit(unsignedFor(t, testNonce)) }()
	<-entered
	idle := o.Stop()
	select {
	case <-idle:
		t.Fatal("idle with a write outstanding")
	default:
	}
	if err := o.Commit(unsignedFor(t, nonce(9))); !errors.Is(err, ErrOutboxUnavailable) {
		t.Fatalf("a write after Stop: %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	select {
	case <-idle:
	case <-time.After(time.Second):
		t.Fatal("not idle after the write ended")
	}
}

// replyRig is a relay with an outbox, whose publisher fails while fail is
// set.
type replyRig struct {
	*rig
	outbox *Outbox
	dir    string
}

func newReplyRig(t *testing.T, dir string) *replyRig {
	t.Helper()
	r := newRig(t)
	o := openOutbox(t, dir)
	r.relay.opts.Outbox = o
	r.relay.retryFirst = 10 * time.Millisecond
	return &replyRig{rig: r, outbox: o, dir: dir}
}

func (r *replyRig) run(t *testing.T) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.relay.RunReplies(ctx) }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Errorf("RunReplies: %v", err)
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("never: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// verifiedRelay verifies a published relay as the runtime does: under the
// gateway secret, as lan_customer_reply, for the topic's device, request_id
// the proposal_id, and returns it without auth.
func verifiedRelay(t *testing.T, p published) map[string]any {
	t.Helper()
	if p.topic != "ori/edge-01/lan/reply" {
		t.Fatalf("published on %s", p.topic)
	}
	if len(p.payload) > contracts.PayloadMaxima[contracts.FamilyLanReply] || contracts.AdmitPayload(contracts.FamilyLanReply, p.payload) != nil {
		t.Fatalf("relay refused by the reply topic's rules: %s", p.payload)
	}
	verifier, err := mqttauth.NewVerifier(mqttauth.Config{Credentials: mqttauthtest.One(t, "edge-01", testSecret, ""), Now: func() time.Time { return time.UnixMilli(1_787_000_000_000) }})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	err = verifier.VerifyJSONCorrelatedThenDecide(p.payload, contracts.LanCustomerReplyMessageType, "edge-01", "proposal_id", "AB12CD34",
		func(unsigned map[string]any) (bool, error) { m = unsigned; return true, nil })
	if err != nil {
		t.Fatalf("relay not verified: %v (%s)", err, p.payload)
	}
	return m
}

// TestRepliesAreRelayedAndRetiredAtTheBrokersAcknowledgement: a committed
// relay is published signed, the reply unchanged, and leaves the outbox once
// published.
func TestRepliesAreRelayedAndRetiredAtTheBrokersAcknowledgement(t *testing.T) {
	r := newReplyRig(t, t.TempDir())
	r.run(t)
	unsigned := unsignedFor(t, testNonce)
	if err := r.relay.CommitReply(unsigned); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the relay leaves the outbox", func() bool { return r.outbox.Len() == 0 })
	sent := r.published()
	if len(sent) != 1 {
		t.Fatalf("%d publications", len(sent))
	}
	got := verifiedRelay(t, sent[0])
	var want map[string]any
	d := json.NewDecoder(bytes.NewReader(unsigned))
	d.UseNumber()
	if err := d.Decode(&want); err != nil {
		t.Fatal(err)
	}
	if !jsonEqual(got, want) {
		t.Fatalf("relayed %v, want %v", got, want)
	}
	if entries, _ := os.ReadDir(r.dir); len(entries) != 0 {
		t.Fatalf("the outbox directory still holds %d files", len(entries))
	}
}

func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

// TestAFailedPublishIsRetriedInANewEnvelope: a relay whose publish fails
// stays in the outbox and is published again, newly signed, with the same
// reply and nonce.
func TestAFailedPublishIsRetriedInANewEnvelope(t *testing.T) {
	r := newReplyRig(t, t.TempDir())
	r.mu.Lock()
	r.fail = errors.New("broker down")
	r.mu.Unlock()
	r.run(t)
	if err := r.relay.CommitReply(unsignedFor(t, testNonce)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "two failed publications", func() bool { return len(r.published()) >= 2 })
	if r.outbox.Len() != 1 {
		t.Fatal("a relay left the outbox without an acknowledgement")
	}
	r.mu.Lock()
	r.fail = nil
	r.mu.Unlock()
	eventually(t, "the relay leaves the outbox", func() bool { return r.outbox.Len() == 0 })
	sent := r.published()
	first, last := sent[0], sent[len(sent)-1]
	if bytes.Equal(first.payload, last.payload) {
		t.Fatal("a retry reused the envelope")
	}
	a, b := verifiedRelay(t, first), verifiedRelay(t, last)
	if !jsonEqual(a, b) {
		t.Fatalf("a retry changed the reply: %v, %v", a, b)
	}
}

// TestARestartRepublishes: a relay committed before a restart and never
// acknowledged is published after it.
func TestARestartRepublishes(t *testing.T) {
	dir := t.TempDir()
	before := openOutbox(t, dir)
	if err := before.Commit(unsignedFor(t, testNonce)); err != nil {
		t.Fatal(err)
	}
	r := newReplyRig(t, dir)
	r.run(t)
	eventually(t, "the relay is published after the restart", func() bool { return r.outbox.Len() == 0 })
	if sent := r.published(); len(sent) != 1 {
		t.Fatalf("%d publications", len(sent))
	} else {
		verifiedRelay(t, sent[0])
	}
}

// TestNoOutboxQueuesNothing: with no outbox a
// commit is refused and nothing runs.
func TestNoOutboxQueuesNothing(t *testing.T) {
	r := newRig(t)
	if err := r.relay.CommitReply(unsignedFor(t, testNonce)); !errors.Is(err, ErrOutboxUnavailable) {
		t.Fatalf("commit with no outbox: %v", err)
	}
}

// TestAnUnsureRelayIsNotRecommitted: while a relay's removal is not durable,
// the same relay is refused, even when its own write would sync: otherwise a
// later reconcile would remove the file the new commit holds.
func TestAnUnsureRelayIsNotRecommitted(t *testing.T) {
	dir := t.TempDir()
	o := openOutbox(t, dir)
	calls := 0
	// The commit's sync fails, then Commit's own reconcile fails; the write
	// that follows would sync.
	o.syncDir = func(string) error {
		calls++
		if calls <= 2 {
			return errors.New("directory sync failed")
		}
		return nil
	}
	unsigned := unsignedFor(t, testNonce)
	if err := o.Commit(unsigned); !errors.Is(err, ErrOutboxUnavailable) {
		t.Fatalf("first commit: %v", err)
	}
	if err := o.Commit(unsigned); !errors.Is(err, ErrOutboxUnavailable) {
		t.Fatalf("an unsure relay was committed again: %v", err)
	}
	if err := o.reconcile(); err != nil || o.Len() != 0 {
		t.Fatalf("reconcile: %v, %d slots", err, o.Len())
	}
	if err := o.Commit(unsigned); err != nil {
		t.Fatalf("after reconcile: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, sha(unsigned)+entrySuffix)); err != nil {
		t.Fatalf("the committed file is missing: %v", err)
	}
}

// TestAnUnsyncedRetirementStaysCountedUntilTheDiskSyncs: a published relay
// whose removal cannot be made durable keeps its slot, and is not published
// again, until a directory sync succeeds.
func TestAnUnsyncedRetirementStaysCountedUntilTheDiskSyncs(t *testing.T) {
	r := newReplyRig(t, t.TempDir())
	var mu sync.Mutex
	failing := false
	r.outbox.syncDir = func(string) error {
		mu.Lock()
		defer mu.Unlock()
		if failing {
			return errors.New("directory sync failed")
		}
		return nil
	}
	if err := r.outbox.Commit(unsignedFor(t, testNonce)); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	failing = true
	mu.Unlock()
	r.run(t)
	eventually(t, "the relay is published and unsure", func() bool { return len(r.published()) == 1 && r.outbox.unsureLen() == 1 })
	time.Sleep(50 * time.Millisecond)
	if r.outbox.Len() != 1 || len(r.published()) != 1 {
		t.Fatalf("while the disk fails: %d slots, %d publications", r.outbox.Len(), len(r.published()))
	}
	mu.Lock()
	failing = false
	mu.Unlock()
	eventually(t, "the slot is freed once the disk syncs", func() bool { return r.outbox.Len() == 0 })
	if n := len(r.published()); n != 1 {
		t.Fatalf("%d publications", n)
	}
}

// TestAnOlderReconcileNeverFreesANewerRemoval: a reconcile that took its
// snapshot before the same relay was named and removed again must not free
// the newer, unsynced removal, which a crash could still restore.
func TestAnOlderReconcileNeverFreesANewerRemoval(t *testing.T) {
	r := newReplyRig(t, t.TempDir())
	o := r.outbox
	r.relay.opts.Publish = func(context.Context, string, byte, bool, []byte) error {
		return errors.New("broker unavailable")
	}
	var calls atomic.Int32
	synced, release := make(chan struct{}), make(chan struct{})
	o.syncDir = func(dir string) error {
		switch calls.Add(1) {
		case 1, 4:
			return errors.New("directory sync failed")
		case 2:
			// The runner's reconcile has removed the file and synced; it
			// waits here before freeing the slot.
			if err := durable.SyncDirectory(dir); err != nil {
				return err
			}
			close(synced)
			<-release
			return nil
		default:
			return durable.SyncDirectory(dir)
		}
	}
	unsigned := unsignedFor(t, testNonce)
	if err := o.Commit(unsigned); !errors.Is(err, ErrOutboxUnavailable) {
		t.Fatalf("first commit: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.relay.RunReplies(ctx) }()
	select {
	case <-synced:
	case <-time.After(5 * time.Second):
		cancel()
		close(release)
		<-done
		t.Fatal("the runner never reconciled")
	}
	second := make(chan error, 1)
	go func() { second <- o.Commit(unsigned) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	close(release)
	<-done
	if err := <-second; err != nil && !errors.Is(err, ErrOutboxUnavailable) {
		t.Fatalf("second commit: %v", err)
	}
	if o.Len() != 1 {
		t.Fatalf("a removal that may not be durable was freed: %d slots, %d unsure, %d syncs", o.Len(), o.unsureLen(), calls.Load())
	}
}
