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
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/evidence/durable"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
)

// The reply's numbers (lan-app-api/v2 Size).
const (
	// MaxReplyBody bounds a reply body on the HTTP leg; a longer body is
	// malformed before it is parsed.
	MaxReplyBody = 8192
)

// The gateway's own reply bounds, fixed in the release: no setting, payload
// or peer changes one.
const (
	// MaxOutboxEntries is the most replies held in the outbox at once. A
	// reply beyond it is not queued.
	MaxOutboxEntries = 64
	// ReplyPublishWait bounds one publish of a reply, up to the broker's
	// PUBACK.
	ReplyPublishWait = 10 * time.Second
	// ReplyRetryFirst and ReplyRetryMost bound the wait before a reply whose
	// publish failed is published again, doubling from the first to the
	// most.
	ReplyRetryFirst = time.Second
	ReplyRetryMost  = 30 * time.Second
)

var (
	// ErrReplyMalformed is a reply whose relay the gateway could not
	// publish: over the reply topic's maximum, refused by the Payload Member
	// Rule, or with no canonical form to sign.
	ErrReplyMalformed = errors.New("lanrelay: the reply's relay is malformed")
	// ErrOutboxUnavailable is an outbox that cannot commit a reply now: not
	// open, stopping, full, or failing to write. Nothing is queued.
	ErrOutboxUnavailable = errors.New("lanrelay: the reply outbox is unavailable")
)

// longestAuth is the longest auth member a relay can carry: the largest
// signed_at_ms gateway-api/v2 admits and a full signature. A relay is judged
// against the topic's maximum with it, so no later signing can carry it over.
var longestAuth = contracts.HeartbeatAuth{
	Scheme:     contracts.HeartbeatAuthScheme,
	SignedAtMS: 9007199254740991,
	Signature:  "hmac-sha256:" + strings.Repeat("f", 64),
}

// UnsignedReply builds the relay of a reply body whose shape has passed,
// without its auth: the body's members as received, compacted, then
// message_type and app_spki_b64, the RFC 4648 padded Base64 of spkiDER, the
// client certificate's DER SubjectPublicKeyInfo. Nothing of the body is
// re-encoded. It returns ErrReplyMalformed for a body over MaxReplyBody, and
// for a relay the gateway could not publish: one whose signed form would exceed the reply topic's maximum, one
// the Payload Member Rule refuses, or one with no canonical form to sign.
func UnsignedReply(body, spkiDER []byte) ([]byte, error) {
	if len(body) > MaxReplyBody {
		return nil, ErrReplyMalformed
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, body); err != nil {
		return nil, ErrReplyMalformed
	}
	raw := compact.Bytes()
	if len(raw) < 2 || raw[0] != '{' || raw[len(raw)-1] != '}' || len(spkiDER) == 0 {
		return nil, ErrReplyMalformed
	}
	unsigned := make([]byte, 0, len(raw)+128)
	unsigned = append(unsigned, raw[:len(raw)-1]...)
	if len(raw) > 2 {
		unsigned = append(unsigned, ',')
	}
	unsigned = append(unsigned, `"message_type":"`+contracts.LanCustomerReplyMessageType+`","app_spki_b64":"`...)
	unsigned = append(unsigned, base64.StdEncoding.EncodeToString(spkiDER)...)
	unsigned = append(unsigned, `"}`...)
	signed, err := withAuth(unsigned, longestAuth)
	if err != nil || len(signed) > contracts.PayloadMaxima[contracts.FamilyLanReply] {
		return nil, ErrReplyMalformed
	}
	if contracts.AdmitPayload(contracts.FamilyLanReply, signed) != nil {
		return nil, ErrReplyMalformed
	}
	if _, err := mqttauth.CanonicalJSONWithoutAuth(json.RawMessage(unsigned)); err != nil {
		return nil, ErrReplyMalformed
	}
	return unsigned, nil
}

// withAuth appends auth as the relay's last member. A relay over the reply
// topic's maximum is refused before anything is built.
func withAuth(unsigned []byte, auth contracts.HeartbeatAuth) ([]byte, error) {
	if len(unsigned) < 2 || len(unsigned) > contracts.PayloadMaxima[contracts.FamilyLanReply] || unsigned[len(unsigned)-1] != '}' {
		return nil, ErrReplyMalformed
	}
	member, err := json.Marshal(auth)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(unsigned)+len(member)+10)
	out = append(out, unsigned[:len(unsigned)-1]...)
	out = append(out, `,"auth":`...)
	out = append(out, member...)
	return append(out, '}'), nil
}

// The outbox's files: each committed relay in a file of its own, named by the
// lowercase hexadecimal SHA-256 of its exact bytes.
const (
	entrySuffix  = ".relay"
	stagedPrefix = ".staged-"
)

// Outbox is the gateway's durable LAN reply outbox: each queued relay, without
// its auth, in a file of its own in the state directory, until the broker
// acknowledges its publication. A relay committed here survives a restart and
// is published again.
//
// A slot is counted for exactly as long as its file may exist, across a
// crash too: held (to be published), aside (a file that cannot be read, never
// published), unsure (a file removed, its removal not yet durable, so a crash
// could restore it), or the one commit in progress. A later successful
// directory sync makes every earlier removal durable and frees the unsure
// slots. So no storage error leaves a file uncounted, and none holds a slot
// once its removal is durable. Every change to the directory's entries (a
// commit, a reconcile, a retirement) runs whole, one at a time, so none acts
// on a file another has since named or removed.
type Outbox struct {
	dir string
	// syncDir syncs the outbox directory; tests replace it.
	syncDir func(string) error

	// fsMu is held across each whole change to the directory's entries, its
	// filesystem calls and its bookkeeping both; it is taken before mu.
	fsMu     sync.Mutex
	mu       sync.Mutex
	order    []string
	held     map[string]bool
	aside    map[string]bool
	unsure   map[string]bool
	writes   int
	stopping bool
	idle     chan struct{}
	idleOnce sync.Once
	wake     chan struct{}
}

// OpenOutbox opens the outbox in dir, which the caller has opened under the
// state directory's rules, and reads what it holds: a staged file, which no
// commit finished, is removed; a file whose bytes do not match its name is
// left where it is and not relayed. A directory that cannot be read refuses
// the open.
func OpenOutbox(dir string) (*Outbox, error) {
	o := &Outbox{
		dir: dir, syncDir: durable.SyncDirectory, held: map[string]bool{}, aside: map[string]bool{}, unsure: map[string]bool{},
		idle: make(chan struct{}), wake: make(chan struct{}, 1),
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("lanrelay: read the reply outbox: %w", err)
	}
	type found struct {
		digest string
		mod    time.Time
	}
	var held []found
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, stagedPrefix) && entry.Type().IsRegular() {
			_ = os.Remove(filepath.Join(dir, name))
			continue
		}
		digest, ok := strings.CutSuffix(name, entrySuffix)
		if !ok || !entry.Type().IsRegular() || !isDigest(digest) {
			continue
		}
		payload, err := readEntry(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		sum := sha256.Sum256(payload)
		if hex.EncodeToString(sum[:]) != digest {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		held = append(held, found{digest: digest, mod: info.ModTime()})
	}
	// Commit order is not recorded; the oldest file first, then by name, is
	// as near to it as the directory tells.
	sort.Slice(held, func(i, j int) bool {
		if !held[i].mod.Equal(held[j].mod) {
			return held[i].mod.Before(held[j].mod)
		}
		return held[i].digest < held[j].digest
	})
	for _, f := range held {
		o.order = append(o.order, f.digest)
		o.held[f.digest] = true
	}
	if len(o.order) > 0 {
		o.wake <- struct{}{}
	}
	return o, nil
}

func isDigest(s string) bool {
	if len(s) != 2*sha256.Size {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// readEntry reads one entry file, never through a link, and no more than one
// byte past the reply topic's maximum.
func readEntry(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("lanrelay: an outbox entry is not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	limit := int64(contracts.PayloadMaxima[contracts.FamilyLanReply])
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, errors.New("lanrelay: an outbox entry is over the reply topic's maximum")
	}
	return raw, nil
}

// lockFS takes fsMu, unless the outbox is stopping: a change asked for after
// Stop is refused at once, never left waiting on one in progress.
func (o *Outbox) lockFS() bool {
	o.mu.Lock()
	stopping := o.stopping
	o.mu.Unlock()
	if stopping {
		return false
	}
	o.fsMu.Lock()
	return true
}

// beginWriteLocked counts a write outstanding, unless the outbox is stopping.
func (o *Outbox) beginWriteLocked() bool {
	if o.stopping {
		return false
	}
	o.writes++
	return true
}

// endWriteLocked ends a write, and marks the outbox idle once it is stopping
// with none outstanding.
func (o *Outbox) endWriteLocked() {
	o.writes--
	if o.stopping && o.writes == 0 {
		o.idleOnce.Do(func() { close(o.idle) })
	}
}

// Commit durably queues an unsigned relay, as UnsignedReply built it: its
// bytes are written and synced, then named, then the directory is synced,
// before it returns nil. A relay already held is not written again. It
// returns ErrOutboxUnavailable when the outbox is stopping, full, or cannot
// write; nothing is then queued. A file named before a failure is removed
// again, its slot counted until that removal is durable; it is never
// published from this run or answered queued.
func (o *Outbox) Commit(unsigned []byte) error {
	sum := sha256.Sum256(unsigned)
	digest := hex.EncodeToString(sum[:])
	if !o.lockFS() {
		return ErrOutboxUnavailable
	}
	defer o.fsMu.Unlock()
	// Free the slots of earlier removals, if the disk now syncs.
	_ = o.reconcileFS()
	o.mu.Lock()
	if o.held[digest] {
		o.mu.Unlock()
		return nil
	}
	if o.aside[digest] || o.unsure[digest] || o.countLocked() >= MaxOutboxEntries || !o.beginWriteLocked() {
		o.mu.Unlock()
		return ErrOutboxUnavailable
	}
	o.mu.Unlock()

	named, err := o.write(digest, unsigned)
	if err != nil && named {
		// The file was named but is not durably committed: remove it again.
		// Until a directory sync succeeds after that, a crash could restore
		// it, so its slot stays counted.
		_ = os.Remove(filepath.Join(o.dir, digest+entrySuffix))
	}

	o.mu.Lock()
	switch {
	case err == nil:
		o.held[digest] = true
		o.order = append(o.order, digest)
	case named:
		o.unsure[digest] = true
	}
	o.endWriteLocked()
	o.mu.Unlock()
	if err != nil {
		return ErrOutboxUnavailable
	}
	select {
	case o.wake <- struct{}{}:
	default:
	}
	return nil
}

// write stages, syncs and names one entry, then syncs the directory. named
// reports that the entry's final file was named, whatever the error.
func (o *Outbox) write(digest string, payload []byte) (named bool, err error) {
	tmp, err := os.CreateTemp(o.dir, stagedPrefix+"*")
	if err != nil {
		return false, err
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		_ = tmp.Close()
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return false, err
	}
	if _, err := tmp.Write(payload); err != nil {
		return false, err
	}
	if err := tmp.Sync(); err != nil {
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	if err := os.Rename(tmpName, filepath.Join(o.dir, digest+entrySuffix)); err != nil {
		return false, err
	}
	committed = true
	return true, o.syncDir(o.dir)
}

// reconcile syncs the directory; once that succeeds, every earlier removal
// is durable, and an unsure slot whose file is gone is freed. An unsure file
// still present (its removal failed) is removed again first.
func (o *Outbox) reconcile() error {
	if !o.lockFS() {
		return nil
	}
	defer o.fsMu.Unlock()
	return o.reconcileFS()
}

// reconcileFS is reconcile, with fsMu held.
func (o *Outbox) reconcileFS() error {
	o.mu.Lock()
	if len(o.unsure) == 0 || !o.beginWriteLocked() {
		o.mu.Unlock()
		return nil
	}
	pending := make([]string, 0, len(o.unsure))
	for digest := range o.unsure {
		pending = append(pending, digest)
	}
	o.mu.Unlock()
	for _, digest := range pending {
		_ = os.Remove(filepath.Join(o.dir, digest+entrySuffix))
	}
	err := o.syncDir(o.dir)
	o.mu.Lock()
	if err == nil {
		for _, digest := range pending {
			if _, statErr := os.Lstat(filepath.Join(o.dir, digest+entrySuffix)); errors.Is(statErr, os.ErrNotExist) {
				delete(o.unsure, digest)
			}
		}
	}
	o.endWriteLocked()
	o.mu.Unlock()
	return err
}

// unsureLen is the number of slots whose removal is not yet durable.
func (o *Outbox) unsureLen() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.unsure)
}

// countLocked is the slots in use: held, set aside and unsure.
func (o *Outbox) countLocked() int {
	return len(o.held) + len(o.aside) + len(o.unsure)
}

// dropLocked takes digest out of the held relays and the publication order.
func (o *Outbox) dropLocked(digest string) {
	delete(o.held, digest)
	for i, d := range o.order {
		if d == digest {
			o.order = append(o.order[:i], o.order[i+1:]...)
			break
		}
	}
}

// first returns the oldest held relay and its digest.
func (o *Outbox) first() (string, []byte, bool, error) {
	o.mu.Lock()
	if len(o.order) == 0 {
		o.mu.Unlock()
		return "", nil, false, nil
	}
	digest := o.order[0]
	o.mu.Unlock()
	payload, err := readEntry(filepath.Join(o.dir, digest+entrySuffix))
	if err != nil {
		return digest, nil, true, err
	}
	sum := sha256.Sum256(payload)
	if hex.EncodeToString(sum[:]) != digest {
		return digest, nil, true, errors.New("lanrelay: an outbox entry no longer matches its name")
	}
	return digest, payload, true, nil
}

// errRetireUnsynced is a retirement whose file is gone but whose removal was
// not made durable: its slot stays counted until a directory sync succeeds,
// and a crash before then may restore the relay, which is then published
// again; the runtime's deduplication makes that harmless.
var errRetireUnsynced = errors.New("lanrelay: a retired relay's removal is not durable")

// retire removes a relay the broker acknowledged. Once its file is gone it is
// no longer published; when the directory sync then fails
// (errRetireUnsynced) its slot stays counted, unsure, until reconcile
// succeeds. A file that cannot be removed stays held and is published again. While the
// outbox is stopping nothing is removed; the relay is then published again
// after the restart, and the runtime's deduplication makes that harmless.
func (o *Outbox) retire(digest string) error {
	if !o.lockFS() {
		return ErrOutboxUnavailable
	}
	defer o.fsMu.Unlock()
	o.mu.Lock()
	if !o.held[digest] || !o.beginWriteLocked() {
		o.mu.Unlock()
		return ErrOutboxUnavailable
	}
	o.mu.Unlock()
	err := os.Remove(filepath.Join(o.dir, digest+entrySuffix))
	removed := err == nil || errors.Is(err, os.ErrNotExist)
	if removed {
		if o.syncDir(o.dir) != nil {
			err = errRetireUnsynced
		} else {
			err = nil
		}
	}
	o.mu.Lock()
	if removed {
		o.dropLocked(digest)
		if err != nil {
			o.unsure[digest] = true
		}
	}
	o.endWriteLocked()
	o.mu.Unlock()
	return err
}

// unreadable judges a relay that can no longer be read: one whose file is
// gone is forgotten and frees its slot; any other is set aside, left where it
// is, still counted and no longer published, so one bad file never holds up
// the others.
func (o *Outbox) unreadable(digest string, err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.held[digest] {
		return
	}
	o.dropLocked(digest)
	if !errors.Is(err, os.ErrNotExist) {
		o.aside[digest] = true
	}
}

// Len is the number of slots in use: relays held, set aside or unsure.
func (o *Outbox) Len() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.countLocked()
}

// Stop refuses every later write and returns a channel closed once no write
// is outstanding. It never waits itself.
func (o *Outbox) Stop() <-chan struct{} {
	o.mu.Lock()
	o.stopping = true
	if o.writes == 0 {
		o.idleOnce.Do(func() { close(o.idle) })
	}
	o.mu.Unlock()
	return o.idle
}

// CommitReply durably queues an unsigned relay in the relay's outbox. It
// returns ErrOutboxUnavailable when the relay has no outbox or the outbox
// cannot commit it.
func (r *Relay) CommitReply(unsigned []byte) error {
	if r.opts.Outbox == nil {
		return ErrOutboxUnavailable
	}
	return r.opts.Outbox.Commit(unsigned)
}

// RunReplies publishes the outbox's relays, oldest first, each in a newly
// signed envelope, the reply and its nonce unchanged, until ctx ends. A relay
// leaves the outbox only once the broker has acknowledged its publication
// (QoS 1 PUBACK), which is the end of the gateway's custody, never runtime
// admission. A publish that fails is tried again after a bounded wait.
func (r *Relay) RunReplies(ctx context.Context) error {
	outbox := r.opts.Outbox
	if outbox == nil {
		<-ctx.Done()
		return ctx.Err()
	}
	topic, err := contracts.LanReplyTopic(r.opts.DeviceID)
	if err != nil {
		return err
	}
	wait := time.Duration(0)
	for {
		if outbox.unsureLen() > 0 && outbox.reconcile() != nil {
			// The disk does not sync: earlier removals are not durable yet.
			wait = min(max(2*wait, r.retryFirst), ReplyRetryMost)
			if !sleep(ctx, wait) {
				return ctx.Err()
			}
			continue
		}
		digest, unsigned, ok, err := outbox.first()
		switch {
		case !ok:
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-outbox.wake:
			}
			continue
		case err != nil:
			r.log.Warn("lan reply outbox entry cannot be read; not relayed", "device_id", r.opts.DeviceID)
			outbox.unreadable(digest, err)
			continue
		}
		if err := r.publishReply(ctx, topic, unsigned); err == nil {
			err = outbox.retire(digest)
			if err == nil || errors.Is(err, errRetireUnsynced) {
				wait = 0
				r.log.Info("lan reply relayed to the broker; not an approval", "device_id", r.opts.DeviceID)
				if err != nil {
					r.log.Warn("lan reply removal from the outbox is not durable; a restart may publish it again", "device_id", r.opts.DeviceID)
				}
				continue
			}
			r.log.Warn("lan reply published but not removed from the outbox; it is published again", "device_id", r.opts.DeviceID)
		} else if ctx.Err() == nil {
			r.log.Warn("lan reply publication failed; it stays in the outbox", "device_id", r.opts.DeviceID)
		}
		wait = min(max(2*wait, r.retryFirst), ReplyRetryMost)
		if !sleep(ctx, wait) {
			return ctx.Err()
		}
	}
}

// sleep waits d, and reports false when ctx ends first.
func sleep(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// publishReply signs an unsigned relay from the shared signing clock, its
// request_id the proposal_id, and publishes it, waiting for the broker's
// acknowledgement within ReplyPublishWait.
func (r *Relay) publishReply(ctx context.Context, topic string, unsigned []byte) error {
	proposalID, ok := correlation(unsigned, "proposal_id")
	if !ok {
		return ErrReplyMalformed
	}
	signedAt, err := r.opts.Clock.Next()
	if err != nil {
		return ErrFault
	}
	auth, err := mqttauth.Sign(json.RawMessage(unsigned), contracts.LanCustomerReplyMessageType, r.opts.DeviceID, proposalID, signedAt, r.opts.Secret)
	if err != nil {
		return ErrFault
	}
	payload, err := withAuth(unsigned, auth)
	if err != nil || len(payload) > contracts.PayloadMaxima[contracts.FamilyLanReply] {
		return ErrReplyMalformed
	}
	publish, cancel := context.WithTimeout(ctx, ReplyPublishWait)
	defer cancel()
	return r.opts.Publish(publish, topic, r.opts.QoS, false, payload)
}
