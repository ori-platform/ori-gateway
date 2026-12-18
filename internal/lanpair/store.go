// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanpair

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"regexp"
	"sync"

	"github.com/ori-platform/ori-gateway/internal/cloudhop"
)

// The pairing store's rules (lan-app-api/v1 *Trusted time and pairing
// admission*, lan-app-api/v2 *Offline product session*).
const (
	// MaxCodeAttempts is the number of wrong codes that burns a grant.
	MaxCodeAttempts = 5
	// RecordRetentionMS is how long past a grant's expires_at_ms its records
	// are kept: a record is dropped only once qualified time passes it.
	RecordRetentionMS = 86_400_000
	// MaxPairingRecords is the most grants whose records are held. Only a
	// grant that verified, is bound to this gateway and is inside its
	// validity has one, so it is at most the grants the backend issued for
	// this gateway within a day and ten minutes; past it a new grant is
	// refused under the surface's own count bound, never by dropping a live
	// record.
	MaxPairingRecords = 1024
	// MaxRedemptions is the most client keys whose redemption is held. A
	// redemption has no expiry and is never dropped (lan-app-api/v2 *The
	// key's redemption*), so this bounds the site's distinct paired keys over
	// the store's life. Past it a pairing of a new key is refused under the
	// surface's own count bound, at the redemption's commit; a held key's
	// pairing is never refused by it.
	MaxRedemptions = 1024
	// maxCustomerID is the longest customer_id a site_binding answer names
	// (gateway-cloud-hop/v1 *Site binding*).
	maxCustomerID = 64
)

// ErrStoreUnavailable is a pairing store that cannot be read or durably
// written. Pairing then refuses; it never succeeds optimistically.
var ErrStoreUnavailable = errors.New("lanpair: pairing store unavailable")

// ErrStoreFull is a new grant's record, or a new key's redemption, refused at
// its bound.
var ErrStoreFull = errors.New("lanpair: pairing store full")

// ErrStoreStopped is a write refused because the run's stop decision stopped
// the store: the run's own stop, never a failure (GW-6).
var ErrStoreStopped = errors.New("lanpair: pairing store stopped")

// Backing is the store's file: gatewaystate's LAN pairing store.
type Backing interface {
	Read() ([]byte, error)
	Write(data []byte) error
}

// Record is what the gateway holds durably of one grant: its wrong-code
// count, whether it was redeemed and under which time assertion, and its
// expires_at_ms, which decides when the record may be dropped.
type Record struct {
	WrongCodes  int    `json:"wrong_codes"`
	Redeemed    bool   `json:"redeemed"`
	Assertion   string `json:"assertion,omitempty"`
	ExpiresAtMS int64  `json:"expires_at_ms"`
}

// Burned reports a grant refused for its wrong codes.
func (r Record) Burned() bool { return r.WrongCodes >= MaxCodeAttempts }

// Redemption is a client key's redemption (lan-app-api/v2 *The key's
// redemption*): the customer, role and issued_at_ms of the grant whose
// redemption last bound the key, and the identities that grant named, which
// it binds only while they are the gateway's. Ended records that a complete
// revocation set covered it: no later answer restores it, and only a new
// pairing of the key replaces it.
type Redemption struct {
	CustomerID        string `json:"customer_id"`
	Role              string `json:"role"`
	IssuedAtMS        int64  `json:"issued_at_ms"`
	SiteID            string `json:"site_id"`
	GatewayID         string `json:"gateway_id"`
	DeviceID          string `json:"device_id"`
	GatewaySPKISHA256 string `json:"gateway_spki_sha256"`
	Ended             bool   `json:"ended,omitempty"`
}

// answer is the latest stored site_binding answer: its revocations, each
// customer_id's issued_before_ms, and revocations_complete.
type answer struct {
	Complete bool             `json:"revocations_complete"`
	Before   map[string]int64 `json:"revocations"`
}

// covers reports whether a complete answer covers a grant issued to
// customerID at issuedAtMS: an entry for customerID has issuedAtMS below its
// issued_before_ms. Both times are the backend's, so no trusted time is
// needed.
func (a *answer) covers(customerID string, issuedAtMS int64) bool {
	before, ok := a.Before[customerID]
	return ok && issuedAtMS < before
}

// contents is the store's file: one document, written whole, so a grant's
// redemption and its key's redemption commit together.
type contents struct {
	Grants map[string]Record     `json:"grants"`
	Keys   map[string]Redemption `json:"keys"`
	Answer *answer               `json:"answer"`
}

// spkiDigest is a client key's SPKI digest as a grant names it.
var spkiDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// view is what revocation reads: the latest answer the store holds, whether
// one was stored in this run, and whether the store failed to take one.
// It has its own lock, so a session check reads it under the sessions' lock
// without taking the store's.
type view struct {
	mu            sync.Mutex
	failed        bool
	storedThisRun bool
	held          *answer
}

// Store holds the pairing records, keyed by the SHA-256 of their grant_id,
// each client key's redemption, and the latest stored site_binding answer.
// It writes each change through Backing before it is applied in memory. It
// is read once, at first use; one that could not be read is read again at the
// next use. Callers serialise a read-decide-write sequence with Lock.
type Store struct {
	backing Backing
	mu      sync.Mutex
	loaded  bool
	stopped bool
	held    contents
	view    view
}

// NewStore returns a store over backing; nil backing is always unavailable.
func NewStore(backing Backing) *Store { return &Store{backing: backing} }

// Lock and Unlock serialise one admission's read, decision and write.
func (s *Store) Lock()   { s.mu.Lock() }
func (s *Store) Unlock() { s.mu.Unlock() }

func grantKey(grantID string) string {
	sum := sha256.Sum256([]byte(grantID))
	return hex.EncodeToString(sum[:])
}

// load reads the backing once. The caller holds the lock.
func (s *Store) load() error {
	if s.loaded {
		return nil
	}
	if s.backing == nil {
		return ErrStoreUnavailable
	}
	raw, err := s.backing.Read()
	if err != nil {
		return ErrStoreUnavailable
	}
	// A store that does not exist holds nothing; one that does must hold
	// grants and keys, so neither missing is read as empty. A missing answer
	// reads as none held, which revokes every grant.
	held := contents{Grants: map[string]Record{}, Keys: map[string]Redemption{}}
	if raw != nil {
		held = contents{}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&held) != nil || decoder.More() || !held.valid() {
			return ErrStoreUnavailable
		}
	}
	s.held, s.loaded = held, true
	s.view.mu.Lock()
	s.view.held = held.Answer
	s.view.mu.Unlock()
	return nil
}

// valid reports a store document every member of which is in its form and
// within its bound.
func (c *contents) valid() bool {
	if c.Grants == nil || c.Keys == nil || len(c.Grants) > MaxPairingRecords || len(c.Keys) > MaxRedemptions {
		return false
	}
	for key, record := range c.Grants {
		if len(key) != 2*sha256.Size || record.WrongCodes < 0 || record.WrongCodes > MaxCodeAttempts || record.ExpiresAtMS <= 0 {
			return false
		}
	}
	for key, r := range c.Keys {
		if !spkiDigest.MatchString(key) || r.CustomerID == "" || r.Role == "" || r.IssuedAtMS <= 0 ||
			r.SiteID == "" || r.GatewayID == "" || r.DeviceID == "" || !spkiDigest.MatchString(r.GatewaySPKISHA256) {
			return false
		}
	}
	if a := c.Answer; a != nil {
		if a.Before == nil || len(a.Before) > cloudhop.MaxRevocations {
			return false
		}
		for customerID, before := range a.Before {
			if customerID == "" || len(customerID) > maxCustomerID || before < 0 {
				return false
			}
		}
	}
	return true
}

// write durably replaces the store with next and only then holds it. The
// caller holds the lock.
func (s *Store) write(next contents) error {
	if s.stopped {
		return ErrStoreUnavailable
	}
	raw, err := json.Marshal(next) // map keys sorted: one set, one text
	if err != nil {
		return ErrStoreUnavailable
	}
	if err := s.backing.Write(raw); err != nil {
		return ErrStoreUnavailable
	}
	s.held = next
	return nil
}

// Get returns grantID's record; a grant with none reads as the zero record.
// The caller holds the lock.
func (s *Store) Get(grantID string) (Record, error) {
	if err := s.load(); err != nil {
		return Record{}, err
	}
	return s.held.Grants[grantKey(grantID)], nil
}

// grantsWith returns the held grant records with grantID's record set to
// record, first dropping each record whose expires_at_ms plus
// RecordRetentionMS qualified time nowMS has passed. The caller holds the
// lock and has loaded the store.
func (s *Store) grantsWith(grantID string, record Record, nowMS int64) (map[string]Record, error) {
	next := make(map[string]Record, len(s.held.Grants)+1)
	for key, held := range s.held.Grants {
		if nowMS <= held.ExpiresAtMS+RecordRetentionMS {
			next[key] = held
		}
	}
	key := grantKey(grantID)
	if _, held := next[key]; !held && len(next) >= MaxPairingRecords {
		return nil, ErrStoreFull
	}
	next[key] = record
	return next, nil
}

// Put durably writes grantID's record. It changes nothing in memory unless
// the write succeeds. The caller holds the lock.
func (s *Store) Put(grantID string, record Record, nowMS int64) error {
	if s.stopped {
		return ErrStoreUnavailable
	}
	if err := s.load(); err != nil {
		return err
	}
	grants, err := s.grantsWith(grantID, record, nowMS)
	if err != nil {
		return err
	}
	next := s.held
	next.Grants = grants
	return s.write(next)
}

// Redeem durably writes grantID's record, which records its redemption, and
// in the same write makes r the redemption of the client key appSPKI,
// replacing any earlier one. It changes nothing in memory unless the write
// succeeds. The caller holds the lock.
func (s *Store) Redeem(grantID string, record Record, appSPKI string, r Redemption, nowMS int64) error {
	if s.stopped {
		return ErrStoreUnavailable
	}
	if err := s.load(); err != nil {
		return err
	}
	grants, err := s.grantsWith(grantID, record, nowMS)
	if err != nil {
		return err
	}
	keys := maps.Clone(s.held.Keys)
	if _, held := keys[appSPKI]; !held && len(keys) >= MaxRedemptions {
		return ErrStoreFull
	}
	keys[appSPKI] = r
	return s.write(contents{Grants: grants, Keys: keys, Answer: s.held.Answer})
}

// Redemption returns the redemption of the client key appSPKI, if one is
// held. The caller holds the lock.
func (s *Store) Redemption(appSPKI string) (Redemption, bool, error) {
	if err := s.load(); err != nil {
		return Redemption{}, false, err
	}
	r, ok := s.held.Keys[appSPKI]
	return r, ok, nil
}

// ApplyAnswer durably stores a stored site_binding answer as the latest,
// replacing the held one: the site's whole current set, never a change since
// an earlier one. A complete answer ends, in the same write, every held
// redemption it covers. The answer applies only once written, so after a
// restart the gateway judges against an answer no older than the latest it
// applied (lan-app-api/v2 *Revocation across restart*). An answer that cannot
// be written leaves every grant reading revoked until one is; one refused
// after Stop answers ErrStoreStopped. It takes the lock itself.
func (s *Store) ApplyAnswer(entries []cloudhop.Revocation, complete bool) error {
	next := &answer{Complete: complete, Before: make(map[string]int64, len(entries))}
	for _, e := range entries {
		next.Before[e.CustomerID] = e.IssuedBeforeMS
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.applyLocked(next)
	s.view.mu.Lock()
	if err == nil {
		s.view.failed, s.view.storedThisRun, s.view.held = false, true, s.held.Answer
	} else {
		s.view.failed = true
	}
	s.view.mu.Unlock()
	return err
}

func (s *Store) applyLocked(next *answer) error {
	if s.stopped {
		return ErrStoreStopped
	}
	if err := s.load(); err != nil {
		return err
	}
	keys := s.held.Keys
	ended := false
	if next.Complete {
		for key, r := range s.held.Keys {
			if !r.Ended && next.covers(r.CustomerID, r.IssuedAtMS) {
				if !ended {
					keys, ended = maps.Clone(s.held.Keys), true
				}
				r.Ended = true
				keys[key] = r
			}
		}
	}
	// The same answer arrives once a minute; an unchanged one is already
	// durable, and is not written again.
	if held := s.held.Answer; !ended && held != nil && held.Complete == next.Complete && maps.Equal(held.Before, next.Before) {
		return nil
	}
	return s.write(contents{Grants: s.held.Grants, Keys: keys, Answer: next})
}

// Revoked reports whether a grant issued to customerID at issuedAtMS, on the
// backend's clock, is revoked under the latest answer the store holds,
// before or after a restart: always while it holds no answer, which it does
// until it is read, while it failed to take the latest answer, and while the
// held answer is not complete; otherwise when the held set covers the grant. It reads only
// the store's view, never its lock.
func (s *Store) Revoked(customerID string, issuedAtMS int64) bool {
	s.view.mu.Lock()
	defer s.view.mu.Unlock()
	if s.view.failed || s.view.held == nil || !s.view.held.Complete {
		return true
	}
	return s.view.held.covers(customerID, issuedAtMS)
}

// PairingRevoked is Revoked under lan-app-api/v1's pairing rule: from the
// gateway's start until an answer is stored in this run, every pairing reads
// revoked, whatever answer survived the restart.
func (s *Store) PairingRevoked(customerID string, issuedAtMS int64) bool {
	s.view.mu.Lock()
	stored := s.view.storedThisRun
	s.view.mu.Unlock()
	return !stored || s.Revoked(customerID, issuedAtMS)
}

// ReopenRevoked is step 7 of lan-app-api/v2 *Opening*, product_revocation:
// a redemption a complete set ended, or one the held answer revokes.
func (s *Store) ReopenRevoked(r Redemption) bool {
	return r.Ended || s.Revoked(r.CustomerID, r.IssuedAtMS)
}

// Stop refuses every later write and returns a channel closed once no write
// is outstanding: an admission holding the lock, and so any write it makes,
// finishes first. The state directory is released only after it closes.
func (s *Store) Stop() <-chan struct{} {
	idle := make(chan struct{})
	go func() {
		s.mu.Lock()
		s.stopped = true
		s.mu.Unlock()
		close(idle)
	}()
	return idle
}
