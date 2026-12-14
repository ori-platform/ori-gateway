// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanpair

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
)

// The pairing store's rules (lan-app-api/v1 *Trusted time and pairing
// admission*).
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
)

// ErrStoreUnavailable is a pairing store that cannot be read or durably
// written. Pairing then refuses; it never succeeds optimistically.
var ErrStoreUnavailable = errors.New("lanpair: pairing store unavailable")

// ErrStoreFull is a new grant's record refused at MaxPairingRecords.
var ErrStoreFull = errors.New("lanpair: pairing store full")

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

// Store holds the pairing records, keyed by the SHA-256 of their grant_id,
// and writes each change through Backing before it is applied in memory. It
// is read once, at first use; one that could not be read is read again at the
// next use. Callers serialise a read-decide-write sequence with Lock.
type Store struct {
	backing Backing
	mu      sync.Mutex
	loaded  bool
	stopped bool
	records map[string]Record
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
	records := map[string]Record{}
	if raw != nil {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&records) != nil || decoder.More() {
			return ErrStoreUnavailable
		}
		for key, record := range records {
			if len(key) != 2*sha256.Size || record.WrongCodes < 0 || record.WrongCodes > MaxCodeAttempts || record.ExpiresAtMS <= 0 {
				return ErrStoreUnavailable
			}
		}
	}
	s.records, s.loaded = records, true
	return nil
}

// Get returns grantID's record; a grant with none reads as the zero record.
// The caller holds the lock.
func (s *Store) Get(grantID string) (Record, error) {
	if err := s.load(); err != nil {
		return Record{}, err
	}
	return s.records[grantKey(grantID)], nil
}

// Put durably writes grantID's record, first dropping each record whose
// expires_at_ms plus RecordRetentionMS qualified time nowMS has passed. It
// changes nothing in memory unless the write succeeds. The caller holds the
// lock.
func (s *Store) Put(grantID string, record Record, nowMS int64) error {
	if s.stopped {
		return ErrStoreUnavailable
	}
	if err := s.load(); err != nil {
		return err
	}
	next := make(map[string]Record, len(s.records)+1)
	for key, held := range s.records {
		if nowMS <= held.ExpiresAtMS+RecordRetentionMS {
			next[key] = held
		}
	}
	key := grantKey(grantID)
	if _, held := next[key]; !held && len(next) >= MaxPairingRecords {
		return ErrStoreFull
	}
	next[key] = record
	raw, err := json.Marshal(next) // map keys sorted: one set, one text
	if err != nil {
		return ErrStoreUnavailable
	}
	if err := s.backing.Write(raw); err != nil {
		return ErrStoreUnavailable
	}
	s.records = next
	return nil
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
