// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanpair

import (
	"errors"
	"fmt"
	"testing"
)

// fileBacking is the store's file in memory.
type fileBacking struct {
	data     []byte
	readErr  error
	writeErr error
}

func (f *fileBacking) Read() ([]byte, error) { return f.data, f.readErr }
func (f *fileBacking) Write(data []byte) error {
	if f.writeErr != nil {
		return f.writeErr
	}
	f.data = append([]byte(nil), data...)
	return nil
}

func put(t *testing.T, s *Store, grantID string, r Record, nowMS int64) error {
	t.Helper()
	s.Lock()
	defer s.Unlock()
	return s.Put(grantID, r, nowMS)
}

func get(t *testing.T, s *Store, grantID string) (Record, error) {
	t.Helper()
	s.Lock()
	defer s.Unlock()
	return s.Get(grantID)
}

// TestTheStoreSurvivesARestart: a record written through the file is read by
// a new store over it.
func TestTheStoreSurvivesARestart(t *testing.T) {
	file := &fileBacking{}
	if err := put(t, NewStore(file), "grant-1", Record{WrongCodes: 3, ExpiresAtMS: 1000}, 0); err != nil {
		t.Fatal(err)
	}
	got, err := get(t, NewStore(file), "grant-1")
	if err != nil || got.WrongCodes != 3 || got.ExpiresAtMS != 1000 {
		t.Fatalf("after a restart: %+v %v", got, err)
	}
}

// TestRecordsAreDroppedOnlyADayPastExpiry: a record is kept until qualified
// time passes its expires_at_ms by RecordRetentionMS, and dropped at the next
// write after that.
func TestRecordsAreDroppedOnlyADayPastExpiry(t *testing.T) {
	s := NewStore(&fileBacking{})
	if err := put(t, s, "old", Record{Redeemed: true, ExpiresAtMS: 1000}, 0); err != nil {
		t.Fatal(err)
	}
	if err := put(t, s, "new", Record{ExpiresAtMS: 5000}, 1000+RecordRetentionMS); err != nil {
		t.Fatal(err)
	}
	if got, _ := get(t, s, "old"); !got.Redeemed {
		t.Fatal("dropped at its retention bound")
	}
	if err := put(t, s, "new", Record{ExpiresAtMS: 5000}, 1000+RecordRetentionMS+1); err != nil {
		t.Fatal(err)
	}
	if got, _ := get(t, s, "old"); got.Redeemed {
		t.Fatal("kept past its retention bound")
	}
}

// TestTheStoreIsBounded: at MaxPairingRecords a new grant is refused
// ErrStoreFull, and a held grant's record still changes.
func TestTheStoreIsBounded(t *testing.T) {
	s := NewStore(&fileBacking{})
	for i := range MaxPairingRecords {
		if err := put(t, s, fmt.Sprint("grant-", i), Record{ExpiresAtMS: 1000}, 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := put(t, s, "one-more", Record{ExpiresAtMS: 1000}, 0); !errors.Is(err, ErrStoreFull) {
		t.Fatalf("past the bound: %v", err)
	}
	if err := put(t, s, "grant-0", Record{WrongCodes: 1, ExpiresAtMS: 1000}, 0); err != nil {
		t.Fatalf("a held grant: %v", err)
	}
}

// TestAnUnavailableStoreChangesNothing: an unreadable or corrupt file, and a
// failed write, read as unavailable, and a failed write leaves memory as it
// was; a store read again after an unreadable file recovers.
func TestAnUnavailableStoreChangesNothing(t *testing.T) {
	file := &fileBacking{readErr: errors.New("io")}
	s := NewStore(file)
	if _, err := get(t, s, "g"); !errors.Is(err, ErrStoreUnavailable) {
		t.Fatalf("unreadable: %v", err)
	}
	file.readErr = nil
	if _, err := get(t, s, "g"); err != nil {
		t.Fatalf("read again: %v", err)
	}
	file.writeErr = errors.New("io")
	if err := put(t, s, "g", Record{WrongCodes: 1, ExpiresAtMS: 1000}, 0); !errors.Is(err, ErrStoreUnavailable) {
		t.Fatalf("failed write: %v", err)
	}
	if got, _ := get(t, s, "g"); got.WrongCodes != 0 {
		t.Fatal("a failed write changed memory")
	}
	grant := `"` + fmt.Sprintf("%064d", 0) + `"`
	key := `"sha256:` + fmt.Sprintf("%064d", 0) + `"`
	redemption := `{"customer_id":"c","role":"owner","issued_at_ms":1,"site_id":"s","gateway_id":"g","device_id":"d","gateway_spki_sha256":` + key + `}`
	for _, corrupt := range []string{
		`[]`, `{} {}`, `{"grants":{},"keys":{}} {}`,
		`{"grants":{"x":{}},"keys":{},"answer":null}`,
		`{"grants":{` + grant + `:{"wrong_codes":6,"expires_at_ms":1}},"keys":{},"answer":null}`,
		`{"grants":{"a":{"extra":1}},"keys":{},"answer":null}`,
		`{"grants":{},"answer":null}`,
		`{"grants":{},"keys":{"sha256:00":` + redemption + `},"answer":null}`,
		`{"grants":{},"keys":{` + key + `:{"customer_id":"","role":"owner","issued_at_ms":1,"site_id":"s","gateway_id":"g","device_id":"d","gateway_spki_sha256":` + key + `}},"answer":null}`,
		`{"grants":{},"keys":{` + key + `:{"customer_id":"c","role":"owner","issued_at_ms":0,"site_id":"s","gateway_id":"g","device_id":"d","gateway_spki_sha256":` + key + `}},"answer":null}`,
		`{"grants":{},"keys":{},"answer":{"revocations_complete":true}}`,
		`{"grants":{},"keys":{},"answer":{"revocations_complete":true,"revocations":{"":1}}}`,
		`{"grants":{},"keys":{},"answer":{"revocations_complete":true,"revocations":{"c":-1}}}`,
		`{"grants":{},"keys":{},"answer":{"revocations_complete":true,"revocations":{"c":1},"extra":1}}`,
		`{"grants":{},"keys":{},"answer":null,"extra":1}`,
	} {
		if _, err := get(t, NewStore(&fileBacking{data: []byte(corrupt)}), "g"); !errors.Is(err, ErrStoreUnavailable) {
			t.Errorf("corrupt %s: %v", corrupt, err)
		}
	}
	if _, err := get(t, NewStore(nil), "g"); !errors.Is(err, ErrStoreUnavailable) {
		t.Fatal("no backing")
	}
}

// TestStopRefusesLaterWrites: once stopped, a write is refused and the
// file is untouched.
func TestStopRefusesLaterWrites(t *testing.T) {
	file := &fileBacking{}
	s := NewStore(file)
	<-s.Stop()
	if err := put(t, s, "g", Record{ExpiresAtMS: 1000}, 0); !errors.Is(err, ErrStoreUnavailable) || file.data != nil {
		t.Fatalf("a write after Stop: %v %q", err, file.data)
	}
}
