// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanpair

import (
	"errors"
	"fmt"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/cloudhop"
)

// countingBacking is a fileBacking that counts its writes.
type countingBacking struct {
	fileBacking
	writes int
}

func (c *countingBacking) Write(data []byte) error {
	c.writes++
	return c.fileBacking.Write(data)
}

const keyA = "sha256:0b73df8b73250db92d416929408849b8afbc8140687134662419402dbed06454"

func redemptionOf(customerID string, issuedAtMS int64) Redemption {
	return Redemption{
		CustomerID: customerID, Role: "owner", IssuedAtMS: issuedAtMS,
		SiteID: "site-a", GatewayID: "gateway-a", DeviceID: "edge-01",
		GatewaySPKISHA256: "sha256:40e6a46fb99314442422bc74820d255982917dd02fd8c1a1674d05b0b68f8ba7",
	}
}

func redeem(t *testing.T, s *Store, grantID, key string, r Redemption) error {
	t.Helper()
	s.Lock()
	defer s.Unlock()
	return s.Redeem(grantID, Record{Redeemed: true, ExpiresAtMS: 1000}, key, r, 0)
}

func redemption(t *testing.T, s *Store, key string) (Redemption, bool) {
	t.Helper()
	s.Lock()
	defer s.Unlock()
	r, ok, err := s.Redemption(key)
	if err != nil {
		t.Fatal(err)
	}
	return r, ok
}

func cutoff(customerID string, beforeMS int64) []cloudhop.Revocation {
	return []cloudhop.Revocation{{CustomerID: customerID, IssuedBeforeMS: beforeMS}}
}

// TestRevokedReadsTheHeldAnswer: no complete answer revokes every grant; a
// complete one revokes only a customer's grants issued before its cutoff;
// each answer replaces the set.
func TestRevokedReadsTheHeldAnswer(t *testing.T) {
	s := NewStore(&fileBacking{})
	if !s.Revoked("customer-a", 1) || !s.PairingRevoked("customer-a", 1) {
		t.Fatal("revoked nothing before any answer")
	}
	if err := s.ApplyAnswer(nil, true); err != nil {
		t.Fatal(err)
	}
	if s.Revoked("customer-a", 1) || s.PairingRevoked("customer-a", 1) {
		t.Fatal("an empty complete set revoked a grant")
	}
	if err := s.ApplyAnswer(cutoff("customer-a", 1000), true); err != nil {
		t.Fatal(err)
	}
	for issued, want := range map[int64]bool{999: true, 1000: false, 1001: false} {
		if got := s.Revoked("customer-a", issued); got != want {
			t.Errorf("issued at %d: revoked %t", issued, got)
		}
	}
	if s.Revoked("customer-b", 1) {
		t.Error("another customer's grant revoked")
	}
	if err := s.ApplyAnswer(cutoff("customer-a", 1000), false); err != nil {
		t.Fatal(err)
	}
	if !s.Revoked("customer-b", 1) {
		t.Error("an incomplete set did not revoke every grant")
	}
	if err := s.ApplyAnswer(nil, true); err != nil {
		t.Fatal(err)
	}
	if s.Revoked("customer-a", 999) {
		t.Error("an answer did not replace the set")
	}
}

// TestTheAnswerAndRedemptionsSurviveARestart: after a restart the held
// answer and each key's redemption are read back, and judge a reopening; a
// pairing still reads revoked until an answer is stored in the new run.
func TestTheAnswerAndRedemptionsSurviveARestart(t *testing.T) {
	file := &fileBacking{}
	before := NewStore(file)
	if err := before.ApplyAnswer(cutoff("customer-b", 5000), true); err != nil {
		t.Fatal(err)
	}
	if err := redeem(t, before, "grant-1", keyA, redemptionOf("customer-a", 100)); err != nil {
		t.Fatal(err)
	}

	after := NewStore(file)
	got, ok := redemption(t, after, keyA)
	if !ok || got != redemptionOf("customer-a", 100) {
		t.Fatalf("redemption after a restart: %+v %t", got, ok)
	}
	if after.ReopenRevoked(got) {
		t.Fatal("a held complete answer that does not cover the key revoked its reopening")
	}
	if !after.Revoked("customer-b", 4999) {
		t.Fatal("the held set was not read back")
	}
	if !after.PairingRevoked("customer-a", 100) {
		t.Fatal("a pairing was admitted before an answer was stored in this run")
	}
	if err := after.ApplyAnswer(cutoff("customer-b", 5000), true); err != nil {
		t.Fatal(err)
	}
	if after.PairingRevoked("customer-a", 100) {
		t.Fatal("a pairing stayed revoked after a complete answer in this run")
	}

	incomplete := NewStore(&fileBacking{})
	if err := incomplete.ApplyAnswer(nil, false); err != nil {
		t.Fatal(err)
	}
	if err := redeem(t, incomplete, "grant-1", keyA, redemptionOf("customer-a", 100)); err != nil {
		t.Fatal(err)
	}
	r, _ := redemption(t, incomplete, keyA)
	if !incomplete.ReopenRevoked(r) {
		t.Fatal("an incomplete held answer admitted a reopening")
	}
	never := NewStore(&fileBacking{})
	if err := redeem(t, never, "grant-1", keyA, redemptionOf("customer-a", 100)); err != nil {
		t.Fatal(err)
	}
	if r, _ := redemption(t, never, keyA); !never.ReopenRevoked(r) {
		t.Fatal("a reopening was admitted with no answer ever held")
	}
}

// TestACoveredRedemptionStaysEnded: a complete set covering a redemption
// ends it durably; a later answer without the entry, and a restart, restore
// nothing; a new pairing of the key replaces it.
func TestACoveredRedemptionStaysEnded(t *testing.T) {
	file := &fileBacking{}
	s := NewStore(file)
	if err := redeem(t, s, "grant-1", keyA, redemptionOf("customer-a", 100)); err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyAnswer(cutoff("customer-a", 101), true); err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyAnswer(nil, true); err != nil {
		t.Fatal(err)
	}
	r, _ := redemption(t, s, keyA)
	if !r.Ended || !s.ReopenRevoked(r) {
		t.Fatalf("a later answer restored a covered redemption: %+v", r)
	}
	restarted := NewStore(file)
	if r, _ := redemption(t, restarted, keyA); !r.Ended {
		t.Fatal("a restart restored a covered redemption")
	}
	if err := redeem(t, restarted, "grant-2", keyA, redemptionOf("customer-a", 200)); err != nil {
		t.Fatal(err)
	}
	if err := restarted.ApplyAnswer(nil, true); err != nil {
		t.Fatal(err)
	}
	r, _ = redemption(t, restarted, keyA)
	if r.Ended || r.IssuedAtMS != 200 || restarted.ReopenRevoked(r) {
		t.Fatalf("a new pairing did not replace the ended redemption: %+v", r)
	}

	// An incomplete answer ends nothing: it revokes every reopening while
	// held, and the redemption reopens again under a complete answer.
	s2 := NewStore(&fileBacking{})
	if err := redeem(t, s2, "grant-1", keyA, redemptionOf("customer-a", 100)); err != nil {
		t.Fatal(err)
	}
	if err := s2.ApplyAnswer(cutoff("customer-a", 101), false); err != nil {
		t.Fatal(err)
	}
	if r, _ := redemption(t, s2, keyA); r.Ended {
		t.Fatal("an incomplete answer ended a redemption")
	}
}

// TestAnAnswerThatCannotBeWrittenRevokesEverything: an answer the store
// cannot write is not applied, every grant then reads revoked, and the next
// written answer applies.
func TestAnAnswerThatCannotBeWrittenRevokesEverything(t *testing.T) {
	file := &fileBacking{}
	s := NewStore(file)
	if err := s.ApplyAnswer(nil, true); err != nil {
		t.Fatal(err)
	}
	file.writeErr = errors.New("io")
	if err := s.ApplyAnswer(cutoff("customer-a", 1000), true); !errors.Is(err, ErrStoreUnavailable) {
		t.Fatalf("failed write: %v", err)
	}
	if !s.Revoked("customer-b", 1) || !s.PairingRevoked("customer-b", 1) {
		t.Fatal("a grant read unrevoked after an answer failed to be written")
	}
	// The disk still holds the earlier answer, the empty complete set.
	reread := NewStore(&fileBacking{data: file.data})
	reread.Lock()
	if _, _, err := reread.Redemption(keyA); err != nil {
		reread.Unlock()
		t.Fatal(err)
	}
	reread.Unlock()
	if reread.Revoked("customer-a", 999) {
		t.Fatal("a failed write replaced the answer on disk")
	}
	file.writeErr = nil
	if err := s.ApplyAnswer(cutoff("customer-a", 1000), true); err != nil {
		t.Fatal(err)
	}
	if s.Revoked("customer-b", 1) {
		t.Fatal("a written answer did not clear the failure")
	}

	stopped := NewStore(&fileBacking{})
	<-stopped.Stop()
	if err := stopped.ApplyAnswer(nil, true); !errors.Is(err, ErrStoreStopped) || !stopped.Revoked("c", 1) {
		t.Fatalf("an answer after Stop: %v", err)
	}
}

// TestAnUnchangedAnswerIsNotRewritten: the answer sent once a minute is
// written only when it changes.
func TestAnUnchangedAnswerIsNotRewritten(t *testing.T) {
	file := &countingBacking{}
	s := NewStore(file)
	for range 3 {
		if err := s.ApplyAnswer(cutoff("customer-a", 1000), true); err != nil {
			t.Fatal(err)
		}
	}
	if file.writes != 1 {
		t.Fatalf("%d writes for one answer", file.writes)
	}
	if err := s.ApplyAnswer(cutoff("customer-a", 1000), false); err != nil || file.writes != 2 {
		t.Fatalf("a changed answer: %v, %d writes", err, file.writes)
	}
}

// TestRedemptionsAreBounded: past MaxRedemptions a new key is refused full,
// ended redemptions included, since none is ever dropped; a held key is
// always replaced; a refused redemption writes nothing.
func TestRedemptionsAreBounded(t *testing.T) {
	file := &fileBacking{}
	s := NewStore(file)
	keyN := func(i int) string { return fmt.Sprintf("sha256:%064x", i) }
	s.Lock()
	for i := range MaxRedemptions {
		if err := s.Redeem(fmt.Sprintf("grant-%d", i), Record{Redeemed: true, ExpiresAtMS: 1}, keyN(i), redemptionOf("customer-a", 100), 0); err != nil {
			s.Unlock()
			t.Fatal(err)
		}
		// Grant records are dropped a day past expiry, so they do not
		// reach their own bound here.
		s.held.Grants = map[string]Record{}
	}
	s.Unlock()
	if err := s.ApplyAnswer(cutoff("customer-a", 101), true); err != nil {
		t.Fatal(err)
	}
	written := string(file.data)
	if err := redeem(t, s, "grant-new", keyN(MaxRedemptions), redemptionOf("customer-b", 100)); !errors.Is(err, ErrStoreFull) {
		t.Fatalf("a new key past the bound: %v", err)
	}
	if string(file.data) != written {
		t.Fatal("a refused redemption wrote the store")
	}
	if r, ok := redemption(t, s, keyN(1)); !ok || !r.Ended {
		t.Fatal("an ended redemption was dropped")
	}
	if err := redeem(t, s, "grant-again", keyN(0), redemptionOf("customer-b", 300)); err != nil {
		t.Fatalf("a held key past the bound: %v", err)
	}
	if r, _ := redemption(t, s, keyN(0)); r.Ended || r.IssuedAtMS != 300 {
		t.Fatalf("a held key's new pairing: %+v", r)
	}
}

// TestARedemptionCommitsWithItsGrant: the grant's record and the key's
// redemption are one write, and a failed write leaves both as they were.
func TestARedemptionCommitsWithItsGrant(t *testing.T) {
	file := &fileBacking{}
	s := NewStore(file)
	file.writeErr = errors.New("io")
	if err := redeem(t, s, "grant-1", keyA, redemptionOf("customer-a", 100)); !errors.Is(err, ErrStoreUnavailable) {
		t.Fatalf("failed write: %v", err)
	}
	if _, ok := redemption(t, s, keyA); ok {
		t.Fatal("a failed write held the redemption")
	}
	if got, _ := get(t, s, "grant-1"); got.Redeemed {
		t.Fatal("a failed write held the grant's redemption")
	}
	file.writeErr = nil
	if err := redeem(t, s, "grant-1", keyA, redemptionOf("customer-a", 100)); err != nil {
		t.Fatal(err)
	}
	restarted := NewStore(file)
	if got, _ := get(t, restarted, "grant-1"); !got.Redeemed {
		t.Fatal("the grant's redemption was not written")
	}
	if _, ok := redemption(t, restarted, keyA); !ok {
		t.Fatal("the key's redemption was not written with it")
	}
}
