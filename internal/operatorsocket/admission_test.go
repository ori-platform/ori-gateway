// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package operatorsocket

import (
	"strings"
	"testing"
	"time"
)

// admissionStore records whether each store call ran while its request was
// admitted.
type admissionStore struct {
	admitted *int
	calls    []int
}

func (s *admissionStore) Readable() bool { s.calls = append(s.calls, *s.admitted); return true }
func (s *admissionStore) Incidents(*Key, int) ([]Entry, bool, error) {
	s.calls = append(s.calls, *s.admitted)
	return nil, false, nil
}
func (s *admissionStore) IncidentMembers(Key, int, int) (Entry, []string, bool, error) {
	s.calls = append(s.calls, *s.admitted)
	return Entry{}, nil, false, ErrUnknownIncident
}
func (s *admissionStore) Acknowledge(Key, uint32, int64) (Entry, error) {
	s.calls = append(s.calls, *s.admitted)
	return Entry{}, ErrUnknownIncident
}

// TestEveryStoreCallRunsInsideItsAdmission holds the stop's join: each store
// call a request makes, an acknowledgement's included, runs while the
// request is admitted, the admission is released once the answer is built,
// and a request the gateway no longer admits reaches no store call and is
// refused stopping.
func TestEveryStoreCallRunsInsideItsAdmission(t *testing.T) {
	admitted, open := 0, true
	store := &admissionStore{admitted: &admitted}
	server := &Server{Store: store, Now: time.Now, Admit: func() (func(), bool) {
		if !open {
			return nil, false
		}
		admitted++
		return func() { admitted-- }, true
	}}
	key := `{"device_id":"site-a-edge-01","anchor_epoch_id":"","artifact_type":"checkpoint","refusal_status":409,"reason":"conflict"}`
	requests := []string{
		`{"operation":"incidents","after":null}`,
		`{"operation":"incident_members","incident":` + key + `,"start":0}`,
		`{"operation":"acknowledge","incident":` + key + `}`,
	}
	root := Peer{Known: true, UID: RootUID}
	for _, request := range requests {
		store.calls = nil
		server.Answer([]byte(request), true, root)
		if len(store.calls) == 0 {
			t.Fatalf("%s reached no store call", request)
		}
		for _, n := range store.calls {
			if n != 1 {
				t.Fatalf("%s: a store call ran with %d admissions held, want 1", request, n)
			}
		}
		if admitted != 0 {
			t.Fatalf("%s: the admission was not released", request)
		}
	}
	open = false
	store.calls = nil
	if answer := string(server.Answer([]byte(requests[2]), true, root)); !strings.Contains(answer, `"code":"stopping"`) || len(store.calls) != 0 {
		t.Fatalf("after the decision: %s, %d store calls", answer, len(store.calls))
	}
}
