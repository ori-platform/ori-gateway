// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/lanpair"
)

// failingBacking is a pairing store file that takes no write.
type failingBacking struct{}

func (failingBacking) Read() ([]byte, error) { return nil, nil }
func (failingBacking) Write([]byte) error    { return errors.New("io") }

// TestAStoppedPairingStoreIsNotLoggedAsAFailure: an answer the store cannot
// write is logged; one refused by the run's own stop is not (GW-6).
func TestAStoppedPairingStoreIsNotLoggedAsAFailure(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))

	applyLanAnswer(lanpair.NewStore(failingBacking{}), logger, nil, true)
	if !strings.Contains(logs.String(), "a site_binding answer was not stored") {
		t.Fatalf("an unwritable store was not logged: %q", logs.String())
	}

	logs.Reset()
	stopped := lanpair.NewStore(failingBacking{})
	<-stopped.Stop()
	applyLanAnswer(stopped, logger, nil, true)
	if logs.Len() != 0 {
		t.Fatalf("the run's own stop was logged as a failure: %q", logs.String())
	}
}
