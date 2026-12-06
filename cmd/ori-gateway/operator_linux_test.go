// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/operatorsocket"
)

type emptyOperatorStore struct{}

func (emptyOperatorStore) Readable() bool { return true }
func (emptyOperatorStore) Incidents(*operatorsocket.Key, int) ([]operatorsocket.Entry, bool, error) {
	return nil, false, nil
}
func (emptyOperatorStore) IncidentMembers(operatorsocket.Key, int, int) (operatorsocket.Entry, []string, bool, error) {
	return operatorsocket.Entry{}, nil, false, operatorsocket.ErrUnknownIncident
}
func (emptyOperatorStore) Acknowledge(operatorsocket.Key, uint32, int64) (operatorsocket.Entry, error) {
	return operatorsocket.Entry{}, operatorsocket.ErrUnknownIncident
}

// TestTheOperatorCommandWritesTheGatewaysAnswer drives the command against a
// served socket: verified under the account it is told, it writes the answer
// as sent, one line, and exits 0 on ok and 1 on a refusal (unauthenticated
// for any caller but root); told another account, it sends nothing.
func TestTheOperatorCommandWritesTheGatewaysAnswer(t *testing.T) {
	dir, err := os.MkdirTemp("", "oop")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	l, err := operatorsocket.Listen(filepath.Join(dir, operatorsocket.SocketName),
		&operatorsocket.Server{Store: emptyOperatorStore{}, Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- l.Serve(ctx) }()
	t.Cleanup(func() { cancel(); <-done })

	request := `{"operation":"incidents","after":null}` + "\n"
	self := strconv.Itoa(os.Getuid())
	var stdout, stderr bytes.Buffer
	code := runOperator([]string{"-state-directory", dir, "-gateway-user", self}, strings.NewReader(request), &stdout, &stderr)
	want, wantCode := `"code":"unauthenticated"`, operatorExitRefused
	if os.Geteuid() == operatorsocket.RootUID {
		want, wantCode = `"ok":true`, operatorExitOK
	}
	if code != wantCode || !strings.Contains(stdout.String(), want) || strings.Count(stdout.String(), "\n") != 1 {
		t.Fatalf("operator = %d, stdout %q, stderr %q; want %d and %s", code, stdout.String(), stderr.String(), wantCode, want)
	}

	stdout.Reset()
	if code := runOperator([]string{"-state-directory", dir, "-gateway-user", strconv.Itoa(os.Getuid() + 1)},
		strings.NewReader(request), &stdout, &stderr); code != operatorExitNoReply || stdout.Len() != 0 {
		t.Fatalf("another account = %d, stdout %q; want %d and nothing", code, stdout.String(), operatorExitNoReply)
	}
}
