// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/operatorsocket"
)

// fakeGateway accepts connections at path, records each request line and
// answers each with the next of answers.
func fakeGateway(t *testing.T, path string, answers ...string) <-chan string {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	requests := make(chan string, len(answers))
	go func() {
		for _, answer := range answers {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			line, _ := bufio.NewReader(conn).ReadString('\n')
			requests <- line
			_, _ = conn.Write([]byte(answer + "\n"))
			_ = conn.Close()
		}
	}()
	return requests
}

// TestEachEvidenceCommandSendsTheContractsRequest holds what each command
// sends, byte for byte, to a server verified as this test's own account, and
// how it reports the answer: written as sent on one line, exit 0 on ok, 1 on
// a refusal, 2 on an answer that is not one.
func TestEachEvidenceCommandSendsTheContractsRequest(t *testing.T) {
	dir, err := os.MkdirTemp("", "oev")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	key := `{"device_id":"site-a-edge-01","anchor_epoch_id":"","artifact_type":"checkpoint","refusal_status":409,"reason":"conflict"}`
	keyFlags := []string{"--device-id", "site-a-edge-01", "--anchor-epoch-id", "", "--artifact-type", "checkpoint", "--refusal-status", "409", "--reason", "conflict"}
	afterFlags := []string{"--after-device-id", "site-a-edge-01", "--after-anchor-epoch-id", "", "--after-artifact-type", "checkpoint", "--after-refusal-status", "409", "--after-reason", "conflict"}
	digest := "sha256:" + strings.Repeat("a", 64)
	entry := `{"device_id":"site-a-edge-01","anchor_epoch_id":"","artifact_type":"checkpoint","refusal_status":409,"reason":"conflict","count":1,"first_refused_at_ms":1,"last_refused_at_ms":1,"first_digest":"` + digest + `","latest_digest":"` + digest + `","acknowledgement":null}`
	ackedEntry := strings.Replace(entry, `"acknowledgement":null`, `"acknowledgement":{"at_ms":2,"uid":0,"count":1}`, 1)
	other := strings.Replace(ackedEntry, "site-a-edge-01", "site-a-edge-02", 1)
	ok := `{"schema_version":1,"ok":true,"result":{"incidents":[],"next":null}}`
	members := `{"schema_version":1,"ok":true,"result":{"incident":` + entry + `,"members":["` + digest + `"],"next":null}}`
	acked := `{"schema_version":1,"ok":true,"result":{"incident":` + ackedEntry + `}}`
	refused := `{"schema_version":1,"ok":false,"error":{"code":"unknown_incident","detail":"x"}}`
	for _, tc := range []struct {
		name   string
		args   []string
		want   string
		answer string
		code   int
	}{
		{"first page", []string{"incidents"}, `{"operation":"incidents","after":null}`, ok, evidenceExitOK},
		{"next page", append([]string{"incidents"}, afterFlags...), `{"operation":"incidents","after":` + key + `}`, ok, evidenceExitOK},
		{"members", append(append([]string{"incident-members"}, keyFlags...), "--start", "128"), `{"operation":"incident_members","incident":` + key + `,"start":128}`, refused, evidenceExitRefused},
		{"members from 0", append([]string{"incident-members"}, keyFlags...), `{"operation":"incident_members","incident":` + key + `,"start":0}`, members, evidenceExitOK},
		{"acknowledge", append([]string{"acknowledge"}, keyFlags...), `{"operation":"acknowledge","incident":` + key + `}`, acked, evidenceExitOK},
		{"not an answer", []string{"incidents"}, `{"operation":"incidents","after":null}`, `{"schema_version":1}`, evidenceExitNoReply},
		{"result not an object", []string{"incidents"}, `{"operation":"incidents","after":null}`, `{"schema_version":1,"ok":true,"result":[]}`, evidenceExitNoReply},
		{"another schema", []string{"incidents"}, `{"operation":"incidents","after":null}`, `{"schema_version":2,"ok":true,"result":{}}`, evidenceExitNoReply},
		{"another member", []string{"incidents"}, `{"operation":"incidents","after":null}`, `{"schema_version":1,"ok":true,"result":{},"extra":1}`, evidenceExitNoReply},
		{"another incident acknowledged", append([]string{"acknowledge"}, keyFlags...), `{"operation":"acknowledge","incident":` + key + `}`, `{"schema_version":1,"ok":true,"result":{"incident":` + other + `}}`, evidenceExitNoReply},
		{"no incident acknowledged", append([]string{"acknowledge"}, keyFlags...), `{"operation":"acknowledge","incident":` + key + `}`, `{"schema_version":1,"ok":true,"result":{"incident":` + entry + `}}`, evidenceExitNoReply},
		{"duplicate ok", append([]string{"acknowledge"}, keyFlags...), `{"operation":"acknowledge","incident":` + key + `}`, `{"schema_version":1,"ok":false,"ok":true,"result":{"incident":` + ackedEntry + `}}`, evidenceExitNoReply},
		{"a code outside the list", append([]string{"acknowledge"}, keyFlags...), `{"operation":"acknowledge","incident":` + key + `}`, `{"schema_version":1,"ok":false,"error":{"code":"retry_later","detail":"x"}}`, evidenceExitNoReply},
		{"ok not a boolean", []string{"incidents"}, `{"operation":"incidents","after":null}`, `{"schema_version":1,"ok":"false","error":{"code":"stopping","detail":"x"}}`, evidenceExitNoReply},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, "s.sock")
			_ = os.Remove(path)
			requests := fakeGateway(t, path, tc.answer)
			var stdout, stderr bytes.Buffer
			args := append([]string{"evidence"}, append(tc.args, "--socket", path, "--gateway-user", strconv.Itoa(os.Getuid()))...)
			code := runCLI(args, &stdout, &stderr)
			if got := <-requests; got != tc.want+"\n" {
				t.Fatalf("sent %q\nwant %q", got, tc.want+"\n")
			}
			if code != tc.code || stdout.String() != tc.answer+"\n" {
				t.Fatalf("exit %d, stdout %q (stderr %q); want %d and the answer", code, stdout.String(), stderr.String(), tc.code)
			}
		})
	}
}

// TestAnEvidenceCommandSendsNothingToAnotherAccount holds the server check:
// a server whose account is not the one named receives nothing.
func TestAnEvidenceCommandSendsNothingToAnotherAccount(t *testing.T) {
	dir, err := os.MkdirTemp("", "oev")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	requests := fakeGateway(t, filepath.Join(dir, "s.sock"), `{"schema_version":1,"ok":true,"result":{}}`)
	var stdout, stderr bytes.Buffer
	if code := runCLI([]string{"evidence", "incidents", "--socket", filepath.Join(dir, "s.sock"), "--gateway-user", strconv.Itoa(os.Getuid() + 1)}, &stdout, &stderr); code != evidenceExitNoReply || stdout.Len() != 0 {
		t.Fatalf("exit %d, stdout %q", code, stdout.String())
	}
	if got := <-requests; got != "" {
		t.Fatalf("the unverified server received %q", got)
	}
}

// TestAnEvidenceCommandReachesTheGatewaysSocket drives the command against
// the gateway's own listener in a state directory: the answer for any caller
// but root is unauthenticated, exit 1.
func TestAnEvidenceCommandReachesTheGatewaysSocket(t *testing.T) {
	if os.Geteuid() == operatorsocket.RootUID {
		t.Skip("as root the request is admitted; the store answer is held by the corpus")
	}
	dir, err := os.MkdirTemp("", "oev")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	l, err := operatorsocket.Listen(filepath.Join(dir, operatorsocket.SocketName), &operatorsocket.Server{Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- l.Serve(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	var stdout, stderr bytes.Buffer
	code := runCLI([]string{"evidence", "incidents", "--state-directory", dir, "--gateway-user", strconv.Itoa(os.Getuid())}, &stdout, &stderr)
	if code != evidenceExitRefused || !strings.Contains(stdout.String(), `"code":"unauthenticated"`) {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
}
