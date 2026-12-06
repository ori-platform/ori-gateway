// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package operatorsocket

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// oneIncidentStore is a store holding one incident.
type oneIncidentStore struct{ acked atomic.Bool }

var testKey = Key{DeviceID: "site-a-edge-01", AnchorEpochID: "", ArtifactType: "checkpoint", RefusalStatus: 409, Reason: "conflict"}

func (s *oneIncidentStore) entry() Entry {
	e := Entry{Key: testKey, Count: 1, FirstRefusedAtMS: 1, LastRefusedAtMS: 1,
		FirstDigest: "sha256:" + strings.Repeat("a", 64), LatestDigest: "sha256:" + strings.Repeat("a", 64)}
	if s.acked.Load() {
		e.Acknowledgement = &Acknowledgement{AtMS: 2, UID: 0, Count: 1}
	}
	return e
}
func (s *oneIncidentStore) Readable() bool { return true }
func (s *oneIncidentStore) Incidents(*Key, int) ([]Entry, bool, error) {
	return []Entry{s.entry()}, false, nil
}
func (s *oneIncidentStore) IncidentMembers(Key, int, int) (Entry, []string, bool, error) {
	return s.entry(), []string{s.entry().FirstDigest}, false, nil
}
func (s *oneIncidentStore) Acknowledge(Key, uint32, int64) (Entry, error) {
	s.acked.Store(true)
	return s.entry(), nil
}

// shortDir is a directory whose socket path fits a socket address.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "osk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func serveAt(t *testing.T, path string, server *Server) *Listener {
	t.Helper()
	l, err := Listen(path, server)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- l.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return l
}

func code(t *testing.T, answer []byte) string {
	t.Helper()
	var a struct {
		OK    bool `json:"ok"`
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(answer, &a); err != nil {
		t.Fatalf("answer %q: %v", answer, err)
	}
	if a.OK {
		return "ok"
	}
	return a.Error.Code
}

const listRequest = `{"operation":"incidents","after":null}`

// TestTheSocketAdmitsByPeerCredentials connects through the real socket as
// the test's own user: root is answered, any other user is refused
// unauthenticated, from the credentials the kernel reports.
func TestTheSocketAdmitsByPeerCredentials(t *testing.T) {
	path := filepath.Join(shortDir(t), SocketName)
	serveAt(t, path, &Server{Store: &oneIncidentStore{}, Now: time.Now})
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode %v, %v; want 0600", info.Mode().Perm(), err)
	}
	answer, err := Request(context.Background(), path, uint32(os.Getuid()), []byte(listRequest))
	if err != nil {
		t.Fatal(err)
	}
	want := CodeUnauthenticated
	if os.Geteuid() == RootUID {
		want = "ok"
	}
	if got := code(t, answer); got != want {
		t.Fatalf("answer %s, want %s", got, want)
	}
}

// TestTheClientRefusesAServerItCannotVerify holds the client's check of the
// server: behind a socket path that looks legitimate, a server whose user ID
// is not the one the client was told is sent nothing.
func TestTheClientRefusesAServerItCannotVerify(t *testing.T) {
	path := filepath.Join(shortDir(t), SocketName)
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	received := make(chan int, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			received <- -1
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 64)
		n, _ := conn.Read(buf)
		received <- n
	}()
	_, err = Request(context.Background(), path, uint32(os.Getuid())+1, []byte(listRequest))
	if !errors.Is(err, ErrUnverified) {
		t.Fatalf("a server under another user = %v, want ErrUnverified", err)
	}
	if n := <-received; n != 0 {
		t.Fatalf("the unverified server received %d bytes", n)
	}
}

// TestTheSocketPathRules holds what is at the path before the bind: a stale
// socket is replaced; a symbolic link, a regular file, or a path too long for
// a socket address binds nothing and is left in place.
func TestTheSocketPathRules(t *testing.T) {
	dir := shortDir(t)
	server := &Server{Store: &oneIncidentStore{}, Now: time.Now}

	stale := filepath.Join(dir, "stale.sock")
	old, err := net.Listen("unix", stale)
	if err != nil {
		t.Fatal(err)
	}
	old.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = old.Close()
	serveAt(t, stale, server)
	if _, err := Request(context.Background(), stale, uint32(os.Getuid()), []byte(listRequest)); err != nil {
		t.Fatalf("the rebound socket: %v", err)
	}

	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.sock")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{link, target} {
		if _, err := Listen(path, server); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Listen over %s = %v, want ErrUnavailable", filepath.Base(path), err)
		}
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link was not left in place: %v", err)
	}
	if raw, err := os.ReadFile(target); err != nil || string(raw) != "x" {
		t.Fatalf("the file was not left in place: %q %v", raw, err)
	}
	long := filepath.Join(dir, strings.Repeat("d", MaxSocketPathBytes))
	if _, err := Listen(long, server); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a path over %d bytes = %v, want ErrUnavailable", MaxSocketPathBytes, err)
	}
}

// TestTheSocketJoinsItsConnectionsOnClose holds the stop: Close returns only
// once every connection already accepted has been answered, the answer to a
// request checked after the decision is a refusal (stopping for root, whose
// requests reach that check; unauthenticated, which precedes it, for any
// other user), and nothing is accepted after.
func TestTheSocketJoinsItsConnectionsOnClose(t *testing.T) {
	path := filepath.Join(shortDir(t), SocketName)
	var stopping atomic.Bool
	l, err := Listen(path, &Server{Store: &oneIncidentStore{}, Now: time.Now, Stopping: stopping.Load})
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- l.Serve(context.Background()) }()
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	half := len(listRequest) / 2
	if _, err := conn.Write([]byte(listRequest[:half])); err != nil {
		t.Fatal(err)
	}
	// The connection is accepted once part of its request has been read; a
	// second, complete request on another connection proves the accept loop
	// has passed it.
	if _, err := Request(context.Background(), path, uint32(os.Getuid()), []byte(listRequest)); err != nil {
		t.Fatal(err)
	}
	stopping.Store(true)
	closed := make(chan struct{})
	go func() { _ = l.Close(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("Close returned while a connection was being answered")
	case <-time.After(200 * time.Millisecond):
	}
	if _, err := conn.Write([]byte(listRequest[half:] + "\n")); err != nil {
		t.Fatal(err)
	}
	answer, terminated := readAnswer(conn)
	want := CodeUnauthenticated
	if os.Geteuid() == RootUID {
		want = CodeStopping
	}
	if !terminated || code(t, answer) != want {
		t.Fatalf("the answer after the decision = %q, want %s", answer, want)
	}
	<-closed
	if err := <-served; err != nil {
		t.Fatal(err)
	}
	if _, err := Request(context.Background(), path, uint32(os.Getuid()), []byte(listRequest)); err == nil {
		t.Fatal("a closed socket answered")
	}
}
