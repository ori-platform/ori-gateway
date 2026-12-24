// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package operatorsocket

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
)

// The release's deadlines for reading a request and writing an answer.
const (
	ReadDeadline  = 5 * time.Second
	WriteDeadline = 5 * time.Second
)

// Listener serves the operator socket on one path.
type Listener struct {
	ln     *net.UnixListener
	server *Server
	conns  sync.WaitGroup
	once   sync.Once
}

// Listen binds the socket at path for server. A path longer than a Linux
// socket address holds, or any file at the path but a socket, a symbolic link
// included, is left in place and binds nothing: ErrUnavailable. A socket left
// at the path is stale, since the caller holds the state directory's lock, and
// is removed. The socket is created granting no access to group or other users:
// Linux gives the file the mode its descriptor holds at bind, less the umask.
func Listen(path string, server *Server) (*Listener, error) {
	if len(path) > MaxSocketPathBytes {
		return nil, fmt.Errorf("%w: the socket path exceeds %d bytes", ErrUnavailable, MaxSocketPathBytes)
	}
	switch info, err := os.Lstat(path); {
	case err == nil && info.Mode().Type() == fs.ModeSocket:
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("%w: remove the stale socket: %w", ErrUnavailable, err)
		}
	case err == nil:
		return nil, fmt.Errorf("%w: a file that is not a socket is at the path", ErrUnavailable)
	case !errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("%w: inspect the socket path: %w", ErrUnavailable, err)
	}
	config := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var modeErr error
		if err := raw.Control(func(fd uintptr) { modeErr = syscall.Fchmod(int(fd), 0o600) }); err != nil {
			return err
		}
		return modeErr
	}}
	ln, err := config.Listen(context.Background(), "unix", path)
	if err != nil {
		return nil, fmt.Errorf("%w: bind: %w", ErrUnavailable, err)
	}
	unix := ln.(*net.UnixListener)
	unix.SetUnlinkOnClose(true)
	return &Listener{ln: unix, server: server}, nil
}

// Serve accepts connections until ctx ends or the listener is closed,
// answering each in its own goroutine. However it leaves, it closes the
// socket and returns only once every connection it accepted has been
// answered or has passed its deadlines, so an acknowledgement that began
// completes or fails before Serve returns. It returns nil once closed, or the
// accept error that ended it.
func (l *Listener) Serve(ctx context.Context) error {
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	defer stop()
	err := l.accept()
	_ = l.Close()
	l.conns.Wait()
	return err
}

func (l *Listener) accept() error {
	for {
		conn, err := l.ln.AcceptUnix()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return fmt.Errorf("operator socket: accept: %w", err)
		}
		l.conns.Go(func() { l.serve(conn) })
	}
}

// Close stops accepting connections and removes the socket; Serve then joins
// the connections it accepted.
func (l *Listener) Close() error {
	var err error
	l.once.Do(func() { err = l.ln.Close() })
	return err
}

func (l *Listener) serve(conn *net.UnixConn) {
	defer conn.Close()
	peer := peerOf(conn)
	_ = conn.SetReadDeadline(time.Now().Add(ReadDeadline))
	request, terminated := ReadRequest(conn)
	answer := l.server.Answer(request, terminated, peer)
	_ = conn.SetWriteDeadline(time.Now().Add(WriteDeadline))
	_, _ = conn.Write(append(answer, '\n'))
}

// peerOf reads the peer's credentials with SO_PEERCRED.
func peerOf(conn *net.UnixConn) Peer {
	uid, err := peerUID(conn)
	if err != nil {
		return Peer{}
	}
	return Peer{Known: true, UID: uid}
}

func peerUID(conn *net.UnixConn) (uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, credErr
	}
	return cred.Uid, nil
}

// Request sends one request to the socket at path and returns the answer,
// without its LF, once it has verified the server: its effective user ID, read
// with SO_PEERCRED, must be serverUID, which the caller knows from a source
// independent of the socket (ResolveUID). A server it cannot verify is sent
// nothing: ErrUnverified.
func Request(ctx context.Context, path string, serverUID uint32, request []byte) ([]byte, error) {
	var dialer net.Dialer
	c, err := dialer.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	conn := c.(*net.UnixConn)
	defer conn.Close()
	uid, err := peerUID(conn)
	if err != nil {
		return nil, fmt.Errorf("%w: read the server's credentials: %w", ErrUnverified, err)
	}
	if uid != serverUID {
		return nil, fmt.Errorf("%w: the server runs as uid %d, not %d", ErrUnverified, uid, serverUID)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := conn.Write(append(append([]byte{}, request...), '\n')); err != nil {
		return nil, err
	}
	answer, terminated := readAnswer(conn)
	if !terminated {
		return nil, fmt.Errorf("operator socket: the answer was cut short")
	}
	return answer, nil
}

// readAnswer reads an answer as a request is read: the bytes before its LF.
func readAnswer(r io.Reader) ([]byte, bool) { return ReadRequest(r) }
