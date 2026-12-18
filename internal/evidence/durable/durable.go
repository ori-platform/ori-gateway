// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package durable holds the filesystem durability primitives the evidence
// packages share.
package durable

import (
	"fmt"
	"os"
)

// SyncDirectory flushes a directory's entries, so a file created, renamed or
// removed in it survives a crash.
func SyncDirectory(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// Labels name each step of WriteFile for the error it returns: a failed step
// returns its label, a colon and the cause (wrapped, so errors.Is and As see
// the cause). An empty label returns the cause unchanged.
type Labels struct {
	Stage, Protect, Write, Sync, Close, Commit, SyncDirectory string
}

// Hooks replace parts of WriteFile's sequence; a nil member keeps the default.
type Hooks struct {
	// BeforeCommit runs after the staged file is closed and before the rename;
	// its error is returned unchanged and the staged file is removed.
	BeforeCommit func() error
	// Rename replaces os.Rename.
	Rename func(oldpath, newpath string) error
	// SyncDirectory replaces SyncDirectory.
	SyncDirectory func(dir string) error
}

func label(l string, err error) error {
	if l == "" {
		return err
	}
	return fmt.Errorf("%s: %w", l, err)
}

// WriteFile writes body to dest through a staged file in dir, named by
// os.CreateTemp from pattern, so an interrupted write leaves the old file or
// the new one, never part of one. It stages the file with mode 0600, writes,
// syncs and closes it, renames it onto dest and syncs dir, so the rename is
// durable before it returns. A failure before the rename removes the staged
// file; one after it (the directory sync) leaves dest in place.
func WriteFile(dir, pattern, dest string, body []byte, l Labels, h Hooks) error {
	tmp, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return label(l.Stage, err)
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		_ = tmp.Close()
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return label(l.Protect, err)
	}
	if _, err := tmp.Write(body); err != nil {
		return label(l.Write, err)
	}
	if err := tmp.Sync(); err != nil {
		return label(l.Sync, err)
	}
	if err := tmp.Close(); err != nil {
		return label(l.Close, err)
	}
	if h.BeforeCommit != nil {
		if err := h.BeforeCommit(); err != nil {
			return err
		}
	}
	rename, syncDirectory := os.Rename, SyncDirectory
	if h.Rename != nil {
		rename = h.Rename
	}
	if h.SyncDirectory != nil {
		syncDirectory = h.SyncDirectory
	}
	if err := rename(tmpName, dest); err != nil {
		return label(l.Commit, err)
	}
	committed = true
	if err := syncDirectory(dir); err != nil {
		return label(l.SyncDirectory, err)
	}
	return nil
}
