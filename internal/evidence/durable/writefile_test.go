// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package durable

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func entries(t *testing.T, dir string) []string {
	t.Helper()
	list, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range list {
		names = append(names, e.Name())
	}
	return names
}

func TestWriteFileCommitsPrivatelyAndSyncsDirectory(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "state")
	var synced string
	err := WriteFile(dir, "state.*", dest, []byte("body\n"), Labels{}, Hooks{SyncDirectory: func(d string) error { synced = d; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dest); string(got) != "body\n" {
		t.Fatalf("content %q", got)
	}
	if info, _ := os.Stat(dest); info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode())
	}
	if synced != dir {
		t.Fatalf("synced %q", synced)
	}
	if names := entries(t, dir); len(names) != 1 {
		t.Fatalf("leftovers %v", names)
	}
}

func TestWriteFileStagedNameKeepsPrefixAndFailureRemovesIt(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "state")
	if err := os.WriteFile(dest, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	cause := errors.New("interrupted")
	var staged string
	for name, h := range map[string]Hooks{
		"before commit": {BeforeCommit: func() error {
			for _, n := range entries(t, dir) {
				if strings.HasPrefix(n, "state.") {
					staged = n
				}
			}
			return cause
		}},
		"rename": {Rename: func(string, string) error { return cause }},
	} {
		staged = ""
		err := WriteFile(dir, "state.*", dest, []byte("new"), Labels{Commit: "commit"}, h)
		if !errors.Is(err, cause) {
			t.Fatalf("%s: %v", name, err)
		}
		if name == "before commit" && staged == "" {
			t.Fatal("staged file lost its prefix")
		}
		if name == "rename" && err.Error() != "commit: interrupted" {
			t.Fatalf("label: %v", err)
		}
		if got, _ := os.ReadFile(dest); string(got) != "old" {
			t.Fatalf("%s: old file changed to %q", name, got)
		}
		if names := entries(t, dir); len(names) != 1 {
			t.Fatalf("%s: staged file left: %v", name, names)
		}
	}
}

func TestWriteFileDirectorySyncFailureLeavesFileInPlace(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "state")
	cause := errors.New("no sync")
	err := WriteFile(dir, "state.*", dest, []byte("new"), Labels{SyncDirectory: "sync directory"}, Hooks{SyncDirectory: func(string) error { return cause }})
	if !errors.Is(err, cause) || err.Error() != "sync directory: no sync" {
		t.Fatalf("%v", err)
	}
	if got, _ := os.ReadFile(dest); string(got) != "new" {
		t.Fatalf("content %q", got)
	}
}

func TestWriteFileStageFailureIsLabelled(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "missing")
	err := WriteFile(dir, "x.*", filepath.Join(dir, "x"), nil, Labels{Stage: "stage"}, Hooks{})
	if err == nil || !strings.HasPrefix(err.Error(), "stage: ") {
		t.Fatalf("%v", err)
	}
}
