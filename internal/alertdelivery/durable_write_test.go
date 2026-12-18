// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package alertdelivery

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A staged file an interrupted write left, under the name the write stages
// it as, is removed when either store is next read, and is never a record.
func TestAStagedFileLeftInEitherStoreIsRemovedOnRead(t *testing.T) {
	record := []byte(loadCorpus(t).CarriageSequences[0].Events[0].Message)
	dir := filepath.Join(t.TempDir(), "q")
	first := openStore(t, dir, 4)
	_, digest := first.Commit("site-a-edge-01", record)
	_ = first.Close()
	var left []string
	for _, staged := range []struct{ dir, name string }{
		{dir, digest},
		{dir, digest + holdSuffix},
		{filepath.Join(dir, rejectedDirName), "1-" + digest + rejectedSuffix},
		{filepath.Join(dir, rejectedDirName), countersName},
	} {
		f, err := os.CreateTemp(staged.dir, stagedPattern(staged.name))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString("partial")
		_ = f.Close()
		left = append(left, f.Name())
	}
	second := openStore(t, dir, 4)
	for _, name := range left {
		if _, err := os.Stat(name); !os.IsNotExist(err) {
			t.Fatalf("%s is still there: %v", filepath.Base(name), err)
		}
	}
	if !second.Available() || second.Custody("site-a-edge-01").QueuedCount != 1 {
		t.Fatalf("available %v, custody %+v", second.Available(), second.Custody("site-a-edge-01"))
	}
}

// Every staged write is mode 0600, whatever the process umask: a record, its
// hold, a rejected record and the rejected store's counters. The probe keeps
// its in-place write, and the lock is gatewaystate's.
func TestEveryStagedWriteIsMode0600(t *testing.T) {
	record := []byte(loadCorpus(t).CarriageSequences[0].Events[0].Message)
	dir := filepath.Join(t.TempDir(), "q")
	s := openStore(t, dir, 4)
	old := syscall.Umask(0o277)
	t.Cleanup(func() { syscall.Umask(old) })
	mode := func(path string) {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("%s is mode %o, want 600", filepath.Base(path), got)
		}
	}
	_, digest := s.Commit("site-a-edge-01", record)
	mode(filepath.Join(dir, digest+recordSuffix))
	if _, err := s.Hold(digest, "not_owned"); err != nil {
		t.Fatal(err)
	}
	mode(filepath.Join(dir, digest+holdSuffix))
	if err := s.Reject(digest, "malformed", 400); err != nil {
		t.Fatal(err)
	}
	mode(filepath.Join(dir, rejectedDirName, "1-"+digest+rejectedSuffix))
	mode(filepath.Join(dir, rejectedDirName, countersName))
}

// blockRename makes a rename onto path fail: path is a non-empty directory.
func blockRename(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(path, "child"), 0o700); err != nil {
		t.Fatal(err)
	}
}

// A rejected record whose rename fails is not in the rejected store, so the
// move is undone: the record is back in custody under its own name.
func TestARejectWhoseRenameFailsReturnsTheRecordToCustody(t *testing.T) {
	record := []byte(loadCorpus(t).CarriageSequences[0].Events[0].Message)
	dir := filepath.Join(t.TempDir(), "q")
	s := openStore(t, dir, 4)
	_, digest := s.Commit("site-a-edge-01", record)
	blockRename(t, filepath.Join(dir, rejectedDirName, "1-"+digest+rejectedSuffix))
	if err := s.Reject(digest, "malformed", 400); err == nil {
		t.Fatal("Reject succeeded over a blocked rename")
	}
	if _, err := os.Stat(filepath.Join(dir, digest+recordSuffix)); err != nil {
		t.Fatalf("the record is not back in custody: %v", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if h := s.held[digest]; h.rejectingSeq != 0 {
		t.Fatalf("the record is still mid-move (seq %d)", h.rejectingSeq)
	}
}

// A hold whose rename fails is not on disk, so it is not held in memory
// either: the next held-back answer starts it.
func TestAHoldWhoseRenameFailsIsNotHeld(t *testing.T) {
	record := []byte(loadCorpus(t).CarriageSequences[0].Events[0].Message)
	dir := filepath.Join(t.TempDir(), "q")
	s := openStore(t, dir, 4)
	_, digest := s.Commit("site-a-edge-01", record)
	blockRename(t, filepath.Join(dir, digest+holdSuffix))
	if _, err := s.Hold(digest, "not_owned"); err == nil {
		t.Fatal("Hold succeeded over a blocked rename")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if h := s.held[digest]; h.hold != nil {
		t.Fatalf("hold %+v is held in memory but never reached disk", *h.hold)
	}
}

// writeFile is the stores' only staged write, so every staged file carries
// the prefix a read removes: nowhere else in the package, in a function or at
// package level and under any import name, is durable.WriteFile,
// os.CreateTemp or os.MkdirTemp referred to, and writeSynced, which writes in
// place, is referred to only by the probe.
func TestOnlyWriteFileStagesAFile(t *testing.T) {
	const durablePath = "github.com/ori-platform/ori-gateway/internal/evidence/durable"
	staging := map[string]map[string]bool{
		durablePath: {"WriteFile": true},
		"os":        {"CreateTemp": true, "MkdirTemp": true},
	}
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		imports := map[string]string{} // local name to import path
		for _, imp := range f.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			local := path[strings.LastIndex(path, "/")+1:]
			if imp.Name != nil {
				local = imp.Name.Name
			}
			imports[local] = path
		}
		for _, decl := range f.Decls {
			owner := "package level"
			if fn, ok := decl.(*ast.FuncDecl); ok {
				owner = fn.Name.Name
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.SelectorExpr:
					pkg, ok := n.X.(*ast.Ident)
					if ok && staging[imports[pkg.Name]][n.Sel.Name] && owner != "writeFile" {
						t.Errorf("%s: %s.%s in %s; stage only through writeFile", fset.Position(n.Pos()), imports[pkg.Name], n.Sel.Name, owner)
					}
				case *ast.Ident:
					if n.Name == "writeSynced" && owner != "probe" && owner != "writeSynced" {
						t.Errorf("%s: writeSynced in %s; it is the probe's in-place write", fset.Position(n.Pos()), owner)
					}
				}
				return true
			})
		}
	}
}
