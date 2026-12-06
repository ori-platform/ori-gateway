// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writersNotFollowingLanded are the functions that commit a queue file
// without passing its result through landed, each with why memory cannot
// drift from what a reopen reads.
var writersNotFollowingLanded = map[string]string{
	"writeRecord":             "the queue-record wrapper; every caller of it is held to this rule",
	"writeFileAtomic":         "the wrapper that notes the store's fault; every caller of it is held to this rule",
	"Probe":                   "the probe file is never a queue record",
	"writeUnconfiguredLocked": "writes what memory already holds, rebuilt from memory at each note",
	"removeLocked":            "restores a record memory still holds after a failed unlink",
	"resequenceLocked":        "runs only at open, where a failure fails the open",
}

// queueWriters are the methods that commit a queue file.
var queueWriters = map[string]bool{"writeFileAtomic": true, "writeFileAtomicRaw": true, "writeRecord": true}

// TestEveryQueueWriterFollowsALandedWrite holds the class: a write whose
// rename lands but whose directory sync fails is read by a reopen, so every
// function that commits a queue file passes each write's result through
// landed, which keeps memory with it, unless it is reviewed above. A writer
// is never taken as a value, so every write is a call this guard sees.
func TestEveryQueueWriterFollowsALandedWrite(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			writes, follows := 0, 0
			called := map[*ast.SelectorExpr]bool{}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					switch f := call.Fun.(type) {
					case *ast.SelectorExpr:
						if queueWriters[f.Sel.Name] {
							called[f] = true
							writes++
						}
					case *ast.Ident:
						if f.Name == "landed" {
							follows++
						}
					}
				}
				return true
			})
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && queueWriters[sel.Sel.Name] && !called[sel] {
					t.Errorf("%s: %s takes a queue writer as a value", fset.Position(sel.Pos()), fn.Name.Name)
				}
				return true
			})
			if writes == 0 {
				continue
			}
			seen[fn.Name.Name] = true
			if _, reviewed := writersNotFollowingLanded[fn.Name.Name]; follows < writes && !reviewed {
				t.Errorf("%s: %s commits %d queue files and passes %d through landed", fset.Position(fn.Pos()), fn.Name.Name, writes, follows)
			}
		}
	}
	for name := range writersNotFollowingLanded {
		if !seen[name] {
			t.Errorf("%s is reviewed but no longer writes a queue file", name)
		}
	}
}
