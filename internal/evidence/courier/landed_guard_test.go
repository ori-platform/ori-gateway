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
	"writeUnconfiguredLocked": "writes what memory already holds, rebuilt from memory at each note",
	"removeLocked":            "restores a record memory still holds after a failed unlink",
	"resequenceLocked":        "runs only at open, where a failure fails the open",
}

// TestEveryQueueWriterFollowsALandedWrite holds the class: a write whose
// rename lands but whose directory sync fails is read by a reopen, so every
// function that commits a queue file through writeFileAtomic or writeRecord
// passes its result through landed, which keeps memory with it, unless it is
// reviewed above.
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
			writes, follows := false, false
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch f := call.Fun.(type) {
				case *ast.SelectorExpr:
					writes = writes || f.Sel.Name == "writeFileAtomic" || f.Sel.Name == "writeRecord"
				case *ast.Ident:
					follows = follows || f.Name == "landed"
				}
				return true
			})
			if !writes {
				continue
			}
			seen[fn.Name.Name] = true
			if _, reviewed := writersNotFollowingLanded[fn.Name.Name]; !follows && !reviewed {
				t.Errorf("%s: %s commits a queue file without landed", fset.Position(fn.Pos()), fn.Name.Name)
			}
		}
	}
	for name := range writersNotFollowingLanded {
		if !seen[name] {
			t.Errorf("%s is reviewed but no longer writes a queue file", name)
		}
	}
}
