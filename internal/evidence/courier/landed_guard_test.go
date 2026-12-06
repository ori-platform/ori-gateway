// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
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
// function that commits a queue file passes that write's own result through
// landed, which keeps memory with it, unless it is reviewed above. The guard
// is syntactic: it matches the write's variable by name and the first landed
// after it, and follows no data flow. The behaviour tests in landed_test.go,
// which make each writer's sync fail and compare memory with a reopen, are
// the oracle; the guard catches a writer that calls landed not at all.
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
		for _, violation := range landedViolations(fset, file, seen) {
			t.Error(violation)
		}
	}
	for name := range writersNotFollowingLanded {
		if !seen[name] {
			t.Errorf("%s is reviewed but no longer writes a queue file", name)
		}
	}
}

// landedViolations returns every way file breaks the rule, and marks in seen
// each function that commits a queue file. A writer is only ever called,
// inside a function: never taken as a value, never named outside one. Each
// call's result is assigned to a variable, and landed is called on that
// variable after the write and before the variable is next assigned, so a
// landed call answers for one write only.
func landedViolations(fset *token.FileSet, file *ast.File, seen map[string]bool) []string {
	var out []string
	called := map[*ast.SelectorExpr]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				called[sel] = true
			}
		}
		return true
	})
	ast.Inspect(file, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok && queueWriters[sel.Sel.Name] && !called[sel] {
			out = append(out, fmt.Sprintf("%s: a queue writer is taken as a value", fset.Position(sel.Pos())))
		}
		return true
	})
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			ast.Inspect(decl, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok && isQueueWrite(call) {
					out = append(out, fmt.Sprintf("%s: a queue file is committed outside a function", fset.Position(call.Pos())))
				}
				return true
			})
			continue
		}
		out = append(out, functionViolations(fset, fn, seen)...)
	}
	return out
}

func isQueueWrite(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && queueWriters[sel.Sel.Name]
}

func functionViolations(fset *token.FileSet, fn *ast.FuncDecl, seen map[string]bool) []string {
	type write struct {
		call *ast.CallExpr
		into string
	}
	var writes []write
	assigned := map[*ast.CallExpr]string{}
	assignments := map[string][]token.Pos{}
	lands := map[string][]token.Pos{}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range n.Lhs {
				if id, ok := lhs.(*ast.Ident); ok {
					assignments[id.Name] = append(assignments[id.Name], n.Pos())
				}
			}
			if len(n.Lhs) == 1 && len(n.Rhs) == 1 {
				id, isIdent := n.Lhs[0].(*ast.Ident)
				call, isCall := n.Rhs[0].(*ast.CallExpr)
				if isIdent && isCall {
					assigned[call] = id.Name
				}
			}
		case *ast.CallExpr:
			if isQueueWrite(n) {
				writes = append(writes, write{n, assigned[n]})
			}
			if f, ok := n.Fun.(*ast.Ident); ok && f.Name == "landed" && len(n.Args) == 1 {
				if arg, ok := n.Args[0].(*ast.Ident); ok {
					lands[arg.Name] = append(lands[arg.Name], n.Pos())
				}
			}
		}
		return true
	})
	if len(writes) == 0 {
		return nil
	}
	seen[fn.Name.Name] = true
	if _, reviewed := writersNotFollowingLanded[fn.Name.Name]; reviewed {
		return nil
	}
	var out []string
	for _, w := range writes {
		at := fset.Position(w.call.Pos())
		if w.into == "" {
			out = append(out, fmt.Sprintf("%s: %s commits a queue file without keeping its result", at, fn.Name.Name))
			continue
		}
		end := fn.Body.End()
		for _, pos := range assignments[w.into] {
			if pos > w.call.Pos() && pos < end {
				end = pos
			}
		}
		if !slices.ContainsFunc(lands[w.into], func(pos token.Pos) bool { return pos > w.call.End() && pos < end }) {
			out = append(out, fmt.Sprintf("%s: %s does not pass this write's %s through landed", at, fn.Name.Name, w.into))
		}
	}
	return out
}

// TestTheLandedGuardRefusesEachEscape plants each way a write could leave
// memory behind it, and the one way that keeps it.
func TestTheLandedGuardRefusesEachEscape(t *testing.T) {
	method := func(body string) string {
		return "package courier\n\nfunc (q *DurableQueue) plant(r queueRecord, b []byte, n string) (err error) {\n\t" + body + "\n}\n"
	}
	for name, src := range map[string]string{
		"kept":                        method("err = q.writeRecord(r, b)\n\tif !landed(err) {\n\t\treturn err\n\t}\n\treturn err"),
		"in a defer":                  method("defer q.writeRecord(r, b)"),
		"in a go statement":           method("go q.writeRecord(r, b)"),
		"returned":                    method("return q.writeFileAtomicRaw(n, b)"),
		"taken as a method value":     method("f := q.writeRecord\n\t_ = f"),
		"assigned to the blank":       method("_ = q.writeRecord(r, b)"),
		"landed only before":          method("_ = landed(err)\n\terr = q.writeRecord(r, b)"),
		"two writes, one landed":      method("err = q.writeRecord(r, b)\n\terr = q.writeFileAtomic(n, b)\n\t_ = landed(err)"),
		"one write landed twice":      method("err = q.writeRecord(r, b)\n\t_ = landed(err)\n\t_ = landed(err)\n\terr = q.writeFileAtomic(n, b)"),
		"a landed of nothing":         method("_ = landed(nil)\n\terr = q.writeRecord(r, b)"),
		"landed on another variable":  method("werr := q.writeRecord(r, b)\n\t_ = landed(err)\n\t_ = werr"),
		"in a package-level function": "package courier\n\nvar w = func(q *DurableQueue) error { return q.writeRecord(r, b) }\n",
		"a package-level method expr": "package courier\n\nvar v = (*DurableQueue).writeFileAtomic\n",
	} {
		t.Run(name, func(t *testing.T) {
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, "plant.go", src, 0)
			if err != nil {
				t.Fatal(err)
			}
			got := landedViolations(fset, file, map[string]bool{})
			if (name == "kept") != (len(got) == 0) {
				t.Fatalf("violations %q", got)
			}
		})
	}
}
