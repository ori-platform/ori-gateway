// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package runtimeclient

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strconv"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// exportDecoders names, for each export type gateway-api/v2 lists item
// members for, the function that reads one of its items.
var exportDecoders = map[string]string{
	"action_log":          "mapActionLogEntry",
	"reasoning_log":       "mapReasoningLogEntry",
	"tier_c_decision_log": "mapTierCDecisionEntry",
}

// TestExportDecodersReadOnlyMembersTheContractDefines: every item member a
// decoder reads is one gateway-api/v2 defines for that export type, as the
// vendored payload-members vector lists it. A member the contract does not
// define is never sent by a conforming runtime, so the field it fills is
// always empty while the contract's own member goes unread.
func TestExportDecodersReadOnlyMembersTheContractDefines(t *testing.T) {
	raw, err := specvectors.Read("gateway-api/vectors/payload-members-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		ExportItemMembers map[string][]string `json:"export_item_members"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	for exportType := range vector.ExportItemMembers {
		if _, ok := exportDecoders[exportType]; !ok {
			t.Errorf("the contract lists item members for %s, and no decoder is registered for it in exportDecoders", exportType)
		}
	}

	funcs := parseDecoderSources(t, "mqtt.go", "export_rows.go")
	for exportType, root := range exportDecoders {
		defined, ok := vector.ExportItemMembers[exportType]
		if !ok {
			t.Errorf("%s: the vendored vector lists no item members for this export type", exportType)
			continue
		}
		reads := map[string]bool{}
		walkItemReads(t, funcs, root, 0, reads, map[string]bool{})
		if len(reads) == 0 {
			t.Errorf("%s: %s reads no item member, so this guard sees nothing", exportType, root)
		}
		for member := range reads {
			if !slices.Contains(defined, member) {
				t.Errorf("%s: %s reads %q, which gateway-api/v2 does not define for this export type", exportType, root, member)
			}
		}
	}
}

func parseDecoderSources(t *testing.T, files ...string) map[string]*ast.FuncDecl {
	t.Helper()
	fset := token.NewFileSet()
	funcs := map[string]*ast.FuncDecl{}
	for _, name := range files {
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil {
				funcs[fn.Name.Name] = fn
			}
		}
	}
	return funcs
}

// isAccessor reports whether fn has the shape of a member accessor: its first
// parameter is a map[string]any and its second a string key.
func isAccessor(fn *ast.FuncDecl) bool {
	params := paramNames(fn)
	if len(params) < 2 {
		return false
	}
	return isStringAnyMap(params[0].typ) && isIdent(params[1].typ, "string")
}

type param struct {
	name string
	typ  ast.Expr
}

func paramNames(fn *ast.FuncDecl) []param {
	var out []param
	for _, field := range fn.Type.Params.List {
		for _, name := range field.Names {
			out = append(out, param{name.Name, field.Type})
		}
	}
	return out
}

func isStringAnyMap(expr ast.Expr) bool {
	m, ok := expr.(*ast.MapType)
	return ok && isIdent(m.Key, "string") && isIdent(m.Value, "any")
}

func isIdent(expr ast.Expr, name string) bool {
	id, ok := expr.(*ast.Ident)
	return ok && id.Name == name
}

func stringLiteral(expr ast.Expr) (string, bool) {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(lit.Value)
	return s, err == nil
}

// walkItemReads records in reads every member fn reads from its item
// parameter, the one at index, following the item into the package functions
// it is passed to. Every use of the item must be a read this walk can name:
// item["literal"], an accessor called as accessor(item, "literal", ...), or a
// call passing item to a package function the walk then follows. Any other
// use fails, because a member read some other way is a read this guard
// cannot check.
func walkItemReads(t *testing.T, funcs map[string]*ast.FuncDecl, name string, index int, reads, seen map[string]bool) {
	t.Helper()
	visit := name + "#" + strconv.Itoa(index)
	if seen[visit] {
		return
	}
	seen[visit] = true
	fn, ok := funcs[name]
	if !ok {
		t.Errorf("%s: not a package function in the decoder sources; the guard cannot follow the item into it", name)
		return
	}
	params := paramNames(fn)
	if index >= len(params) || !isStringAnyMap(params[index].typ) {
		t.Errorf("%s: parameter %d is not a map[string]any item", name, index)
		return
	}
	item := params[index].name
	accounted := map[*ast.Ident]bool{}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.IndexExpr:
			if isIdent(node.X, item) {
				accounted[node.X.(*ast.Ident)] = true
				key, ok := stringLiteral(node.Index)
				if !ok {
					t.Errorf("%s indexes %s with a key that is not a string literal; the guard cannot name the member", name, item)
					return true
				}
				reads[key] = true
			}
		case *ast.CallExpr:
			callee, ok := node.Fun.(*ast.Ident)
			for position, arg := range node.Args {
				if !isIdent(arg, item) {
					continue
				}
				accounted[arg.(*ast.Ident)] = true
				if !ok {
					t.Errorf("%s passes %s to a call the guard cannot follow", name, item)
					continue
				}
				target, known := funcs[callee.Name]
				switch {
				case known && position == 0 && isAccessor(target):
					if len(node.Args) < 2 {
						t.Errorf("%s calls accessor %s without a key", name, callee.Name)
						continue
					}
					key, literal := stringLiteral(node.Args[1])
					if !literal {
						t.Errorf("%s calls accessor %s with a key that is not a string literal; the guard cannot name the member", name, callee.Name)
						continue
					}
					reads[key] = true
				default:
					walkItemReads(t, funcs, callee.Name, position, reads, seen)
				}
			}
		}
		return true
	})
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == item && !accounted[id] {
			t.Errorf("%s uses %s other than by a literal index, an accessor call or a followed call; the guard cannot check what it reads", name, item)
		}
		return true
	})
}
