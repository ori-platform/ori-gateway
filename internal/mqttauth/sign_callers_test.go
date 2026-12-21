// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package mqttauth

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestOnlyCredentialsChooseASigningSecret: under gateway-api/v3 an envelope is
// signed only under the secret of its topic's device, and Credentials.Sign is
// what chooses it. The package-level Sign takes a raw secret, so outside this
// package no non-test code may call it, by any import name.
func TestOnlyCredentialsChooseASigningSecret(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("repository root not found at %s: %v", root, err)
	}
	const importPath = "github.com/ori-platform/ori-gateway/internal/mqttauth"
	own := filepath.Join(root, "internal", "mqttauth")
	scanned := 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if path != root && (strings.HasPrefix(name, ".") || name == "vendor" || name == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		if filepath.Dir(path) == own {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		scanned++
		names := map[string]bool{}
		for _, spec := range file.Imports {
			p, _ := strconv.Unquote(spec.Path.Value)
			if p != importPath {
				continue
			}
			switch {
			case spec.Name == nil:
				names["mqttauth"] = true
			case spec.Name.Name == ".":
				t.Errorf("%s dot-imports mqttauth", path)
			case spec.Name.Name != "_":
				names[spec.Name.Name] = true
			}
		}
		if len(names) == 0 {
			return nil
		}
		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Sign" {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && names[id.Name] {
				t.Errorf("%s uses mqttauth.Sign; sign through Credentials.Sign", path)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned == 0 {
		t.Fatal("no source file was scanned")
	}
}
