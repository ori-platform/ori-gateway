// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package transportsec_test

import (
	"fmt"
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

const (
	helperDir = "internal/transportsec"
	kitImport = "github.com/ori-platform/ori-gateway/internal/transportsec/transportsectest"
)

// forbiddenHTTP are the net/http names that reach the library's default
// client or transport, build a transport, or serve TLS.
var forbiddenHTTP = map[string]string{
	"DefaultClient":     "the default client takes the library's default groups",
	"DefaultTransport":  "the default transport takes the library's default groups",
	"Get":               "it uses the default client",
	"Head":              "it uses the default client",
	"Post":              "it uses the default client",
	"PostForm":          "it uses the default client",
	"Transport":         "a transport is built only by transportsec",
	"ListenAndServeTLS": "the gateway terminates no TLS",
	"ServeTLS":          "the gateway terminates no TLS",
}

// policyFields are the fields that carry a TLS client's groups, versions or
// transport. Outside transportsec nothing assigns to a field of these names,
// on any type.
var policyFields = map[string]bool{
	"CurvePreferences": true,
	"MinVersion":       true,
	"MaxVersion":       true,
	"TLSClientConfig":  true,
	"Transport":        true,
}

// checkFile returns every way file builds or changes TLS outside the
// transport policy. Outside transportsec, crypto/tls may be named only as the
// pointer type *tls.Config; net/http's client only as *http.Client; nothing
// names the default client or transport, the package-level request helpers,
// http.Transport or a TLS server; nothing assigns a policy field; and only
// tests import the probe kit.
func checkFile(fset *token.FileSet, file *ast.File) []string {
	var found []string
	report := func(node ast.Node, format string, args ...any) {
		pos := fset.Position(node.Pos())
		found = append(found, pos.String()+": "+fmt.Sprintf(format, args...))
	}
	tlsNames, httpNames := map[string]bool{}, map[string]bool{}
	for _, spec := range file.Imports {
		path, _ := strconv.Unquote(spec.Path.Value)
		if path == kitImport {
			report(spec, "imports the probe kit, which only tests import")
		}
		if path != "crypto/tls" && path != "net/http" {
			continue
		}
		name := filepath.Base(path)
		if spec.Name != nil {
			name = spec.Name.Name
		}
		switch name {
		case ".":
			report(spec, "dot-imports %s", path)
		case "_":
		default:
			if path == "crypto/tls" {
				tlsNames[name] = true
			} else {
				httpNames[name] = true
			}
		}
	}
	var stack []ast.Node
	ast.Inspect(file, func(node ast.Node) bool {
		if node == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		parent := ast.Node(nil)
		if len(stack) > 0 {
			parent = stack[len(stack)-1]
		}
		stack = append(stack, node)
		switch n := node.(type) {
		case *ast.SelectorExpr:
			pkg, ok := n.X.(*ast.Ident)
			if !ok || pkg.Obj != nil {
				break
			}
			star, underStar := parent.(*ast.StarExpr)
			pointerType := underStar && star.X == n
			switch {
			case tlsNames[pkg.Name]:
				if n.Sel.Name != "Config" || !pointerType {
					report(n, "names crypto/tls.%s; only *tls.Config may be named outside transportsec", n.Sel.Name)
				}
			case httpNames[pkg.Name]:
				if why, bad := forbiddenHTTP[n.Sel.Name]; bad {
					report(n, "names net/http.%s: %s", n.Sel.Name, why)
				} else if n.Sel.Name == "Client" && !pointerType {
					report(n, "builds an http.Client; transportsec.NewHTTPClient builds every client")
				}
			}
		case *ast.CallExpr:
			if sel, ok := n.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "ListenAndServeTLS" || sel.Sel.Name == "ServeTLS") {
				report(n, "calls %s: the gateway terminates no TLS", sel.Sel.Name)
			}
		case *ast.AssignStmt:
			for _, lhs := range n.Lhs {
				if field := assignedField(lhs); policyFields[field] {
					report(lhs, "assigns %s, which only transportsec sets", field)
				}
			}
		}
		return true
	})
	return found
}

// assignedField returns the field an assignment target writes, through
// indexing, dereference and parentheses.
func assignedField(expr ast.Expr) string {
	for {
		switch e := expr.(type) {
		case *ast.SelectorExpr:
			return e.Sel.Name
		case *ast.IndexExpr:
			expr = e.X
		case *ast.StarExpr:
			expr = e.X
		case *ast.ParenExpr:
			expr = e.X
		default:
			return ""
		}
	}
}

// TestEveryTLSClientTakesThePolicy holds gateway-config/v2's "the gateway
// sets its groups on every connection it makes" over every non-test Go file
// of the module: TLS is configured, and HTTP clients and transports are
// built, only through transportsec.
func TestEveryTLSClientTakesThePolicy(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	files := 0
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if entry.IsDir() {
			if path == root {
				return nil
			}
			name := entry.Name()
			if strings.HasPrefix(name, ".") || name == "vendor" || name == "testdata" || rel == helperDir {
				return filepath.SkipDir
			}
			// A nested module is not this module's code.
			if _, err := os.Stat(filepath.Join(path, "go.mod")); err == nil {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		parsed, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		files++
		for _, finding := range checkFile(fset, parsed) {
			if r, err := filepath.Rel(root, finding); err == nil && !strings.HasPrefix(r, "..") {
				finding = r
			}
			t.Error(finding)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 50 {
		t.Fatalf("walked only %d non-test Go files from %s; the module root is wrong", files, root)
	}
}

// TestTheGuardCatchesEveryPhrasing feeds the guard each way of building or
// changing TLS outside the policy, and the ways the gateway legitimately
// names these types.
func TestTheGuardCatchesEveryPhrasing(t *testing.T) {
	for _, tc := range []struct {
		name string
		src  string
		bad  bool
	}{
		{"a tls.Config literal", `import "crypto/tls"; var c = &tls.Config{}`, true},
		{"a renamed tls import", `import ctls "crypto/tls"; var c = ctls.Config{}`, true},
		{"new(tls.Config)", `import "crypto/tls"; var c = new(tls.Config)`, true},
		{"a tls.Config value", `import "crypto/tls"; var c tls.Config`, true},
		{"a TLS dial", `import "crypto/tls"; func f() { tls.Dial("tcp", "x:1", nil) }`, true},
		{"a TLS dial with a dialer", `import "crypto/tls"; func f() { tls.DialWithDialer(nil, "tcp", "x:1", nil) }`, true},
		{"a TLS client over a conn", `import "crypto/tls"; func f() { tls.Client(nil, nil) }`, true},
		{"a version constant", `import "crypto/tls"; var v = tls.VersionTLS12`, true},
		{"a group constant", `import "crypto/tls"; var g = tls.CurveP521`, true},
		{"a dot import of tls", `import . "crypto/tls"; var c = &Config{}`, true},
		{"a dot import of http", `import . "net/http"; var c = DefaultClient`, true},
		{"http.DefaultClient", `import "net/http"; var c = http.DefaultClient`, true},
		{"http.DefaultTransport", `import "net/http"; var c = http.DefaultTransport`, true},
		{"a renamed http import", `import h "net/http"; var c = h.DefaultClient`, true},
		{"http.Get", `import "net/http"; func f() { http.Get("https://x") }`, true},
		{"http.Post", `import "net/http"; func f() { http.Post("https://x", "", nil) }`, true},
		{"http.PostForm", `import "net/http"; func f() { http.PostForm("https://x", nil) }`, true},
		{"http.Head", `import "net/http"; func f() { http.Head("https://x") }`, true},
		{"an http.Client literal", `import "net/http"; var c = &http.Client{}`, true},
		{"an http.Client literal with a transport", `import "net/http"; var c = &http.Client{Transport: nil}`, true},
		{"new(http.Client)", `import "net/http"; var c = new(http.Client)`, true},
		{"an http.Client value", `import "net/http"; var c http.Client`, true},
		{"an http.Transport literal", `import "net/http"; var c = &http.Transport{}`, true},
		{"an *http.Transport field", `import "net/http"; type s struct{ t *http.Transport }`, true},
		{"a TLS listener", `import "net/http"; func f() { http.ListenAndServeTLS("", "", "", nil) }`, true},
		{"a TLS server method", `func f(s interface{ ListenAndServeTLS(string, string) error }) { s.ListenAndServeTLS("", "") }`, true},
		{"assigning a client's transport", `func f(c *struct{ Transport any }) { c.Transport = nil }`, true},
		{"assigning a TLS configuration", `func f(c *struct{ TLSClientConfig any }) { c.TLSClientConfig = nil }`, true},
		{"assigning groups", `func f(c *struct{ CurvePreferences []int }) { c.CurvePreferences = nil }`, true},
		{"assigning one group", `func f(c *struct{ CurvePreferences []int }) { c.CurvePreferences[0] = 1 }`, true},
		{"appending a group", `func f(c *struct{ CurvePreferences []int }) { c.CurvePreferences = append(c.CurvePreferences, 25) }`, true},
		{"lowering the version", `func f(c *struct{ MinVersion uint16 }) { c.MinVersion = 0x0301 }`, true},
		{"raising the maximum", `func f(c *struct{ MaxVersion uint16 }) { (c).MaxVersion = 0 }`, true},
		{"the probe kit", `import _ "` + kitImport + `"`, true},

		{"a *tls.Config parameter", `import "crypto/tls"; func f(c *tls.Config) {}`, false},
		{"a *tls.Config field", `import "crypto/tls"; type s struct{ c *tls.Config }`, false},
		{"a *http.Client field", `import "net/http"; type s struct{ c *http.Client }`, false},
		{"a request", `import "net/http"; func f() { http.NewRequest(http.MethodGet, "https://x", nil) }`, false},
		{"a server on plain HTTP", `import "net/http"; var s = &http.Server{Addr: ":1"}`, false},
		{"a copy of a given client", `import "net/http"; func f(c *http.Client) { d := *c; _ = d }`, false},
		{"a local variable named tls", `func f() { tls := struct{ Config int }{}; _ = tls.Config }`, false},
		{"a blank import", `import _ "crypto/tls"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, "probe.go", "package probe; "+tc.src, 0)
			if err != nil {
				t.Fatal(err)
			}
			found := checkFile(fset, file)
			if tc.bad && len(found) == 0 {
				t.Fatal("the guard passed it")
			}
			if !tc.bad && len(found) != 0 {
				t.Fatalf("the guard refused it: %v", found)
			}
		})
	}
}
