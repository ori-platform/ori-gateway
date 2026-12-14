// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package canonb64

import (
	"errors"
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

// TestStd admits only the canonical padded standard text.
func TestStd(t *testing.T) {
	if raw, ok := Std("AAEC"); !ok || string(raw) != "\x00\x01\x02" {
		t.Fatalf("AAEC: %q %t", raw, ok)
	}
	if raw, ok := Std(""); !ok || len(raw) != 0 {
		t.Fatalf("empty text: %q %t", raw, ok)
	}
	for _, text := range []string{
		"\r\n", "\n", "\r", "AA\nEC", "AA\r\nEC", "AAEC\n", "\nAAEC", "AAEC\r\n",
		"AAF=", "AAE", "AAEC=", "AA==AA==", "AA-_", "AA EC", "AAE=\n",
	} {
		if raw, ok := Std(text); ok {
			t.Errorf("%q decoded as %q", text, raw)
		}
	}
}

// TestRawURL admits only the canonical unpadded URL-safe text.
func TestRawURL(t *testing.T) {
	if raw, ok := RawURL("-_8"); !ok || string(raw) != "\xfb\xff" {
		t.Fatalf("-_8: %q %t", raw, ok)
	}
	for _, text := range []string{"\n", "-_8\n", "-\r\n_8", "-_8=", "+/8", "-_9", "A"} {
		if raw, ok := RawURL(text); ok {
			t.Errorf("%q decoded as %q", text, raw)
		}
	}
}

// encodings are encoding/base64's Encoding values, and encodeMethods the
// methods that only encode.
var (
	encodings     = map[string]bool{"StdEncoding": true, "URLEncoding": true, "RawStdEncoding": true, "RawURLEncoding": true}
	encodeMethods = map[string]bool{"EncodeToString": true, "Encode": true, "AppendEncode": true, "EncodedLen": true}
)

// base64Uses returns each use of encoding/base64 in src that is not an
// encode. The rule admits one shape and refuses every other: under every name
// the package is imported by, a reference to it is admitted only when it is
// one of the Encoding values and the receiver of an encode method called at
// once, as in base64.StdEncoding.EncodeToString(b). So decoding, Strict, an
// Encoding assigned or passed, a method value or expression, the Encoding
// type (which a value, a generic helper or reflection could decode with),
// every function and every constant are refused, as is a dot import.
func base64Uses(filename string, src []byte) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	var out []string
	for _, spec := range file.Imports {
		path, _ := strconv.Unquote(spec.Path.Value)
		if path != "encoding/base64" {
			continue
		}
		switch {
		case spec.Name == nil:
			names["base64"] = true
		case spec.Name.Name == ".":
			out = append(out, fmt.Sprintf("%s: a dot import of encoding/base64", fset.Position(spec.Pos())))
		case spec.Name.Name != "_":
			names[spec.Name.Name] = true
		}
	}
	if len(names) == 0 {
		return out, nil
	}
	var stack []ast.Node
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return false
		}
		stack = append(stack, n)
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkg, ok := sel.X.(*ast.Ident)
		if !ok || !names[pkg.Name] {
			return true
		}
		if !encodings[sel.Sel.Name] || !encodeCall(stack) {
			out = append(out, fmt.Sprintf("%s: %s.%s used other than to encode", fset.Position(sel.Pos()), pkg.Name, sel.Sel.Name))
		}
		return true
	})
	return out, nil
}

// encodeCall reports whether the last node of stack, an Encoding value, is
// the receiver of an encode method called at once: Encoding.Method(...).
func encodeCall(stack []ast.Node) bool {
	if len(stack) < 3 {
		return false
	}
	value := stack[len(stack)-1]
	method, ok := stack[len(stack)-2].(*ast.SelectorExpr)
	if !ok || method.X != value || !encodeMethods[method.Sel.Name] {
		return false
	}
	call, ok := stack[len(stack)-3].(*ast.CallExpr)
	return ok && call.Fun == method
}

// TestTheGuardSeesEverySpelling holds base64Uses to every spelling two
// independent review rounds found, a direct decode, and the encodes the
// gateway may keep. A fixture need not compile: the guard reads syntax only.
func TestTheGuardSeesEverySpelling(t *testing.T) {
	file := func(importLine, body string) []byte {
		return []byte("package p\n\nimport " + importLine + "\n\nfunc f(text string) ([]byte, error) {\n\t" + body + "\n}\n")
	}
	refused := map[string][]byte{
		"a direct strict decode":   file(`"encoding/base64"`, `return base64.StdEncoding.Strict().DecodeString(text)`),
		"an aliased import":        file(`b64 "encoding/base64"`, `return b64.StdEncoding.DecodeString(text)`),
		"an assigned encoding":     file(`"encoding/base64"`, "enc := base64.StdEncoding.Strict()\n\treturn enc.DecodeString(text)"),
		"a method value":           file(`"encoding/base64"`, "enc := base64.StdEncoding.Strict()\n\tdecode := enc.DecodeString\n\treturn decode(text)"),
		"a chain split over lines": file(`"encoding/base64"`, "return base64.StdEncoding.Strict().\n\t\tDecodeString(text)"),
		"AppendDecode":             file(`"encoding/base64"`, `return base64.StdEncoding.AppendDecode(nil, []byte(text))`),
		"an encode method value":   file(`"encoding/base64"`, "e := base64.StdEncoding.EncodeToString\n\t_ = e\n\treturn nil, nil"),
		"a streaming decoder":      file(`"encoding/base64"`, `return io.ReadAll(base64.NewDecoder(base64.StdEncoding, strings.NewReader(text)))`),
		"an encoding of its own":   file(`"encoding/base64"`, `return base64.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/").DecodeString(text)`),
		"a dot import":             file(`. "encoding/base64"`, `return StdEncoding.DecodeString(text)`),
		"an earlier of two aliases": file("(\n\ta \"encoding/base64\"\n\tb \"encoding/base64\"\n)",
			"_ = b.StdEncoding.EncodeToString(nil)\n\treturn a.StdEncoding.Strict().DecodeString(text)"),
		"a later of two aliases": file("(\n\ta \"encoding/base64\"\n\tb \"encoding/base64\"\n)",
			"_ = a.StdEncoding.EncodeToString(nil)\n\treturn b.StdEncoding.DecodeString(text)"),
		"an Encoding variable": file(`"encoding/base64"`, "var e base64.Encoding\n\treturn e.DecodeString(text)"),
		"a method expression":  file(`"encoding/base64"`, `return (*base64.Encoding).DecodeString(new(base64.Encoding), text)`),
		"a generic helper":     file(`"encoding/base64"`, `return decodeWith(new(base64.Encoding), text)`),
		"reflection":           file(`"encoding/base64"`, `return nil, reflect.ValueOf(new(base64.Encoding)).MethodByName("DecodeString").Call(nil)[1].Interface().(error)`),
		"a constant":           file(`"encoding/base64"`, "_ = base64.StdPadding\n\treturn nil, nil"),
		"a streaming encoder":  file(`"encoding/base64"`, "_ = base64.NewEncoder\n\treturn nil, nil"),
	}
	for name, src := range refused {
		uses, err := base64Uses(name+".go", src)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(uses) == 0 {
			t.Errorf("%s: not refused", name)
		}
	}
	permitted := map[string][]byte{
		"EncodeToString":    file(`"encoding/base64"`, `return []byte(base64.StdEncoding.EncodeToString([]byte(text))), nil`),
		"an aliased encode": file(`b64 "encoding/base64"`, `return []byte(b64.RawURLEncoding.EncodeToString([]byte(text))), nil`),
		"AppendEncode":      file(`"encoding/base64"`, `return base64.StdEncoding.AppendEncode(nil, []byte(text)), nil`),
		"EncodedLen":        file(`"encoding/base64"`, `return make([]byte, base64.StdEncoding.EncodedLen(len(text))), nil`),
		"two names, each encoding": file("(\n\ta \"encoding/base64\"\n\tb \"encoding/base64\"\n)",
			"_ = a.StdEncoding.EncodeToString(nil)\n\treturn []byte(b.RawURLEncoding.EncodeToString(nil)), nil"),
		"a blank import": file(`_ "encoding/base64"`, `return nil, nil`),
	}
	for name, src := range permitted {
		uses, err := base64Uses(name+".go", src)
		if err != nil || len(uses) != 0 {
			t.Errorf("%s: %v %v", name, uses, err)
		}
	}
}

// ownedSources returns every non-test Go source in the module tree at root,
// leaving out the package directory skip. It reads every file, whatever its
// build constraints, so a file compiled only on some operating system or
// architecture is read too. It enters every directory, testdata, vendor and
// hidden ones included, except the root's .git and a nested module (outside
// the root's vendor directory, a directory holding its own go.mod regular
// file), whose files the module cannot compile. So that nothing compiled lies
// outside the tree, it refuses a symlink and a go.work anywhere it reads, and
// any replace directive in go.mod.
func ownedSources(root, skip string) (map[string]bool, error) {
	if err := noReplace(filepath.Join(root, "go.mod")); err != nil {
		return nil, err
	}
	files := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("symlink in the module tree: %s", path)
		}
		// Go finds go.work and vendor through the filesystem, which may fold
		// case, so both names are matched without regard to it.
		if strings.EqualFold(d.Name(), "go.work") {
			return fmt.Errorf("go.work in the module tree: %s", path)
		}
		if !d.IsDir() {
			// Only the skipped package's own files are left out, never a
			// directory below it.
			if strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") && filepath.Dir(path) != skip {
				files[path] = true
			}
			return nil
		}
		if path == root {
			return nil
		}
		if path == filepath.Join(root, ".git") {
			return filepath.SkipDir
		}
		// Go ends a module only at a go.mod regular file, and never inside the
		// main module's vendor directory, whose packages it compiles.
		if rel, _ := filepath.Rel(root, path); strings.EqualFold(strings.Split(rel, string(filepath.Separator))[0], "vendor") {
			return nil
		}
		fi, err := os.Lstat(filepath.Join(path, "go.mod"))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err == nil && fi.Mode().IsRegular() {
			return filepath.SkipDir
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return files, nil
}

// noReplace refuses a go.mod at path that holds a replace directive, which
// could put a module's source outside the tree. The gateway has none.
func noReplace(path string) error {
	src, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for i, line := range strings.Split(string(src), "\n") {
		if fields := strings.Fields(line); len(fields) > 0 && strings.HasPrefix(fields[0], "replace") {
			return fmt.Errorf("%s:%d: a replace directive", path, i+1)
		}
	}
	return nil
}

// TestTheInventoryReadsTheWholeTree: every source every review round placed
// where a narrower inventory missed it is read, whatever the build selects:
// testdata, hidden and vendor directories (a vendored go.mod included),
// another operating system or architecture, a build tag no build sets, and a
// directory whose go.mod is no regular file. A nested module is left out, and
// a symlink (a go.mod one included), a go.work anywhere or a replace directive
// fails the inventory.
func TestTheInventoryReadsTheWholeTree(t *testing.T) {
	module := func(t *testing.T) string {
		t.Helper()
		root := t.TempDir()
		write(t, root, "go.mod", "module example.com/m\n\ngo 1.21\n")
		return root
	}
	root := module(t)
	want := []string{
		"m.go", "internal/plain/h.go", "internal/testdata/fixture/h.go", "internal/.hidden/h.go",
		"vendor/example.com/v/h.go", "m_windows.go", "m_amd64.go", "m_arm64.go", "m_linux_riscv64.go", "ignored.go",
		"vendor/example.com/withmod/h.go", "internal/gomoddir/h.go",
		"internal/self/sub/h.go",
	}
	for _, rel := range want {
		write(t, root, rel, "//go:build ignore\n\npackage p\n")
	}
	// A vendored module's own go.mod ends nothing: the main module compiles it.
	write(t, root, "vendor/example.com/withmod/go.mod", "module example.com/withmod\n")
	// A go.mod that is a directory, not a regular file, ends no module.
	write(t, root, "internal/gomoddir/go.mod/keep.txt", "")
	// The skipped package's own files are left out, never a directory below
	// it.
	write(t, root, "internal/self/s.go", "package self\n")
	write(t, root, "internal/plain/h_test.go", "package plain\n")
	write(t, root, "tools/go.mod", "module example.com/tools\n")
	write(t, root, "tools/t.go", "package tools\n")
	write(t, root, ".git/hooks/h.go", "package hooks\n")
	files, err := ownedSources(root, filepath.Join(root, "internal/self"))
	if err != nil {
		t.Fatal(err)
	}
	for _, rel := range want {
		if !files[filepath.Join(root, rel)] {
			t.Errorf("%s is not in the inventory", rel)
		}
	}
	if len(files) != len(want) {
		t.Errorf("inventory holds %d files, want %d: %v", len(files), len(want), files)
	}

	// A vendor directory in another case is the vendor directory on a
	// case-folding filesystem: its vendored module is read, in a tree of its
	// own, so no lower-case vendor directory takes its place.
	folded := module(t)
	write(t, folded, "Vendor/example.com/folded/go.mod", "module example.com/folded\n")
	write(t, folded, "Vendor/example.com/folded/h.go", "package folded\n")
	if files, err := ownedSources(folded, ""); err != nil || !files[filepath.Join(folded, "Vendor/example.com/folded/h.go")] {
		t.Errorf("Vendor/example.com/folded/h.go is not in the inventory: %v %v", files, err)
	}

	refused := map[string]func(t *testing.T, root string){
		"a directory symlink": func(t *testing.T, root string) {
			write(t, root, "elsewhere/h.go", "package h\n")
			if err := os.Symlink("elsewhere", filepath.Join(root, "internal")); err != nil {
				t.Skipf("no symlink here: %v", err)
			}
		},
		"a file symlink": func(t *testing.T, root string) {
			write(t, root, "a.go", "package m\n")
			if err := os.Symlink("a.go", filepath.Join(root, "b.go")); err != nil {
				t.Skipf("no symlink here: %v", err)
			}
		},
		"a dangling go.mod symlink": func(t *testing.T, root string) {
			write(t, root, "internal/x/h.go", "package x\n")
			if err := os.Symlink("absent", filepath.Join(root, "internal/x/go.mod")); err != nil {
				t.Skipf("no symlink here: %v", err)
			}
		},
		"a go.mod symlink to a directory": func(t *testing.T, root string) {
			write(t, root, "internal/x/h.go", "package x\n")
			write(t, root, "internal/x/target/keep.txt", "")
			if err := os.Symlink("target", filepath.Join(root, "internal/x/go.mod")); err != nil {
				t.Skipf("no symlink here: %v", err)
			}
		},
		"a go.mod it cannot check": func(t *testing.T, root string) {
			if os.Geteuid() == 0 {
				t.Skip("root reads past permissions")
			}
			write(t, root, "internal/x/h.go", "package x\n")
			dir := filepath.Join(root, "internal/x")
			// Listable, not searchable: the walk lists h.go, and the go.mod
			// check cannot tell whether a module ends here.
			if err := os.Chmod(dir, 0o600); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
		},
		"a go.work":        func(t *testing.T, root string) { write(t, root, "go.work", "go 1.21\n\nuse .\n") },
		"a GO.WORK":        func(t *testing.T, root string) { write(t, root, "GO.WORK", "go 1.21\n\nuse .\n") },
		"a nested go.work": func(t *testing.T, root string) { write(t, root, "internal/x/go.work", "go 1.21\n\nuse .\n") },
		"a replace with no space": func(t *testing.T, root string) {
			write(t, root, "go.mod", "module example.com/m\n\nreplace(\n\texample.com/x v1.0.0 => example.com/y v1.0.0\n)\n")
		},
		"a replace": func(t *testing.T, root string) {
			write(t, root, "go.mod", "module example.com/m\n\nreplace example.com/x => ../x\n")
		},
		"a replace block": func(t *testing.T, root string) {
			write(t, root, "go.mod", "module example.com/m\n\nreplace (\n\texample.com/x v1.0.0 => example.com/y v1.0.0\n)\n")
		},
	}
	for name, arrange := range refused {
		t.Run(name, func(t *testing.T) {
			root := module(t)
			arrange(t, root)
			if files, err := ownedSources(root, ""); err == nil {
				t.Errorf("inventory accepted: %v", files)
			}
		})
	}
}

// write writes text to rel under root, making its directories.
func write(t *testing.T, root, rel, text string) {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestNoOtherBase64Decode: no gateway source outside this package, of those
// ownedSources lists, can decode Base64 through encoding/base64, so none can
// admit text this package refuses. Decoding into a []byte by encoding/json is
// outside this guard; the only such field is the evidence courier's own queue
// record, which is not contract input.
func TestNoOtherBase64Decode(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	self, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	files, err := ownedSources(root, self)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 50 {
		t.Fatalf("only %d source files listed", len(files))
	}
	for path := range files {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		rel, _ := filepath.Rel(root, path)
		uses, err := base64Uses(rel, src)
		if err != nil {
			t.Fatal(err)
		}
		for _, use := range uses {
			t.Errorf("%s: Base64 decoding outside internal/canonb64", use)
		}
	}
}
