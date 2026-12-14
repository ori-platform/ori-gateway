// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package canonb64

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

// TestNoOtherBase64Decode: no gateway source outside this package can decode
// Base64 through encoding/base64, so none can admit text this package
// refuses. Decoding into a []byte by encoding/json is outside this guard; the
// only such field is the evidence courier's own queue record, which is not
// contract input.
func TestNoOtherBase64Decode(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	self, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if path == self || (path != root && (strings.HasPrefix(name, ".") || name == "vendor" || name == "testdata")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		uses, err := base64Uses(rel, src)
		if err != nil {
			return err
		}
		checked++
		for _, use := range uses {
			t.Errorf("%s: Base64 decoding outside internal/canonb64", use)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 50 {
		t.Fatalf("only %d source files checked", checked)
	}
}
