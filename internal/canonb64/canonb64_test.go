// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package canonb64

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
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

// directDecode is a Base64 decode by any other code: an Encoding's Decode or
// DecodeString, or a streaming decoder.
var directDecode = regexp.MustCompile(`base64\.[A-Za-z]*Encoding\b[^\n]*\.Decode|base64\.NewDecoder|\.Strict\(\)\.Decode`)

// TestNoOtherBase64Decode: no gateway source outside this package decodes
// Base64 itself, so none can admit text this package refuses.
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
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		checked++
		for i, line := range strings.Split(string(raw), "\n") {
			if directDecode.MatchString(line) {
				rel, _ := filepath.Rel(root, path)
				t.Errorf("%s:%d decodes Base64 outside internal/canonb64: %s", rel, i+1, strings.TrimSpace(line))
			}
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
