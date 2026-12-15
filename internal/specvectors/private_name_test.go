// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package specvectors

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// TestNoPublicFileNamesThePrivateCloudRepository holds that this public
// repository never names the private cloud repository. Every file outside the
// excepted paths is read as bytes and searched, case-insensitively, for the
// name. The vendored vectors are byte-for-byte copies (GW-20) and are never
// edited, so they are excepted; so are .git, .claude and nested checkouts.
func TestNoPublicFileNamesThePrivateCloudRepository(t *testing.T) {
	// Built in parts so that this file does not match itself.
	name := []byte("ori" + "-" + "cloud")
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root {
				if _, err := os.Lstat(filepath.Join(path, ".git")); err == nil {
					return filepath.SkipDir
				}
			}
			switch filepath.ToSlash(path) {
			case filepath.ToSlash(filepath.Join(root, ".git")),
				filepath.ToSlash(filepath.Join(root, ".claude")),
				filepath.ToSlash(filepath.Join(root, "internal", "specvectors", "vectors")):
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		lower := bytes.ToLower(body)
		line := 1
		for i := 0; i < len(lower); {
			j := bytes.Index(lower[i:], name)
			if j < 0 {
				break
			}
			line += bytes.Count(lower[i:i+j], []byte("\n"))
			i += j
			t.Errorf("%s:%d: a public file names the private cloud repository; describe it by role",
				filepath.ToSlash(path), line)
			i += len(name)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
