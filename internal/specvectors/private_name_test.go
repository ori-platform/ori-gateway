// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package specvectors

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// privateName matches the private cloud repository's name in every spelling a
// text would use: hyphen, underscore, space or none, in any case, as a whole
// word. An environment variable name such as ORI_CLOUD_HOP_URL is not the
// repository's name, and the word boundary passes it: the name runs on into
// "_HOP". The pattern holds no spelling of the name, so it does not match
// itself.
var privateName = regexp.MustCompile(`(?i)\bori[-_ ]?cloud\b`)

// TestPrivateNameSeesEverySpelling holds privateName to its spellings, and to
// passing an environment variable name.
func TestPrivateNameSeesEverySpelling(t *testing.T) {
	for _, c := range []struct {
		text string
		want bool
	}{
		{"see " + "ori" + "-cloud" + ".", true},
		{"ori" + "_cloud", true},
		{"the ori" + " cloud repo", true},
		{"Ori" + "Cloud", true},
		{"github.com/ori-platform/" + "ORI" + "-Cloud/issues", true},
		{"ORI_" + "CLOUD_HOP_URL", false},
		{"ori-canonicaljson", false},
		{"the cloud receiver", false},
	} {
		if got := privateName.MatchString(c.text); got != c.want {
			t.Errorf("privateName on %q = %v, want %v", c.text, got, c.want)
		}
	}
}

// TestNoPublicFileNamesThePrivateCloudRepository holds that this public
// repository never names the private cloud repository. It walks the working
// tree, so an untracked file counts too, and reads every regular file outside
// the excepted paths as bytes, searching it with privateName. The vendored vectors are byte-for-byte copies (GW-20) and are never
// edited, so they are excepted; so are .git, .claude and nested checkouts.
func TestNoPublicFileNamesThePrivateCloudRepository(t *testing.T) {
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
		for _, at := range privateName.FindAllIndex(body, -1) {
			line := 1 + bytes.Count(body[:at[0]], []byte("\n"))
			t.Errorf("%s:%d: a public file names the private cloud repository; describe it by role "+
				"(an environment variable name such as ORI_CLOUD_HOP_URL is not the name)",
				filepath.ToSlash(path), line)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
