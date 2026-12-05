// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package catrust loads a PEM bundle of CA certificates that a TLS client
// trusts in place of the platform's trust store, under gateway-config/v2's
// authority CA bundle rules.
package catrust

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// MaxBytes bounds the CA bundle read at startup.
const MaxBytes = 1 << 20

// Load reads a CA bundle a TLS client trusts in place of the system trust
// store. label begins every error, naming the bundle, such as
// "evidence: authority CA bundle".
//
// Whoever can change this file, or any directory above it, decides whom the
// gateway believes it is talking to. So the path must be absolute
// and clean with no symlink in any component, and the file and every directory
// above it must be owned by root or by trustedOwner and writable by no group
// or other user. The gateway passes root (0) as trustedOwner. The file holds
// only CA certificates: several during a rotation, never a private key or a
// leaf.
func Load(path string, trustedOwner int, label string) (*x509.CertPool, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fmt.Errorf("%s path must be absolute and clean", label)
	}
	info, err := checkTrustPath(path, trustedOwner, label)
	if err != nil {
		return nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", label, err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", label, err)
	}
	if !os.SameFile(info, opened) {
		return nil, fmt.Errorf("%s changed while it was opened", label)
	}
	data, err := io.ReadAll(io.LimitReader(file, MaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", label, err)
	}
	if len(data) > MaxBytes {
		return nil, fmt.Errorf("%s exceeds %d bytes", label, MaxBytes)
	}
	return parseTrust(data, label)
}

// checkTrustPath checks the bundle and every directory above it, and returns
// the bundle's own information.
func checkTrustPath(path string, trustedOwner int, label string) (os.FileInfo, error) {
	var bundle os.FileInfo
	for component := path; ; component = filepath.Dir(component) {
		info, err := os.Lstat(component)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", label, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%s path component %s is a symlink", label, component)
		}
		if bundle == nil {
			if !info.Mode().IsRegular() {
				return nil, fmt.Errorf("%s must be a regular file", label)
			}
			bundle = info
		}
		if info.Mode().Perm()&0o022 != 0 {
			return nil, fmt.Errorf("%s path component %s is writable by group or others", label, component)
		}
		owner, ok := fileOwner(info)
		if !ok {
			return nil, fmt.Errorf("%s owner cannot be determined on this platform", label)
		}
		if owner != 0 && owner != trustedOwner {
			return nil, fmt.Errorf("%s path component %s is owned by an untrusted user", label, component)
		}
		if parent := filepath.Dir(component); parent == component {
			return bundle, nil
		}
	}
}

func parseTrust(data []byte, label string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	count := 0
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("%s holds a %q block; only CA certificates belong there", label, block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: certificate %d: %w", label, count+1, err)
		}
		if !cert.BasicConstraintsValid || !cert.IsCA {
			return nil, fmt.Errorf("%s: certificate %d is not a CA", label, count+1)
		}
		pool.AddCert(cert)
		count++
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("%s carries data that is not a PEM certificate", label)
	}
	if count == 0 {
		return nil, fmt.Errorf("%s holds no certificate", label)
	}
	return pool, nil
}
