// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanapp

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/posture"
)

type identityFiles struct {
	dir, cert, key string
	public         ed25519.PublicKey
}

func writeIdentity(t *testing.T) identityFiles {
	t.Helper()
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	der := selfSigned(t, public, private)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	f := identityFiles{dir: dir, cert: filepath.Join(dir, "cert.pem"), key: filepath.Join(dir, "key.pem"), public: public}
	if err := os.WriteFile(f.cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f identityFiles) config() config.LanAppConfig {
	return config.LanAppConfig{Enabled: true, CertificateFile: f.cert, PrivateKeyFile: f.key}
}

func TestLoadIdentity(t *testing.T) {
	f := writeIdentity(t)
	identity, err := LoadIdentity(f.config())
	if err != nil {
		t.Fatal(err)
	}
	if !identity.Key.Public().(ed25519.PublicKey).Equal(f.public) || !strings.HasPrefix(identity.SPKISHA256, "sha256:") || len(identity.SPKISHA256) != 71 {
		t.Fatalf("identity %v", identity.SPKISHA256)
	}
}

func TestLoadIdentityRefusals(t *testing.T) {
	otherPublic, otherPrivate, _ := ed25519.GenerateKey(rand.Reader)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecPKCS8, _ := x509.MarshalPKCS8PrivateKey(ecKey)
	for _, tc := range []struct {
		name   string
		mutate func(t *testing.T, f identityFiles, c *config.LanAppConfig)
	}{
		{"key readable by group", func(t *testing.T, f identityFiles, _ *config.LanAppConfig) { os.Chmod(f.key, 0o640) }},
		{"key readable by others", func(t *testing.T, f identityFiles, _ *config.LanAppConfig) { os.Chmod(f.key, 0o604) }},
		{"key a symbolic link", func(t *testing.T, f identityFiles, c *config.LanAppConfig) {
			link := filepath.Join(f.dir, "link.pem")
			os.Symlink(f.key, link)
			c.PrivateKeyFile = link
		}},
		{"key a directory", func(t *testing.T, f identityFiles, c *config.LanAppConfig) { c.PrivateKeyFile = f.dir }},
		{"key missing", func(t *testing.T, f identityFiles, c *config.LanAppConfig) { c.PrivateKeyFile = filepath.Join(f.dir, "none") }},
		{"key not Ed25519", func(t *testing.T, f identityFiles, _ *config.LanAppConfig) {
			os.WriteFile(f.key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecPKCS8}), 0o600)
		}},
		{"two keys", func(t *testing.T, f identityFiles, _ *config.LanAppConfig) {
			raw, _ := os.ReadFile(f.key)
			os.WriteFile(f.key, append(raw, raw...), 0o600)
		}},
		{"an encrypted-key block type", func(t *testing.T, f identityFiles, _ *config.LanAppConfig) {
			raw, _ := os.ReadFile(f.key)
			os.WriteFile(f.key, []byte(strings.ReplaceAll(string(raw), "PRIVATE KEY", "ENCRYPTED PRIVATE KEY")), 0o600)
		}},
		{"text after the key", func(t *testing.T, f identityFiles, _ *config.LanAppConfig) {
			raw, _ := os.ReadFile(f.key)
			os.WriteFile(f.key, append(raw, []byte("trailing")...), 0o600)
		}},
		{"certificate of another key", func(t *testing.T, f identityFiles, _ *config.LanAppConfig) {
			os.WriteFile(f.cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: selfSigned(t, otherPublic, otherPrivate)}), 0o644)
		}},
		{"two certificates", func(t *testing.T, f identityFiles, _ *config.LanAppConfig) {
			raw, _ := os.ReadFile(f.cert)
			os.WriteFile(f.cert, append(raw, raw...), 0o644)
		}},
		{"certificate not PEM", func(t *testing.T, f identityFiles, _ *config.LanAppConfig) { os.WriteFile(f.cert, []byte("x"), 0o644) }},
		{"an anchor the server key", func(t *testing.T, f identityFiles, c *config.LanAppConfig) {
			var key posture.Key
			copy(key[:], f.public)
			c.TimeAssertionKey = &config.LanAppAnchor{KeyID: "t", PublicKey: key}
		}},
		{"an anchor the server key negated", func(t *testing.T, f identityFiles, c *config.LanAppConfig) {
			var key posture.Key
			copy(key[:], f.public)
			key[31] ^= 0x80
			c.PairingGrantKey = &config.LanAppAnchor{KeyID: "g", PublicKey: key}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := writeIdentity(t)
			c := f.config()
			tc.mutate(t, f, &c)
			_, err := LoadIdentity(c)
			if !errors.Is(err, ErrIdentity) {
				t.Fatalf("err = %v", err)
			}
			if strings.Contains(err.Error(), f.dir) {
				t.Fatalf("the refusal names a path: %v", err)
			}
		})
	}
}
