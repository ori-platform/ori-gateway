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
		{"key missing", func(t *testing.T, f identityFiles, c *config.LanAppConfig) {
			c.PrivateKeyFile = filepath.Join(f.dir, "none")
		}},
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
		{"text before the key", func(t *testing.T, f identityFiles, _ *config.LanAppConfig) {
			raw, _ := os.ReadFile(f.key)
			os.WriteFile(f.key, append([]byte("leading\n"), raw...), 0o600)
		}},
		{"bytes after the PKCS#8 structure", func(t *testing.T, f identityFiles, _ *config.LanAppConfig) {
			rewriteKeyDER(t, f, func(der []byte) []byte { return append(der, 0x00) })
		}},
		{"bytes after the embedded seed", func(t *testing.T, f identityFiles, _ *config.LanAppConfig) {
			// The seed is the last element: an OCTET STRING (04 22) wrapping
			// OCTET STRING (04 20) and 32 bytes. Grow the inner wrapper by one
			// byte and every length that encloses it.
			rewriteKeyDER(t, f, func(der []byte) []byte {
				if len(der) != 48 || der[1] != 0x2e || der[12] != 0x04 || der[13] != 0x22 {
					t.Fatalf("unexpected PKCS#8 layout % x", der)
				}
				out := append([]byte{}, der...)
				out[1]++
				out[13]++
				return append(out, 0x00)
			})
		}},
		{"text before the certificate", func(t *testing.T, f identityFiles, _ *config.LanAppConfig) {
			raw, _ := os.ReadFile(f.cert)
			os.WriteFile(f.cert, append([]byte("a note\n"), raw...), 0o644)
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

// rewriteKeyDER replaces the key file's DER with edit's result, keeping the
// PEM wrapping and permissions.
func rewriteKeyDER(t *testing.T, f identityFiles, edit func([]byte) []byte) {
	t.Helper()
	raw, _ := os.ReadFile(f.key)
	block, _ := pem.Decode(raw)
	if err := os.WriteFile(f.key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: edit(block.Bytes)}), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestTheKeyEditsStillParse holds that the trailing-byte cases above are
// refused by the gateway's own check, not by the standard library's parser:
// each edited DER still parses.
func TestTheKeyEditsStillParse(t *testing.T) {
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(private)
	outer := append(append([]byte{}, der...), 0x00)
	inner := append([]byte{}, der...)
	inner[1]++
	inner[13]++
	inner = append(inner, 0x00)
	for name, edited := range map[string][]byte{"outer": outer, "inner": inner} {
		if _, err := x509.ParsePKCS8PrivateKey(edited); err != nil {
			t.Errorf("%s: the edit no longer parses (%v); the case would not test the gateway's check", name, err)
		}
	}
}
