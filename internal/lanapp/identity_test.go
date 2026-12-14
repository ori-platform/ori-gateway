// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanapp

import (
	"bytes"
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
		{"a malformed BEGIN line before the key", func(t *testing.T, f identityFiles, _ *config.LanAppConfig) {
			raw, _ := os.ReadFile(f.key)
			os.WriteFile(f.key, append([]byte("-----BEGIN BROKEN\n"), raw...), 0o600)
		}},
		{"an undecodable block before the key", func(t *testing.T, f identityFiles, _ *config.LanAppConfig) {
			raw, _ := os.ReadFile(f.key)
			os.WriteFile(f.key, append([]byte("-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n"), raw...), 0o600)
		}},
		{"a malformed BEGIN line before the certificate", func(t *testing.T, f identityFiles, _ *config.LanAppConfig) {
			raw, _ := os.ReadFile(f.cert)
			os.WriteFile(f.cert, append([]byte("-----BEGIN BROKEN\n"), raw...), 0o644)
		}},
		{"an undecodable block before the certificate", func(t *testing.T, f identityFiles, _ *config.LanAppConfig) {
			raw, _ := os.ReadFile(f.cert)
			os.WriteFile(f.cert, append([]byte("-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n"), raw...), 0o644)
		}},
		{"attributes in the key", func(t *testing.T, f identityFiles, _ *config.LanAppConfig) {
			// RFC 8410 section 10.3's attribute after the seed.
			rewriteKeyDER(t, f, func(der []byte) []byte {
				attributes := tlv(0xa0, tlv(0x30, []byte{0x06, 0x0a, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x09, 0x14}, tlv(0x31, tlv(0x0c, []byte("Curdle Chairs")))))
				return tlv(0x30, der[2:], attributes)
			})
		}},
		{"an attribute with a malformed value in the key", func(t *testing.T, f identityFiles, _ *config.LanAppConfig) {
			rewriteKeyDER(t, f, func(der []byte) []byte {
				return tlv(0x30, der[2:], tlv(0xa0, tlv(0x30, []byte{0x06, 0x01, 0x2a}, tlv(0x31, []byte{0x01, 0x02, 0xff, 0xff}))))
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

// TestTheLeadingPEMCasesDecode holds that the malformed-leading-material
// cases above are refused by the gateway's own check: the standard decoder
// skips the leading material and returns the valid block after it.
func TestTheLeadingPEMCasesDecode(t *testing.T) {
	f := writeIdentity(t)
	raw, _ := os.ReadFile(f.key)
	for _, lead := range []string{
		"-----BEGIN BROKEN\n",
		"-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n",
	} {
		block, _ := pem.Decode(append([]byte(lead), raw...))
		if block == nil || block.Type != "PRIVATE KEY" {
			t.Errorf("%q: the decoder no longer skips it; the case would not test the gateway's check", lead)
		}
	}
}

// tlv encodes one DER element with a short-form length.
func tlv(tag byte, contents ...[]byte) []byte {
	var body []byte
	for _, c := range contents {
		body = append(body, c...)
	}
	if len(body) > 127 {
		panic("tlv: long form not needed by these cases")
	}
	return append([]byte{tag, byte(len(body))}, body...)
}

// oneAsymmetricKey assembles an Ed25519 PKCS#8 key from its elements; a nil
// element is left out.
func oneAsymmetricKey(version byte, algorithm, privateKey, attributes, publicKey, extra []byte) []byte {
	return tlv(0x30, []byte{0x02, 0x01, version}, algorithm, privateKey, attributes, publicKey, extra)
}

func TestPKCS8Encodings(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	rand.Read(seed)
	private := ed25519.NewKeyFromSeed(seed)
	public := private.Public().(ed25519.PublicKey)
	otherPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	algorithm := tlv(0x30, []byte{0x06, 0x03, 0x2b, 0x65, 0x70})
	privateKey := tlv(0x04, tlv(0x04, seed))
	// RFC 8410 section 10.3's example attribute: a UTF8String value.
	attribute := tlv(0x30, []byte{0x06, 0x0a, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x09, 0x14}, tlv(0x31, tlv(0x0c, []byte("Curdle Chairs"))))
	attributes := tlv(0xa0, attribute)
	publicKey := tlv(0x81, []byte{0x00}, public)
	for _, tc := range []struct {
		name  string
		der   []byte
		admit bool
	}{
		{"version 0", oneAsymmetricKey(0, algorithm, privateKey, nil, nil, nil), true},
		{"version 0 with attributes", oneAsymmetricKey(0, algorithm, privateKey, attributes, nil, nil), false},
		{"version 0 with empty attributes", oneAsymmetricKey(0, algorithm, privateKey, tlv(0xa0), nil, nil), false},
		{"version 1 with the public key", oneAsymmetricKey(1, algorithm, privateKey, nil, publicKey, nil), true},
		{"version 1 with attributes and the public key", oneAsymmetricKey(1, algorithm, privateKey, attributes, publicKey, nil), false},
		{"version 1 without the public key", oneAsymmetricKey(1, algorithm, privateKey, nil, nil, nil), false},
		{"version 0 with the public key", oneAsymmetricKey(0, algorithm, privateKey, nil, publicKey, nil), false},
		{"version 2", oneAsymmetricKey(2, algorithm, privateKey, nil, publicKey, nil), false},
		{"another public key", oneAsymmetricKey(1, algorithm, privateKey, nil, tlv(0x81, []byte{0x00}, otherPublic), nil), false},
		{"public key with unused bits", oneAsymmetricKey(1, algorithm, privateKey, nil, tlv(0x81, []byte{0x01}, public), nil), false},
		{"public key constructed", oneAsymmetricKey(1, algorithm, privateKey, nil, tlv(0xa1, tlv(0x03, []byte{0x00}, public)), nil), false},
		{"public key before attributes", oneAsymmetricKey(1, algorithm, privateKey, publicKey, attributes, nil), false},
		{"an element after the public key", oneAsymmetricKey(1, algorithm, privateKey, nil, publicKey, []byte{0x05, 0x00}), false},
		{"an element after the seed", oneAsymmetricKey(0, algorithm, privateKey, nil, nil, []byte{0x05, 0x00}), false},
		{"an element after the attributes", oneAsymmetricKey(0, algorithm, privateKey, attributes, nil, []byte{0x05, 0x00}), false},
		{"algorithm parameters present", oneAsymmetricKey(0, tlv(0x30, []byte{0x06, 0x03, 0x2b, 0x65, 0x70, 0x05, 0x00}), privateKey, nil, nil, nil), false},
		{"another algorithm", oneAsymmetricKey(0, tlv(0x30, []byte{0x06, 0x03, 0x2b, 0x65, 0x71}), privateKey, nil, nil, nil), false},
		{"seed of 31 bytes", oneAsymmetricKey(0, algorithm, tlv(0x04, tlv(0x04, seed[:31])), nil, nil, nil), false},
		{"seed unwrapped", oneAsymmetricKey(0, algorithm, tlv(0x04, seed), nil, nil, nil), false},
		{"bytes after the seed", oneAsymmetricKey(0, algorithm, tlv(0x04, tlv(0x04, seed), []byte{0x00}), nil, nil, nil), false},
		{"an attribute with a trailing element", oneAsymmetricKey(0, algorithm, privateKey, tlv(0xa0, tlv(0x30, attribute[2:], []byte{0x05, 0x00})), nil, nil), false},
		{"an attribute without a value set", oneAsymmetricKey(0, algorithm, privateKey, tlv(0xa0, tlv(0x30, []byte{0x06, 0x01, 0x2a})), nil, nil), false},
		{"an attribute with a malformed primitive value", oneAsymmetricKey(0, algorithm, privateKey, tlv(0xa0, tlv(0x30, []byte{0x06, 0x01, 0x2a}, tlv(0x31, []byte{0x01, 0x02, 0xff, 0xff}))), nil, nil), false},
		{"an attribute with a malformed nested value", oneAsymmetricKey(0, algorithm, privateKey, tlv(0xa0, tlv(0x30, []byte{0x06, 0x01, 0x2a}, tlv(0x31, tlv(0x30, []byte{0x02, 0x00})))), nil, nil), false},
		{"an attribute that is not a sequence", oneAsymmetricKey(0, algorithm, privateKey, tlv(0xa0, []byte{0x05, 0x00}), nil, nil), false},
		{"bytes after the structure", append(oneAsymmetricKey(0, algorithm, privateKey, nil, nil, nil), 0x00), false},
		{"a non-minimal length", append([]byte{0x30, 0x81, 0x2e}, oneAsymmetricKey(0, algorithm, privateKey, nil, nil, nil)[2:]...), false},
		{"a non-minimal version", tlv(0x30, []byte{0x02, 0x02, 0x00, 0x00}, algorithm, privateKey), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, ok := parseOneAsymmetricKey(tc.der)
			if ok != tc.admit {
				t.Fatalf("admitted = %v, want %v (% x)", ok, tc.admit, tc.der)
			}
			if ok && !key.Equal(private) {
				t.Fatal("admitted another key")
			}
		})
	}
	canonical, _ := x509.MarshalPKCS8PrivateKey(private)
	if !bytes.Equal(canonical, oneAsymmetricKey(0, algorithm, privateKey, nil, nil, nil)) {
		t.Fatal("the version 0 case is not the standard library's encoding")
	}
}
