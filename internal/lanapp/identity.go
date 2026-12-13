// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package lanapp serves the gateway's LAN application surface under
// lan-app-api/v2 (which incorporates v1), on the gateway.lan_app TLS server
// class. It holds no authority: a session is a transport credential, the
// runtime alone decides disclosure and admission, and the gateway never
// records who may approve.
//
// This version serves the local proposal path's session endpoints,
// GET /lan/v1/proposal-challenge and POST /lan/v1/proposal-session. Every
// other path of the closed surface is not served yet.
package lanapp

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/gatewaystate"
	"github.com/ori-platform/ori-gateway/internal/posture"
)

// maxIdentityFileBytes bounds what is read of the certificate and key files.
const maxIdentityFileBytes = 64 << 10

// Identity is the gateway's server identity on the surface.
type Identity struct {
	// CertificateDER is the server certificate.
	CertificateDER []byte
	// Key is the certificate's private key. It is never logged.
	Key ed25519.PrivateKey
	// SPKISHA256 is the gateway_spki_sha256 every grant pins: sha256: and
	// the hex SHA-256 of the certificate's DER SubjectPublicKeyInfo.
	SPKISHA256 string
}

// ErrIdentity refuses the start under gateway-config/v3 lan_app's start
// rules. Its text names the rule, never a key or a path.
var ErrIdentity = errors.New("lan_app")

// LoadIdentity applies gateway-config/v3 lan_app's start rules to an enabled
// section and returns the server identity: the private key file is a regular
// file owned by the gateway's user with no group or other access, holding
// exactly one unencrypted PKCS#8 Ed25519 key; the certificate file holds
// exactly one X.509 certificate of that key's public key; and neither anchor
// is that key.
func LoadIdentity(cfg config.LanAppConfig) (Identity, error) {
	keyPEM, err := readPrivateKeyFile(cfg.PrivateKeyFile)
	if err != nil {
		return Identity{}, err
	}
	key, err := parsePrivateKey(keyPEM)
	if err != nil {
		return Identity{}, err
	}
	certificatePEM, err := readBounded(cfg.CertificateFile)
	if err != nil {
		return Identity{}, fmt.Errorf("%w: certificate_file cannot be read", ErrIdentity)
	}
	certificate, err := parseCertificate(certificatePEM)
	if err != nil {
		return Identity{}, err
	}
	public, ok := certificate.PublicKey.(ed25519.PublicKey)
	if !ok || !public.Equal(key.Public()) {
		return Identity{}, fmt.Errorf("%w: certificate_file's subject public key must be private_key_file's Ed25519 public key", ErrIdentity)
	}
	var serverKey posture.Key
	copy(serverKey[:], public)
	for _, anchor := range []*config.LanAppAnchor{cfg.PairingGrantKey, cfg.TimeAssertionKey} {
		if anchor != nil && anchor.PublicKey.Recognised() == serverKey.Recognised() {
			return Identity{}, fmt.Errorf("%w: an anchor must not be the server certificate's key", ErrIdentity)
		}
	}
	sum := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	return Identity{
		CertificateDER: certificate.Raw,
		Key:            key,
		SPKISHA256:     "sha256:" + hex.EncodeToString(sum[:]),
	}, nil
}

// readPrivateKeyFile holds the key file to the state directory's rule 2: a
// regular file, not a link, owned by the gateway's user, with no group or
// other access. The file is opened without following a link and judged on
// what was opened, so it cannot be swapped between the check and the read.
func readPrivateKeyFile(path string) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: private_key_file cannot be read", ErrIdentity)
	}
	if before.Mode()&fs.ModeSymlink != 0 || !before.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: private_key_file must be a regular file, not a symbolic link", ErrIdentity)
	}
	file, err := openNoFollow(path)
	if err != nil {
		return nil, fmt.Errorf("%w: private_key_file cannot be read", ErrIdentity)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(before, info) {
		return nil, fmt.Errorf("%w: private_key_file must be a regular file, not a symbolic link", ErrIdentity)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: private_key_file must not be accessible by group or other users", ErrIdentity)
	}
	if !gatewaystate.OwnedByGateway(info) {
		return nil, fmt.Errorf("%w: private_key_file must be owned by the user the gateway runs as", ErrIdentity)
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxIdentityFileBytes+1))
	if err != nil || len(raw) > maxIdentityFileBytes {
		return nil, fmt.Errorf("%w: private_key_file cannot be read", ErrIdentity)
	}
	return raw, nil
}

func readBounded(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxIdentityFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxIdentityFileBytes {
		return nil, errors.New("too large")
	}
	return raw, nil
}

// onlyBlock returns the one PEM block of type in raw, refusing anything else:
// text before or after the block (pem.Decode skips both, so each is judged
// here), a second block, a block of another type, or headers. Only
// whitespace may surround the block.
func onlyBlock(raw []byte, blockType string) (*pem.Block, bool) {
	trimmed := bytes.TrimLeft(raw, " \t\r\n")
	if !bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
		return nil, false
	}
	block, rest := pem.Decode(trimmed)
	if block == nil || block.Type != blockType || len(block.Headers) != 0 {
		return nil, false
	}
	if len(bytes.TrimLeft(rest, " \t\r\n")) != 0 {
		return nil, false
	}
	return block, true
}

func parsePrivateKey(raw []byte) (ed25519.PrivateKey, error) {
	block, ok := onlyBlock(raw, "PRIVATE KEY")
	if !ok {
		return nil, fmt.Errorf("%w: private_key_file must hold exactly one unencrypted PKCS#8 Ed25519 private key", ErrIdentity)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, isEd := parsed.(ed25519.PrivateKey)
	if err != nil || !isEd {
		return nil, fmt.Errorf("%w: private_key_file must hold exactly one unencrypted PKCS#8 Ed25519 private key", ErrIdentity)
	}
	// The parser ignores bytes after the outer structure and after the
	// embedded seed, so the DER must be exactly the key's one encoding
	// (RFC 8410: version 0, the Ed25519 algorithm, the 32-byte seed, nothing
	// else).
	canonical, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil || !bytes.Equal(canonical, block.Bytes) {
		return nil, fmt.Errorf("%w: private_key_file must hold exactly one unencrypted PKCS#8 Ed25519 private key", ErrIdentity)
	}
	return key, nil
}

func parseCertificate(raw []byte) (*x509.Certificate, error) {
	block, ok := onlyBlock(raw, "CERTIFICATE")
	if !ok {
		return nil, fmt.Errorf("%w: certificate_file must hold exactly one X.509 certificate", ErrIdentity)
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: certificate_file must hold exactly one X.509 certificate", ErrIdentity)
	}
	return certificate, nil
}
