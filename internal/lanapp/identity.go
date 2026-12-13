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
	"encoding/asn1"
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

// onlyBlock returns the one PEM block of type in raw, refusing anything else.
// pem.Decode skips whatever precedes a block it can decode, malformed BEGIN
// lines and blocks included, and returns what follows it, so the block is
// held here to fill the whole input: the input holds exactly one BEGIN
// marker, at its first non-whitespace byte, and only whitespace follows the
// END line. A block of another type, or one with headers, is refused too.
func onlyBlock(raw []byte, blockType string) (*pem.Block, bool) {
	trimmed := bytes.TrimLeft(raw, " \t\r\n")
	if !bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) || bytes.Count(raw, []byte("-----BEGIN")) != 1 {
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
		return nil, errPrivateKey
	}
	key, ok := parseOneAsymmetricKey(block.Bytes)
	if !ok {
		return nil, errPrivateKey
	}
	return key, nil
}

var errPrivateKey = fmt.Errorf("%w: private_key_file must hold exactly one unencrypted PKCS#8 Ed25519 private key", ErrIdentity)

// oidEd25519 is id-Ed25519 (RFC 8410).
var oidEd25519 = asn1.ObjectIdentifier{1, 3, 101, 112}

// parseOneAsymmetricKey reads an Ed25519 PKCS#8 key (RFC 5958
// OneAsymmetricKey, RFC 8410 section 7) and admits it only when every byte
// is consumed:
//
//	SEQUENCE {
//	  INTEGER version            -- 0, or 1 exactly when publicKey is present
//	  SEQUENCE { OID id-Ed25519 } -- parameters absent
//	  OCTET STRING { OCTET STRING (32-byte seed) }
//	  [0] attributes OPTIONAL     -- SET OF SEQUENCE { OID, SET OF ANY }
//	  [1] publicKey OPTIONAL      -- BIT STRING, the seed's public key
//	}
//
// encoding/asn1's struct decoding, which x509.ParsePKCS8PrivateKey uses,
// ignores bytes after a structure and extra elements inside one, so each
// element is read here in order and every level must end where its last
// element does. Unmarshal itself refuses non-minimal lengths and integers.
func parseOneAsymmetricKey(der []byte) (ed25519.PrivateKey, bool) {
	outer, ok := onlyElement(der)
	if !ok || outer.Class != asn1.ClassUniversal || outer.Tag != asn1.TagSequence || !outer.IsCompound {
		return nil, false
	}
	body := outer.Bytes
	var version int
	body, err := asn1.Unmarshal(body, &version)
	if err != nil || (version != 0 && version != 1) {
		return nil, false
	}
	var algorithm asn1.RawValue
	if body, err = asn1.Unmarshal(body, &algorithm); err != nil ||
		algorithm.Class != asn1.ClassUniversal || algorithm.Tag != asn1.TagSequence || !algorithm.IsCompound {
		return nil, false
	}
	var oid asn1.ObjectIdentifier
	if rest, err := asn1.Unmarshal(algorithm.Bytes, &oid); err != nil || len(rest) != 0 || !oid.Equal(oidEd25519) {
		return nil, false
	}
	var wrapped, seed []byte
	if body, err = asn1.Unmarshal(body, &wrapped); err != nil {
		return nil, false
	}
	if rest, err := asn1.Unmarshal(wrapped, &seed); err != nil || len(rest) != 0 || len(seed) != ed25519.SeedSize {
		return nil, false
	}
	key := ed25519.NewKeyFromSeed(seed)
	var next asn1.RawValue
	if len(body) != 0 {
		if body, err = asn1.Unmarshal(body, &next); err != nil {
			return nil, false
		}
		if next.Class == asn1.ClassContextSpecific && next.Tag == 0 && next.IsCompound {
			if !wellFormedAttributes(next.Bytes) {
				return nil, false
			}
			next = asn1.RawValue{}
			if len(body) != 0 {
				if body, err = asn1.Unmarshal(body, &next); err != nil {
					return nil, false
				}
			}
		}
	}
	hasPublicKey := next.FullBytes != nil
	if hasPublicKey {
		public := key.Public().(ed25519.PublicKey)
		if next.Class != asn1.ClassContextSpecific || next.Tag != 1 || next.IsCompound ||
			len(next.Bytes) != 1+ed25519.PublicKeySize || next.Bytes[0] != 0 || !bytes.Equal(next.Bytes[1:], public) {
			return nil, false
		}
	}
	if len(body) != 0 || hasPublicKey != (version == 1) {
		return nil, false
	}
	return key, true
}

// wellFormedAttributes holds the contents of [0] attributes to SET OF
// Attribute, each SEQUENCE { OID, SET OF ANY } and nothing more.
func wellFormedAttributes(contents []byte) bool {
	for len(contents) != 0 {
		var attribute asn1.RawValue
		var err error
		if contents, err = asn1.Unmarshal(contents, &attribute); err != nil ||
			attribute.Class != asn1.ClassUniversal || attribute.Tag != asn1.TagSequence || !attribute.IsCompound {
			return false
		}
		var oid asn1.ObjectIdentifier
		rest, err := asn1.Unmarshal(attribute.Bytes, &oid)
		if err != nil {
			return false
		}
		values, ok := onlyElement(rest)
		if !ok || values.Class != asn1.ClassUniversal || values.Tag != asn1.TagSet || !values.IsCompound {
			return false
		}
		for inner := values.Bytes; len(inner) != 0; {
			var value asn1.RawValue
			if inner, err = asn1.Unmarshal(inner, &value); err != nil {
				return false
			}
		}
	}
	return true
}

// onlyElement reads one DER element that fills der.
func onlyElement(der []byte) (asn1.RawValue, bool) {
	var element asn1.RawValue
	rest, err := asn1.Unmarshal(der, &element)
	return element, err == nil && len(rest) == 0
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
