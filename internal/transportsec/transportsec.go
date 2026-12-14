// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package transportsec holds the gateway's transport-security/v1 policy, as
// gateway-config/v3 *Transport security* gives it, and builds every TLS
// client configuration the gateway uses from it.
//
// The gateway is the server on one class, gateway.lan_app, under
// gateway-config/v3: the same groups in the same order, over TLS 1.3 only,
// with an Ed25519 server certificate and a required Ed25519 client
// certificate of any issuer (lan-app-api/v1 Gateway authentication and
// transport). LanAppListener is the only way to serve it.
//
// Every link class the gateway is the client on (gateway.broker,
// gateway.evidence_courier, gateway.alert_delivery, gateway.cloud_hop,
// gateway.cloud_llm, gateway.gemini, gateway.llama_cpp and
// gateway.webhook_forward) is at generation 1, in offer mode, with the
// groups X25519MLKEM768, x25519 and secp256r1, in that order, over TLS 1.2 or
// later. The policy comes from the release alone: no setting selects a group,
// a mode or a protocol version, and this version takes no policy update.
//
// Trust is the caller's: a configuration carries the roots and server name it
// is given, and verification is never weakened here.
package transportsec

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

// MinVersion is the lowest protocol version any gateway link class uses. In
// offer mode that is TLS 1.2.
const MinVersion = tls.VersionTLS12

// Groups returns the key-exchange groups every gateway link class offers, in
// preference order: the hybrid first, then the classical groups. The slice is
// the caller's own.
//
// The list is set on every configuration because the TLS library's default
// list holds groups outside transport-security/v1's table, such as
// secp521r1. Go offers the configured groups in its own preference order,
// which puts these three in exactly this order.
func Groups() []tls.CurveID {
	return []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}
}

// ClientConfig returns a client configuration under the policy. roots, when
// not nil, is the only trust extended to the server's certificate, in place
// of the platform's store; serverName, when not empty, is the name verified.
// Every call returns a new configuration, so a retry is made under the same
// policy, never a reduced one.
func ClientConfig(roots *x509.CertPool, serverName string) *tls.Config {
	return &tls.Config{
		MinVersion:       MinVersion,
		CurvePreferences: Groups(),
		RootCAs:          roots,
		ServerName:       serverName,
	}
}

// NewHTTPClient returns an HTTP client whose transport is a copy of the
// standard library's default transport with ClientConfig(roots, "") as its
// TLS configuration. timeout is the client's request timeout; zero sets none.
// Neither http.DefaultTransport nor http.DefaultClient is changed.
func NewHTTPClient(timeout time.Duration, roots *x509.CertPool) *http.Client {
	return &http.Client{Timeout: timeout, Transport: newTransport(roots)}
}

// NewHTTP1Client is NewHTTPClient for a link class whose contract names
// HTTP/1.1 alone, gateway.cloud_hop (gateway-cloud-hop/v1 *Endpoint*): its
// transport offers and speaks HTTP/1.1 only, never HTTP/2, under the same
// TLS configuration.
func NewHTTP1Client(timeout time.Duration, roots *x509.CertPool) *http.Client {
	transport := newTransport(roots)
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	transport.Protocols = &protocols
	return &http.Client{Timeout: timeout, Transport: transport}
}

// newTransport is a copy of the default transport with ClientConfig(roots,
// "") as its TLS configuration.
func newTransport(roots *x509.CertPool) *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = ClientConfig(roots, "")
	return transport
}

// ErrNoConfig refuses a TLS dial that carries no configuration, which would
// take the library's default groups.
var ErrNoConfig = errors.New("transportsec: a TLS dial needs a configuration under the transport policy")

// Dial opens a TLS connection to address over TCP under config, completing
// the handshake before it returns. A nil config is refused, never replaced
// by the library's defaults.
func Dial(dialer *net.Dialer, address string, config *tls.Config) (net.Conn, error) {
	if config == nil {
		return nil, ErrNoConfig
	}
	return tls.DialWithDialer(dialer, "tcp", address, config)
}

// netdnsDebugs reports whether a netdns value sets a debug level: a part,
// either side of its '+', that is a number other than zero, read as the net
// package reads it, by its leading digits.
func netdnsDebugs(value string) bool {
	for part := range strings.SplitSeq(value, "+") {
		i := 0
		for i < len(part) && part[i] >= '0' && part[i] <= '9' {
			i++
		}
		if strings.Trim(part[:i], "0") != "" {
			return true
		}
	}
	return false
}

// refusedGODEBUGPrefixes name the GODEBUG settings that the start refuses.
// They fall in two groups, each held for its own reason:
//
//   - tls and fips140 change which groups, cipher suites or protocol
//     versions a TLS link offers or accepts; the release policy comes from
//     transport-security/v1 (Sources), never from the environment.
//   - x509, rsa and crypto reach certificate verification and the keys and
//     randomness it relies on; gateway-config/v2 (Broker connection) lets no
//     setting disable either check and admits no trust but the configured
//     one, and the gateway applies that, as its own conformance choice,
//     wherever it verifies a certificate.
//
// dataindependenttiming, the one setting of a crypto package outside both
// prefixes' reach, changes neither; it is refused so that every setting of
// a crypto package is, and a test reads the running toolchain's table of
// settings to hold that.
var refusedGODEBUGPrefixes = []string{"tls", "fips140", "x509", "rsa", "crypto", "dataindependenttiming"}

// CheckGODEBUG refuses a GODEBUG value that names a setting beginning with
// one of refusedGODEBUGPrefixes, whatever its value. The value is read as
// the Go runtime reads it, comma-separated key=value entries, and an entry
// with no '=' names nothing. The refusal names the key, never its value.
//
// It also refuses the standard library's debug output that writes to stderr
// past the gateway's log path what the gateway must not expose:
//
//   - http2debug logs every HTTP/2 request header, the credentials the
//     gateway sends included. net/http enables it on the text
//     "http2debug=1" or "http2debug=2" anywhere in GODEBUG, not by key, so
//     any GODEBUG holding "http2debug" is refused, whatever surrounds it.
//   - netdns at a debug level of 2 or more prints every host name the
//     resolver looks up, the evidence authority's included; every non-zero
//     level is refused. netdns naming only a resolver ("go" or "cgo"), or
//     level 0, prints nothing and is accepted.
func CheckGODEBUG(godebug string) error {
	if strings.Contains(godebug, "http2debug") {
		return fmt.Errorf("GODEBUG contains http2debug, which can log request headers, credentials included; unset it")
	}
	for entry := range strings.SplitSeq(godebug, ",") {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if key == "netdns" && netdnsDebugs(value) {
			return fmt.Errorf("GODEBUG sets netdns to a debug level, which prints every host name looked up; unset it")
		}
		for _, prefix := range refusedGODEBUGPrefixes {
			if strings.HasPrefix(key, prefix) {
				return fmt.Errorf("GODEBUG sets %s, which can change the TLS policy or certificate verification; unset it", key)
			}
		}
	}
	return nil
}

// LanAppMinVersion is the gateway.lan_app class's protocol version in every
// mode: TLS 1.3 only, as lan-app-api/v1 requires.
const LanAppMinVersion = tls.VersionTLS13

// ed25519SPKIPrefix is the RFC 8410 SubjectPublicKeyInfo DER prefix of an
// Ed25519 public key; the whole SPKI is it and the 32-byte key.
var ed25519SPKIPrefix = []byte{0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00}

// ErrLanAppCertificate refuses a server certificate and key that do not form
// one Ed25519 identity.
var ErrLanAppCertificate = errors.New("transportsec: the gateway.lan_app certificate must hold the Ed25519 public key of its private key")

// errLanAppClient refuses a client certificate the class does not admit.
var errLanAppClient = errors.New("transportsec: gateway.lan_app admits exactly one Ed25519 client certificate")

// LanAppListener serves the gateway.lan_app class on inner: every accepted
// connection is a TLS 1.3 server connection under the release's groups, with
// certificateDER and key as the server's identity, that requires exactly one
// client certificate whose public key is an Ed25519 key in its RFC 8410
// form. The client's issuer is not judged: lan-app-api/v1 admits a
// self-signed certificate, and TLS 1.3's CertificateVerify proves that the
// client holds the certificate's key. The handshake completes on the
// connection's first read or write, under that connection's deadlines.
func LanAppListener(inner net.Listener, certificateDER []byte, key ed25519.PrivateKey) (net.Listener, error) {
	leaf, err := x509.ParseCertificate(certificateDER)
	if err != nil {
		return nil, ErrLanAppCertificate
	}
	public, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok || len(key) != ed25519.PrivateKeySize || !bytes.Equal(public, key.Public().(ed25519.PublicKey)) {
		return nil, ErrLanAppCertificate
	}
	config := &tls.Config{
		MinVersion:       LanAppMinVersion,
		CurvePreferences: Groups(),
		Certificates:     []tls.Certificate{{Certificate: [][]byte{bytes.Clone(certificateDER)}, PrivateKey: key, Leaf: leaf}},
		ClientAuth:       tls.RequireAnyClientCert,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) != 1 {
				return errLanAppClient
			}
			if _, ok := lanAppSPKI(raw[0]); !ok {
				return errLanAppClient
			}
			return nil
		},
	}
	return tls.NewListener(inner, config), nil
}

// lanAppSPKI returns the DER SubjectPublicKeyInfo of a certificate when it
// is exactly an RFC 8410 Ed25519 key.
func lanAppSPKI(der []byte) ([]byte, bool) {
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, false
	}
	spki := certificate.RawSubjectPublicKeyInfo
	if len(spki) != len(ed25519SPKIPrefix)+ed25519.PublicKeySize || !bytes.HasPrefix(spki, ed25519SPKIPrefix) {
		return nil, false
	}
	return bytes.Clone(spki), true
}

// LanAppPeerSPKI returns the exact DER SubjectPublicKeyInfo of the client
// certificate a request on a LanAppListener connection was made under, once
// its handshake completed under the class. A request made otherwise has
// none.
func LanAppPeerSPKI(r *http.Request) ([]byte, bool) {
	state := r.TLS
	if state == nil || !state.HandshakeComplete || state.Version != LanAppMinVersion || len(state.PeerCertificates) != 1 {
		return nil, false
	}
	return lanAppSPKI(state.PeerCertificates[0].Raw)
}
