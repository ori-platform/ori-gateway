// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package transportsec holds the gateway's transport-security/v1 policy, as
// gateway-config/v2 *Transport security* gives it, and builds every TLS
// client configuration the gateway uses from it.
//
// Every link class the gateway is the client on (gateway.broker,
// gateway.evidence_courier, gateway.alert_delivery, gateway.weekly_report,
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
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = ClientConfig(roots, "")
	return &http.Client{Timeout: timeout, Transport: transport}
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

// refusedGODEBUGPrefixes name the GODEBUG settings that change, in the
// standard library, which groups, cipher suites or protocol versions a TLS
// client offers, or how a certificate is verified.
var refusedGODEBUGPrefixes = []string{"tls", "fips140", "x509"}

// CheckGODEBUG refuses a GODEBUG value that names a setting beginning with
// tls, fips140 or x509, whatever its value: the policy and the trust come
// from the release and the configuration, never from the environment. The
// value is read as the Go runtime reads it, comma-separated key=value
// entries, and an entry with no '=' names nothing. The refusal names the
// key, never its value.
func CheckGODEBUG(godebug string) error {
	for entry := range strings.SplitSeq(godebug, ",") {
		key, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		for _, prefix := range refusedGODEBUGPrefixes {
			if strings.HasPrefix(key, prefix) {
				return fmt.Errorf("GODEBUG sets %s, which can change the TLS policy or certificate verification; unset it", key)
			}
		}
	}
	return nil
}
