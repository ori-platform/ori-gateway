// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package transportsec_test

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/transportsec"
	"github.com/ori-platform/ori-gateway/internal/transportsec/transportsectest"
)

// release is gateway-config/v2 Transport security's initial policy, written
// out here independently of the package under test.
var release = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}

func TestThePolicyIsTheRelease(t *testing.T) {
	if got := transportsec.Groups(); !slices.Equal(got, release) {
		t.Fatalf("Groups() = %v, want %v", got, release)
	}
	if transportsec.MinVersion != tls.VersionTLS12 {
		t.Fatalf("MinVersion = %#x, want TLS 1.2", transportsec.MinVersion)
	}
	ca := transportsectest.NewCA(t, "policy CA")
	config := transportsec.ClientConfig(ca.Pool, "broker.site.example")
	if !slices.Equal(config.CurvePreferences, release) || config.MinVersion != tls.VersionTLS12 || config.MaxVersion != 0 {
		t.Fatalf("ClientConfig: groups %v, versions %#x-%#x", config.CurvePreferences, config.MinVersion, config.MaxVersion)
	}
	if config.RootCAs != ca.Pool || config.ServerName != "broker.site.example" || config.InsecureSkipVerify {
		t.Fatal("ClientConfig changed the trust it was given")
	}
	// Each configuration is the caller's own: changing one changes no other.
	config.CurvePreferences[0] = tls.CurveP521
	if again := transportsec.ClientConfig(nil, ""); !slices.Equal(again.CurvePreferences, release) || again.RootCAs != nil {
		t.Fatalf("a later configuration is %v", again.CurvePreferences)
	}
}

func TestNewHTTPClientLeavesTheLibraryDefaultsAlone(t *testing.T) {
	ca := transportsectest.NewCA(t, "http CA")
	client := transportsec.NewHTTPClient(7*time.Second, ca.Pool)
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport == http.DefaultTransport {
		t.Fatalf("the client's transport is %T, not its own", client.Transport)
	}
	if client.Timeout != 7*time.Second {
		t.Fatalf("timeout = %v", client.Timeout)
	}
	config := transport.TLSClientConfig
	if config == nil || !slices.Equal(config.CurvePreferences, release) || config.MinVersion != tls.VersionTLS12 || config.RootCAs != ca.Pool {
		t.Fatalf("the transport's TLS configuration is %+v", config)
	}
	// Cloning the default transport sets up its HTTP/2 support, which gives
	// it a TLS configuration of its own; the policy and trust never reach it.
	if def := http.DefaultTransport.(*http.Transport).TLSClientConfig; def != nil && (def == config || def.CurvePreferences != nil || def.RootCAs != nil || def.MinVersion != 0) {
		t.Fatalf("the library's default transport took the policy or trust: %+v", def)
	}
	if http.DefaultClient.Transport != nil {
		t.Fatal("the library's default client was changed")
	}
}

func TestDialRefusesAMissingConfiguration(t *testing.T) {
	if _, err := transportsec.Dial(&net.Dialer{Timeout: time.Second}, "127.0.0.1:1", nil); !errors.Is(err, transportsec.ErrNoConfig) {
		t.Fatalf("Dial(nil config) = %v, want ErrNoConfig", err)
	}
}

// dialConnect is the broker's path: transportsec.Dial under ClientConfig.
func dialConnect(ca transportsectest.CA) transportsectest.Connect {
	return func(t testing.TB, addr string) (tls.ConnectionState, error) {
		conn, err := transportsec.Dial(&net.Dialer{Timeout: 5 * time.Second}, addr, transportsec.ClientConfig(ca.Pool, "127.0.0.1"))
		if err != nil {
			return tls.ConnectionState{}, err
		}
		defer conn.Close()
		return conn.(*tls.Conn).ConnectionState(), nil
	}
}

// httpConnect is every HTTPS class's path: one NewHTTPClient, reused across
// calls as each class reuses its own.
func httpConnect(ca transportsectest.CA) transportsectest.Connect {
	client := transportsec.NewHTTPClient(5*time.Second, ca.Pool)
	return func(t testing.TB, addr string) (tls.ConnectionState, error) {
		resp, err := client.Get("https://" + addr + "/")
		if err != nil {
			return tls.ConnectionState{}, err
		}
		defer resp.Body.Close()
		client.CloseIdleConnections()
		return *resp.TLS, nil
	}
}

// TestEveryClassOffersThePolicy runs the offer-mode probes through the
// helper-built configuration of each link class.
func TestEveryClassOffersThePolicy(t *testing.T) {
	ca := transportsectest.NewCA(t, "class CA")
	for _, class := range []struct {
		name    string
		connect transportsectest.Connect
	}{
		{"gateway.broker", dialConnect(ca)},
		{"gateway.evidence_courier", httpConnect(ca)},
		{"gateway.alert_delivery", httpConnect(ca)},
		{"gateway.weekly_report", httpConnect(ca)},
		{"gateway.cloud_llm", httpConnect(ca)},
		{"gateway.gemini", httpConnect(ca)},
		{"gateway.llama_cpp", httpConnect(ca)},
		{"gateway.webhook_forward", httpConnect(ca)},
	} {
		t.Run(class.name, func(t *testing.T) {
			transportsectest.RunOfferProbes(t, ca, release, class.connect)
		})
	}
}
