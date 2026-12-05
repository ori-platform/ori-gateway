// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package broker

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mqttsrv "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/listeners"
	"github.com/mochi-mqtt/server/v2/packets"

	"github.com/ori-platform/ori-gateway/internal/mochitest"
)

// connectRecorder records every CONNECT the broker authenticates.
type connectRecorder struct {
	mqttsrv.HookBase
	mu       sync.Mutex
	connects []packets.ConnectParams
}

func (h *connectRecorder) ID() string { return "connect-recorder" }

func (h *connectRecorder) Provides(b byte) bool {
	return b == mqttsrv.OnConnectAuthenticate || b == mqttsrv.OnACLCheck
}

func (h *connectRecorder) OnConnectAuthenticate(_ *mqttsrv.Client, pk packets.Packet) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.connects = append(h.connects, pk.Connect)
	return true
}

func (h *connectRecorder) OnACLCheck(*mqttsrv.Client, string, bool) bool { return true }

func (h *connectRecorder) seen() []packets.ConnectParams {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]packets.ConnectParams(nil), h.connects...)
}

// startRecordingBroker starts an embedded broker on loopback, over TLS when
// serverTLS is set, and returns its host:port.
func startRecordingBroker(t *testing.T, serverTLS *tls.Config) (*connectRecorder, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	srv := mqttsrv.New(&mqttsrv.Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	recorder := &connectRecorder{}
	if err := srv.AddHook(recorder, nil); err != nil {
		t.Fatal(err)
	}
	tcp := listeners.NewTCP(listeners.Config{ID: "recording", Address: addr, TLSConfig: serverTLS})
	if err := srv.AddListener(tcp); err != nil {
		t.Fatal(err)
	}
	if err := srv.Serve(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mochitest.Close(t, srv, tcp) })
	return recorder, addr
}

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTestCA(t *testing.T, name string) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return testCA{cert: cert, key: key, pool: pool}
}

// serverTLS is a broker certificate the CA issues for 127.0.0.1 alone.
func (ca testCA) serverTLS(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "broker"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:    x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
}

// connectionSeq numbers the clients connectWith makes.
var connectionSeq atomic.Int64

func connectWith(t *testing.T, opts Options) error {
	t.Helper()
	// Each connection its own client ID: two connected clients sharing one
	// take the session from each other, reconnecting and sending CONNECTs
	// until the broker closes.
	opts.ClientID = fmt.Sprintf("connection-test-%d", connectionSeq.Add(1))
	opts.ReconnectInitial = 50 * time.Millisecond
	client, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = client.Connect(ctx)
	if err == nil {
		t.Cleanup(func() { _ = client.Disconnect(context.Background()) })
	}
	return err
}

// TestConnectCarriesCredentialsByteForByte: the CONNECT carries the user name
// and the password exactly as given, nothing trimmed or encoded, and with no
// credentials it carries neither.
func TestConnectCarriesCredentialsByteForByte(t *testing.T) {
	recorder, addr := startRecordingBroker(t, nil)
	password := []byte(" pass:word@%2F\t ")
	if err := connectWith(t, Options{BrokerURL: "tcp://" + addr, Username: "ori-gateway", Password: password}); err != nil {
		t.Fatalf("connect: %v", err)
	}
	if err := connectWith(t, Options{BrokerURL: "tcp://" + addr}); err != nil {
		t.Fatalf("anonymous connect: %v", err)
	}
	seen := recorder.seen()
	if len(seen) != 2 {
		t.Fatalf("broker authenticated %d CONNECTs, want 2", len(seen))
	}
	if !seen[0].UsernameFlag || string(seen[0].Username) != "ori-gateway" || !seen[0].PasswordFlag || !bytes.Equal(seen[0].Password, password) {
		t.Fatalf("CONNECT credentials = %q/%q, want the configured bytes", seen[0].Username, seen[0].Password)
	}
	if seen[1].UsernameFlag || seen[1].PasswordFlag || len(seen[1].Username) != 0 || len(seen[1].Password) != 0 {
		t.Fatalf("anonymous CONNECT carried credentials: %+v", seen[1])
	}
}

// TestTLSBrokerFailingVerificationReceivesNoConnect: under a bundle that does
// not trust the broker, or for a host its certificate does not name, the
// connection is refused in the handshake and the broker never receives a
// CONNECT, so it never learns the credentials. Under the right bundle it
// connects.
func TestTLSBrokerFailingVerificationReceivesNoConnect(t *testing.T) {
	brokerCA := newTestCA(t, "broker CA")
	otherCA := newTestCA(t, "other CA")
	recorder, addr := startRecordingBroker(t, brokerCA.serverTLS(t))
	url := "mqtts://" + addr
	creds := Options{BrokerURL: url, Username: "ori-gateway", Password: []byte("canary-broker-password")}

	untrusted := creds
	untrusted.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: "127.0.0.1", RootCAs: otherCA.pool}
	if err := connectWith(t, untrusted); err == nil {
		t.Fatal("connected to a broker the configured bundle does not trust")
	}
	wrongName := creds
	wrongName.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: "broker.site.example", RootCAs: brokerCA.pool}
	if err := connectWith(t, wrongName); err == nil {
		t.Fatal("connected to a broker whose certificate does not name the endpoint host")
	}
	if seen := recorder.seen(); len(seen) != 0 {
		t.Fatalf("a broker that failed verification received %d CONNECTs", len(seen))
	}

	trusted := creds
	trusted.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: "127.0.0.1", RootCAs: brokerCA.pool}
	if err := connectWith(t, trusted); err != nil {
		t.Fatalf("connect under the broker's own CA: %v", err)
	}
	if seen := recorder.seen(); len(seen) != 1 || !bytes.Equal(seen[0].Password, []byte("canary-broker-password")) {
		t.Fatalf("verified broker saw %d CONNECTs", len(seen))
	}
}

// TestNoConnectionGoesThroughAnEnvironmentProxy: a proxy set in the
// environment is never consulted. A plaintext loopback connection, which
// carries the password in the clear, and a TLS one both reach the broker
// directly, and the proxy receives nothing. The connections are made in a
// child process of this test binary, whose environment names the proxy: the
// proxy setting is read once per process, so an earlier test in this one
// could have cached it as unset.
func TestNoConnectionGoesThroughAnEnvironmentProxy(t *testing.T) {
	if os.Getenv(proxyProbeEnv) != "" {
		proxyProbe(t)
		return
	}
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var proxied sync.WaitGroup
	var hits atomic.Int32
	proxied.Go(func() {
		for {
			conn, err := proxyLn.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			_ = conn.Close()
		}
	})
	t.Cleanup(func() { _ = proxyLn.Close(); proxied.Wait() })
	proxy := "socks5://" + proxyLn.Addr().String()
	cmd := exec.Command(os.Args[0], "-test.run=^TestNoConnectionGoesThroughAnEnvironmentProxy$", "-test.count=1")
	cmd.Env = append(os.Environ(), proxyProbeEnv+"=1", "ALL_PROXY="+proxy, "all_proxy="+proxy)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the connections under an environment proxy failed: %v\n%s", err, out)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("the environment proxy received %d connections", n)
	}
}

const proxyProbeEnv = "ORI_GATEWAY_PROXY_PROBE"

// proxyProbe runs in the child: it connects over plaintext and over TLS, with
// the proxy in its environment, and fails unless both reach their broker.
func proxyProbe(t *testing.T) {
	plain, plainAddr := startRecordingBroker(t, nil)
	if err := connectWith(t, Options{BrokerURL: "tcp://" + plainAddr, Username: "ori-gateway", Password: []byte("canary-broker-password")}); err != nil {
		t.Fatalf("plaintext connect: %v", err)
	}
	ca := newTestCA(t, "broker CA")
	secure, secureAddr := startRecordingBroker(t, ca.serverTLS(t))
	if err := connectWith(t, Options{
		BrokerURL: "mqtts://" + secureAddr, Username: "ori-gateway", Password: []byte("canary-broker-password"),
		TLS: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: "127.0.0.1", RootCAs: ca.pool},
	}); err != nil {
		t.Fatalf("TLS connect: %v", err)
	}
	if len(plain.seen()) != 1 || len(secure.seen()) != 1 {
		t.Fatal("a connection did not reach its broker directly")
	}
}
