// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package transportsectest is the probe kit for transport-security/v1's
// conformance tests: a private test CA, TLS servers that record each
// ClientHello's groups and each completed session's group, and a TCP proxy
// that acts as an active attacker on the ClientHello. Only tests import it.
package transportsectest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// CA is a private certificate authority that no platform store holds.
type CA struct {
	Cert *x509.Certificate
	PEM  []byte
	Pool *x509.CertPool
	key  *ecdsa.PrivateKey
}

// NewCA makes a CA named name.
func NewCA(t testing.TB, name string) CA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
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
	return CA{Cert: cert, PEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), Pool: pool, key: key}
}

// Leaf issues a P-256 server certificate for localhost and 127.0.0.1.
func (ca CA) Leaf(t testing.TB) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "probe server"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.Cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// Profile is what a probe server accepts.
type Profile struct {
	Name string
	// Groups the server accepts; empty takes the library's defaults.
	Groups     []tls.CurveID
	MinVersion uint16
	MaxVersion uint16
	// FailFirst refuses the first n handshakes once their ClientHello is
	// recorded.
	FailFirst int
}

var (
	// HybridOnly accepts only X25519MLKEM768, over TLS 1.3.
	HybridOnly = Profile{Name: "hybrid only", Groups: []tls.CurveID{tls.X25519MLKEM768}, MinVersion: tls.VersionTLS13}
	// X25519Only accepts only x25519.
	X25519Only = Profile{Name: "x25519 only", Groups: []tls.CurveID{tls.X25519}}
	// P256Only accepts only secp256r1.
	P256Only = Profile{Name: "secp256r1 only", Groups: []tls.CurveID{tls.CurveP256}}
	// P521Only accepts only secp521r1, which no gateway class offers.
	P521Only = Profile{Name: "secp521r1 only", Groups: []tls.CurveID{tls.CurveP521}}
	// P384Only accepts only secp384r1, which no gateway class offers.
	P384Only = Profile{Name: "secp384r1 only", Groups: []tls.CurveID{tls.CurveP384}}
	// TLS12P256 accepts only TLS 1.2 with secp256r1.
	TLS12P256 = Profile{Name: "TLS 1.2 only, secp256r1", Groups: []tls.CurveID{tls.CurveP256}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	// HybridAndClassical accepts the hybrid and x25519, as a mainstream
	// server does.
	HybridAndClassical = Profile{Name: "hybrid and x25519", Groups: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
)

// Recorder holds the ClientHellos a probe server saw.
type Recorder struct {
	mu     sync.Mutex
	hellos [][]tls.CurveID
}

// Hellos returns the supported groups of each ClientHello, in order.
func (r *Recorder) Hellos() [][]tls.CurveID {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.hellos)
}

// ErrRefusedByProfile is the server's refusal of a handshake under FailFirst.
var ErrRefusedByProfile = errors.New("probe server refuses this handshake")

// ServerConfig returns a server configuration presenting cert under p, and
// the recorder it writes to. Whether a handshake succeeded is judged by the
// client, never here.
func ServerConfig(cert tls.Certificate, p Profile) (*tls.Config, *Recorder) {
	rec := &Recorder{}
	config := &tls.Config{
		Certificates:     []tls.Certificate{cert},
		CurvePreferences: slices.Clone(p.Groups),
		MinVersion:       p.MinVersion,
		MaxVersion:       p.MaxVersion,
	}
	config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		rec.mu.Lock()
		rec.hellos = append(rec.hellos, slices.Clone(hello.SupportedCurves))
		n := len(rec.hellos)
		rec.mu.Unlock()
		if n <= p.FailFirst {
			return nil, ErrRefusedByProfile
		}
		return nil, nil
	}
	return config, rec
}

// StartHTTPS starts an HTTPS server on loopback under p that answers 204.
func StartHTTPS(t testing.TB, cert tls.Certificate, p Profile) (string, *Recorder) {
	t.Helper()
	config, rec := ServerConfig(cert, p)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = config
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.URL, rec
}

// ProxyMode is what the attacker does to each connection.
type ProxyMode int

const (
	// PassThrough relays every byte unchanged.
	PassThrough ProxyMode = iota
	// StripHybrid removes X25519MLKEM768 from the ClientHello's
	// supported_groups and its entry from key_share, fixing every length,
	// and relays the rest unchanged.
	StripHybrid
	// DropHybrid closes every connection whose ClientHello offers
	// X25519MLKEM768.
	DropHybrid
)

// Proxy is an active attacker between a client and a server.
type Proxy struct {
	Addr string

	mu       sync.Mutex
	offered  [][]tls.CurveID
	errs     []error
	rewrites int
}

// Offered returns the groups of each ClientHello the proxy read, before any
// rewrite.
func (p *Proxy) Offered() [][]tls.CurveID {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.offered)
}

// Rewrites counts the ClientHellos rewritten and forwarded.
func (p *Proxy) Rewrites() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.rewrites
}

// Errors returns the proxy's own failures, such as a ClientHello it could
// not parse.
func (p *Proxy) Errors() []error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.errs)
}

func (p *Proxy) fail(err error) {
	p.mu.Lock()
	p.errs = append(p.errs, err)
	p.mu.Unlock()
}

// StartProxy listens on loopback and relays each connection to target under
// mode.
func StartProxy(t testing.TB, target string, mode ProxyMode) *Proxy {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{Addr: listener.Addr().String()}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = listener.Close()
		wg.Wait()
	})
	wg.Go(func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			wg.Go(func() { proxy.relay(client, target, mode) })
		}
	})
	return proxy
}

const hybridCodepoint = uint16(tls.X25519MLKEM768)

func (p *Proxy) relay(client net.Conn, target string, mode ProxyMode) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))
	record, err := readRecord(client)
	if err != nil {
		p.fail(fmt.Errorf("read ClientHello record: %w", err))
		return
	}
	groups, err := helloGroups(record)
	if err != nil {
		p.fail(err)
		return
	}
	p.mu.Lock()
	p.offered = append(p.offered, groups)
	p.mu.Unlock()
	hybrid := slices.Contains(groups, tls.X25519MLKEM768)
	switch mode {
	case DropHybrid:
		if hybrid {
			return
		}
	case StripHybrid:
		if hybrid {
			record, err = stripGroup(record, hybridCodepoint)
			if err != nil {
				p.fail(err)
				return
			}
			p.mu.Lock()
			p.rewrites++
			p.mu.Unlock()
		}
	}
	server, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		p.fail(err)
		return
	}
	defer server.Close()
	_ = server.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := server.Write(record); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(server, client); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, server); done <- struct{}{} }()
	<-done
	_ = client.Close()
	_ = server.Close()
	<-done
}

// readRecord reads one TLS record, header included.
func readRecord(r io.Reader) ([]byte, error) {
	header := make([]byte, 5)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, err
	}
	if header[0] != 22 {
		return nil, fmt.Errorf("record type %d is not a handshake", header[0])
	}
	body := make([]byte, binary.BigEndian.Uint16(header[3:5]))
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return append(header, body...), nil
}

// clientHello locates the extensions of the ClientHello that fills record.
// It returns the message and the offset of its extensions' length field.
func clientHello(record []byte) ([]byte, int, error) {
	body := record[5:]
	if len(body) < 4 || body[0] != 1 {
		return nil, 0, errors.New("the record does not start with a ClientHello")
	}
	length := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
	if length != len(body)-4 {
		return nil, 0, errors.New("the ClientHello does not fill exactly one record")
	}
	msg := body[4:]
	at := 2 + 32
	if at >= len(msg) {
		return nil, 0, errors.New("short ClientHello")
	}
	at += 1 + int(msg[at]) // session id
	if at+2 > len(msg) {
		return nil, 0, errors.New("short ClientHello")
	}
	at += 2 + int(binary.BigEndian.Uint16(msg[at:])) // cipher suites
	if at >= len(msg) {
		return nil, 0, errors.New("short ClientHello")
	}
	at += 1 + int(msg[at]) // compression methods
	if at+2 > len(msg) || at+2+int(binary.BigEndian.Uint16(msg[at:])) != len(msg) {
		return nil, 0, errors.New("malformed ClientHello extensions")
	}
	return msg, at, nil
}

type extension struct {
	kind uint16
	data []byte
}

func extensions(msg []byte, at int) ([]extension, error) {
	raw := msg[at+2:]
	var out []extension
	for len(raw) > 0 {
		if len(raw) < 4 {
			return nil, errors.New("truncated extension")
		}
		kind := binary.BigEndian.Uint16(raw)
		size := int(binary.BigEndian.Uint16(raw[2:]))
		if len(raw) < 4+size {
			return nil, errors.New("truncated extension")
		}
		out = append(out, extension{kind: kind, data: raw[4 : 4+size]})
		raw = raw[4+size:]
	}
	return out, nil
}

const (
	extSupportedGroups = 10
	extKeyShare        = 51
)

// helloGroups returns the supported_groups of the ClientHello in record.
func helloGroups(record []byte) ([]tls.CurveID, error) {
	msg, at, err := clientHello(record)
	if err != nil {
		return nil, err
	}
	exts, err := extensions(msg, at)
	if err != nil {
		return nil, err
	}
	for _, ext := range exts {
		if ext.kind != extSupportedGroups {
			continue
		}
		if len(ext.data) < 2 || int(binary.BigEndian.Uint16(ext.data))+2 != len(ext.data) {
			return nil, errors.New("malformed supported_groups")
		}
		var groups []tls.CurveID
		for list := ext.data[2:]; len(list) >= 2; list = list[2:] {
			groups = append(groups, tls.CurveID(binary.BigEndian.Uint16(list)))
		}
		return groups, nil
	}
	return nil, errors.New("the ClientHello has no supported_groups")
}

// stripGroup returns record with group removed from supported_groups and
// key_share, every enclosing length fixed. It fails unless both held it.
func stripGroup(record []byte, group uint16) ([]byte, error) {
	msg, at, err := clientHello(record)
	if err != nil {
		return nil, err
	}
	exts, err := extensions(msg, at)
	if err != nil {
		return nil, err
	}
	removedGroup, removedShare := false, false
	var rebuilt []byte
	for _, ext := range exts {
		data := ext.data
		switch ext.kind {
		case extSupportedGroups:
			var kept []byte
			for list := data[2:]; len(list) >= 2; list = list[2:] {
				if binary.BigEndian.Uint16(list) == group {
					removedGroup = true
					continue
				}
				kept = append(kept, list[:2]...)
			}
			data = binary.BigEndian.AppendUint16(nil, uint16(len(kept)))
			data = append(data, kept...)
		case extKeyShare:
			var kept []byte
			for list := data[2:]; len(list) >= 4; {
				size := 4 + int(binary.BigEndian.Uint16(list[2:]))
				if len(list) < size {
					return nil, errors.New("truncated key share")
				}
				if binary.BigEndian.Uint16(list) == group {
					removedShare = true
				} else {
					kept = append(kept, list[:size]...)
				}
				list = list[size:]
			}
			data = binary.BigEndian.AppendUint16(nil, uint16(len(kept)))
			data = append(data, kept...)
		}
		rebuilt = binary.BigEndian.AppendUint16(rebuilt, ext.kind)
		rebuilt = binary.BigEndian.AppendUint16(rebuilt, uint16(len(data)))
		rebuilt = append(rebuilt, data...)
	}
	if !removedGroup || !removedShare {
		return nil, fmt.Errorf("the ClientHello held the group in supported_groups %v and key_share %v", removedGroup, removedShare)
	}
	newMsg := append(slices.Clone(msg[:at]), binary.BigEndian.AppendUint16(nil, uint16(len(rebuilt)))...)
	newMsg = append(newMsg, rebuilt...)
	out := slices.Clone(record[:5])
	binary.BigEndian.PutUint16(out[3:5], uint16(4+len(newMsg)))
	out = append(out, 1, byte(len(newMsg)>>16), byte(len(newMsg)>>8), byte(len(newMsg)))
	return append(out, newMsg...), nil
}

// Connect makes one handshake to addr (host:port) through a link class's real
// connection path, with peer verification on, and returns the session the
// client completed.
type Connect func(t testing.TB, addr string) (tls.ConnectionState, error)

// Host returns addr's host:port from an https URL or an address.
func Host(t testing.TB, rawURL string) string {
	t.Helper()
	if host, ok := strings.CutPrefix(rawURL, "https://"); ok {
		return host
	}
	return rawURL
}

// CaptureOffer starts a server that accepts the hybrid and x25519 under a
// certificate from a CA no platform store holds, calls connect, and returns
// the ClientHellos the server saw and connect's error. For a class whose
// path trusts only the platform store, the error is the verification
// failure: the offer is sent before any certificate is seen.
func CaptureOffer(t testing.TB, connect func(addr string) error) ([][]tls.CurveID, error) {
	t.Helper()
	ca := NewCA(t, "unrelated probe CA")
	url, rec := StartHTTPS(t, ca.Leaf(t), HybridAndClassical)
	err := connect(Host(t, url))
	return rec.Hellos(), err
}

// RunOfferProbes runs transport-security/v1's offer-mode conformance probes
// through connect, whose path trusts ca. want is the release's offer.
func RunOfferProbes(t *testing.T, ca CA, want []tls.CurveID, connect Connect) {
	leaf := ca.Leaf(t)
	succeeds := func(t *testing.T, p Profile, version uint16, group tls.CurveID) {
		t.Helper()
		url, rec := StartHTTPS(t, leaf, p)
		state, err := connect(t, Host(t, url))
		if err != nil {
			t.Fatalf("handshake against a %s server failed: %v", p.Name, err)
		}
		if state.Version != version || state.CurveID != group {
			t.Fatalf("negotiated version %#x group %v, want %#x %v", state.Version, state.CurveID, version, group)
		}
		assertOffers(t, rec.Hellos(), want, 1)
	}
	refused := func(t *testing.T, p Profile) {
		t.Helper()
		url, rec := StartHTTPS(t, leaf, p)
		state, err := connect(t, Host(t, url))
		if err == nil {
			t.Fatalf("handshake against a %s server succeeded with group %v", p.Name, state.CurveID)
		}
		assertOffers(t, rec.Hellos(), want, 1)
	}

	t.Run("the offer is exactly the policy, hybrid first", func(t *testing.T) {
		succeeds(t, HybridAndClassical, tls.VersionTLS13, tls.X25519MLKEM768)
	})
	t.Run("a hybrid-only server negotiates the hybrid", func(t *testing.T) {
		succeeds(t, HybridOnly, tls.VersionTLS13, tls.X25519MLKEM768)
	})
	t.Run("an x25519-only server is accepted in offer mode", func(t *testing.T) {
		succeeds(t, X25519Only, tls.VersionTLS13, tls.X25519)
	})
	t.Run("a secp256r1-only server is accepted in offer mode", func(t *testing.T) {
		succeeds(t, P256Only, tls.VersionTLS13, tls.CurveP256)
	})
	t.Run("a TLS 1.2-only secp256r1 server is accepted in offer mode", func(t *testing.T) {
		succeeds(t, TLS12P256, tls.VersionTLS12, tls.CurveP256)
	})
	t.Run("a secp521r1-only server is refused", func(t *testing.T) {
		refused(t, P521Only)
	})
	t.Run("a secp384r1-only server is refused", func(t *testing.T) {
		refused(t, P384Only)
	})
	t.Run("the attacker's relay is transparent when it rewrites nothing", func(t *testing.T) {
		url, _ := StartHTTPS(t, leaf, HybridAndClassical)
		proxy := StartProxy(t, Host(t, url), PassThrough)
		state, err := connect(t, proxy.Addr)
		if err != nil || state.CurveID != tls.X25519MLKEM768 {
			t.Fatalf("through a pass-through relay: group %v, error %v", state.CurveID, err)
		}
	})
	t.Run("an attacker that strips the hybrid from the ClientHello is refused", func(t *testing.T) {
		url, rec := StartHTTPS(t, leaf, HybridAndClassical)
		proxy := StartProxy(t, Host(t, url), StripHybrid)
		state, err := connect(t, proxy.Addr)
		if err == nil {
			t.Fatalf("a ClientHello stripped of the hybrid yielded a session under %v", state.CurveID)
		}
		if errs := proxy.Errors(); len(errs) != 0 {
			t.Fatalf("the attacker failed on its own: %v", errs)
		}
		if proxy.Rewrites() == 0 {
			t.Fatal("the attacker rewrote no ClientHello")
		}
		assertOffers(t, proxy.Offered(), want, 1)
		// The server saw the rewritten offer, so the refusal is the
		// transcript's, not a relay fault.
		stripped := slices.DeleteFunc(slices.Clone(want), func(g tls.CurveID) bool { return g == tls.X25519MLKEM768 })
		hellos := rec.Hellos()
		if len(hellos) != 1 || !slices.Equal(hellos[0], stripped) {
			t.Fatalf("the server saw %v, want the offer without the hybrid", hellos)
		}
	})
	t.Run("an attacker that drops every hybrid offer never yields a session", func(t *testing.T) {
		url, rec := StartHTTPS(t, leaf, HybridAndClassical)
		proxy := StartProxy(t, Host(t, url), DropHybrid)
		const attempts = 3
		for i := range attempts {
			if state, err := connect(t, proxy.Addr); err == nil {
				t.Fatalf("attempt %d yielded a session under %v", i+1, state.CurveID)
			}
		}
		assertOffers(t, proxy.Offered(), want, attempts)
		if hellos := rec.Hellos(); len(hellos) != 0 {
			t.Fatalf("a ClientHello reached the server past the attacker: %v", hellos)
		}
	})
	t.Run("a retry after a failed handshake makes the same offer", func(t *testing.T) {
		p := HybridAndClassical
		p.Name, p.FailFirst = "first-handshake-refusing", 1
		url, rec := StartHTTPS(t, leaf, p)
		if _, err := connect(t, Host(t, url)); err == nil {
			t.Fatal("the server's refusal of the first handshake did not fail it")
		}
		state, err := connect(t, Host(t, url))
		if err != nil || state.CurveID != tls.X25519MLKEM768 {
			t.Fatalf("the retry: group %v, error %v", state.CurveID, err)
		}
		assertOffers(t, rec.Hellos(), want, 2)
	})
}

// assertOffers fails unless there are exactly n ClientHellos and each
// offered exactly want, in order.
func assertOffers(t testing.TB, hellos [][]tls.CurveID, want []tls.CurveID, n int) {
	t.Helper()
	if len(hellos) != n {
		t.Fatalf("saw %d ClientHellos, want %d: %v", len(hellos), n, hellos)
	}
	for i, groups := range hellos {
		if !slices.Equal(groups, want) {
			t.Fatalf("ClientHello %d offered %v, want exactly %v", i+1, groups, want)
		}
	}
}

// AssertCapturedOffer fails unless CaptureOffer saw a ClientHello, each one
// offering exactly the release's groups, and the client refused the
// server's certificate, which no trust it holds certifies.
func AssertCapturedOffer(t testing.TB, hellos [][]tls.CurveID, err error) {
	t.Helper()
	AssertOffered(t, hellos)
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("the client did not refuse an unknown CA: %v", err)
	}
}

// AssertOffered fails unless there is a ClientHello and each offered exactly
// the release's groups, in order.
func AssertOffered(t testing.TB, hellos [][]tls.CurveID) {
	t.Helper()
	if len(hellos) == 0 {
		t.Fatal("the server saw no ClientHello")
	}
	assertOffers(t, hellos, []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}, len(hellos))
}
