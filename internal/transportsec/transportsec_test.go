// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package transportsec_test

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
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

// TestNewHTTP1ClientSpeaksHTTP1Only: against a receiver that offers HTTP/2,
// NewHTTP1Client's requests arrive as HTTP/1.1 under the same policy, while
// NewHTTPClient's arrive as HTTP/2, so the receiver does offer it.
func TestNewHTTP1ClientSpeaksHTTP1Only(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Proto-Major", strconv.Itoa(r.ProtoMajor))
		w.WriteHeader(http.StatusNoContent)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	for _, c := range []struct {
		name   string
		client *http.Client
		major  string
	}{
		{"NewHTTP1Client", transportsec.NewHTTP1Client(5*time.Second, roots), "1"},
		{"NewHTTPClient", transportsec.NewHTTPClient(5*time.Second, roots), "2"},
	} {
		resp, err := c.client.Get(server.URL)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		_ = resp.Body.Close()
		if got := resp.Header.Get("X-Proto-Major"); got != c.major || strconv.Itoa(resp.ProtoMajor) != c.major {
			t.Fatalf("%s: the receiver saw HTTP/%s, the client HTTP/%d, want HTTP/%s", c.name, got, resp.ProtoMajor, c.major)
		}
		if resp.TLS == nil || !slices.Contains(release, resp.TLS.CurveID) {
			t.Fatalf("%s: the session is outside the policy", c.name)
		}
	}
}

func TestDialRefusesAMissingConfiguration(t *testing.T) {
	if _, err := transportsec.Dial(&net.Dialer{Timeout: time.Second}, "127.0.0.1:1", nil); !errors.Is(err, transportsec.ErrNoConfig) {
		t.Fatalf("Dial(nil config) = %v, want ErrNoConfig", err)
	}
}

// dialConnect is the broker's path: transportsec.Dial under ClientConfig.
func dialConnect(ca transportsectest.CA) connectFunc {
	return func(t testing.TB, addr string) (tls.ConnectionState, error) {
		conn, err := transportsec.Dial(&net.Dialer{Timeout: 5 * time.Second}, addr, transportsec.ClientConfig(ca.Pool, "127.0.0.1"))
		if err != nil {
			return tls.ConnectionState{}, err
		}
		defer conn.Close()
		return conn.(*tls.Conn).ConnectionState(), nil
	}
}

// httpConnect is every HTTPS class's path: one client from newClient,
// reused across calls as each class reuses its own.
func httpConnect(ca transportsectest.CA, newClient func(time.Duration, *x509.CertPool) *http.Client) connectFunc {
	client := newClient(5*time.Second, ca.Pool)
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
		connect connectFunc
	}{
		{"gateway.broker", dialConnect(ca)},
		{"gateway.evidence_courier", httpConnect(ca, transportsec.NewHTTPClient)},
		{"gateway.alert_delivery", httpConnect(ca, transportsec.NewHTTPClient)},
		{"gateway.cloud_hop", httpConnect(ca, transportsec.NewHTTP1Client)},
		{"gateway.cloud_llm", httpConnect(ca, transportsec.NewHTTPClient)},
		{"gateway.gemini", httpConnect(ca, transportsec.NewHTTPClient)},
		{"gateway.llama_cpp", httpConnect(ca, transportsec.NewHTTPClient)},
		{"gateway.webhook_forward", httpConnect(ca, transportsec.NewHTTPClient)},
	} {
		t.Run(class.name, func(t *testing.T) {
			transportsectest.RunOfferProbes(t, ca, release, class.connect)
		})
	}
}

func TestGODEBUGThatCanChangeThePolicyOrTrustIsRefused(t *testing.T) {
	for _, tc := range []struct {
		godebug string
		key     string
	}{
		{"tlsmlkem=0", "tlsmlkem"},
		{"tlssecpmlkem=0", "tlssecpmlkem"},
		{"fips140=on", "fips140"},
		{"fips140=only", "fips140"},
		{"tlsrsakex=1", "tlsrsakex"},
		{"tls3des=1", "tls3des"},
		{"tls10server=1", "tls10server"},
		{"tlsfoo=1", "tlsfoo"},
		{"x509usefallbackroots=1", "x509usefallbackroots"},
		{"x509sha1=1", "x509sha1"},
		{"x509negativeserial=1", "x509negativeserial"},
		{"x509foo=1", "x509foo"},
		{"http2client=0,tlsmlkem=0", "tlsmlkem"},
		{"tlsmlkem=", "tlsmlkem"},
		{"tlsmlkem=a=b", "tlsmlkem"},
		{"junk,x509sha1=1#bisect", "x509sha1"},
		{"rsa1024min=0", "rsa1024min"},
		{"rsafoo=1", "rsafoo"},
		{"cryptocustomrand=1", "cryptocustomrand"},
		{"cryptofoo=1", "cryptofoo"},
		{"dataindependenttiming=1", "dataindependenttiming"},
	} {
		err := transportsec.CheckGODEBUG(tc.godebug)
		if err == nil || !strings.Contains(err.Error(), tc.key) {
			t.Errorf("CheckGODEBUG(%q) = %v, want a refusal naming %s", tc.godebug, err, tc.key)
			continue
		}
		if err := transportsec.CheckGODEBUG(tc.key + "=canary-7f3a"); err == nil || strings.Contains(err.Error(), "canary-7f3a") {
			t.Errorf("CheckGODEBUG(%s=canary) = %v, want a refusal that never repeats the value", tc.key, err)
		}
	}
	for _, godebug := range []string{
		"",
		"http2client=0",
		"http2client=0,panicnil=1",
		"tlsmlkem",          // no '=': names nothing
		",,",                // empty entries
		"tls",               // no '='
		" tlsmlkem=0",       // the key is " tlsmlkem", which no setting has
		"gotls=1,myx509=1",  // the prefix must begin the key
		"=tlsmlkem",         // an empty key
		"fips14=on,fips=on", // not fips140
	} {
		if err := transportsec.CheckGODEBUG(godebug); err != nil {
			t.Errorf("CheckGODEBUG(%q) = %v, want no refusal", godebug, err)
		}
	}
}

// TestGODEBUGDebugOutputThatExposesWhatTheGatewaySendsIsRefused holds the
// refusal of the standard library's debug output: http2debug wherever its
// text appears, as net/http finds it, and netdns at any debug level. The
// refusal names the setting and never repeats the value.
func TestGODEBUGDebugOutputThatExposesWhatTheGatewaySendsIsRefused(t *testing.T) {
	for _, godebug := range []string{
		"http2debug=1",
		"http2debug=2",
		"foo=http2debug=1",
		"http2client=0,http2debug=1",
		"http2debug=0", // net/http enables only =1 and =2; refused on its text all the same
		"xhttp2debug=1",
		"netdns=1",
		"netdns=2",
		"netdns=go+1",
		"netdns=cgo+2",
		"netdns=2+go",
		"netdns=10",
		"netdns=01",
		"panicnil=1,netdns=go+2",
	} {
		err := transportsec.CheckGODEBUG(godebug)
		if err == nil {
			t.Errorf("CheckGODEBUG(%q) = nil, want a refusal", godebug)
			continue
		}
		setting := "netdns"
		if strings.Contains(godebug, "http2debug") {
			setting = "http2debug"
		}
		if !strings.Contains(err.Error(), setting) || strings.Contains(err.Error(), godebug) {
			t.Errorf("CheckGODEBUG(%q) = %v, want a refusal naming %s and not repeating the value", godebug, err, setting)
		}
	}
	for _, godebug := range []string{
		"netdns=go",
		"netdns=cgo",
		"netdns=0",
		"netdns=go+0",
		"netdns=",
		"netdns",
		"http2=1",
		"debug=1",
		"panicnil=1,http2client=0",
	} {
		if err := transportsec.CheckGODEBUG(godebug); err != nil {
			t.Errorf("CheckGODEBUG(%q) = %v, want no refusal", godebug, err)
		}
	}
}

// reviewedNetSettings are the GODEBUG settings of net and the packages under
// it, net/http included, that CheckGODEBUG accepts, each read and found to
// change neither the groups, cipher suites or versions a link offers nor how
// a certificate is verified, and to write nothing to stderr. A net setting
// missing here fails TestEveryCryptoSettingOfTheToolchainIsRefused until it
// is reviewed. http2debug is refused, and netdns at a debug level.
var reviewedNetSettings = map[string]string{
	"http2client":                 "HTTP/2 negotiation over the same TLS configuration",
	"http2server":                 "the HTTP/2 server",
	"httpcookiemaxnum":            "cookie parsing",
	"httplaxcontentlength":        "Content-Length parsing",
	"httpmuxgo121":                "ServeMux pattern syntax",
	"httpservecontentkeepheaders": "ServeContent error headers",
	"httpservecontentmaxranges":   "ServeContent range limits",
	"multipathtcp":                "whether a dial uses Multipath TCP",
	"netdns":                      "the resolver choice; a debug level, which prints host names, is refused",
	"netedns0":                    "the EDNS0 option on DNS queries",
	"urlmaxqueryparams":           "the URL query parameter limit",
	"urlstrictcolons":             "URL host colon parsing",
}

// TestEveryCryptoSettingOfTheToolchainIsRefused reads the GODEBUG table of
// the toolchain running the test and holds the refusal as a class: every
// setting of crypto or a package under crypto/ is refused, and every
// setting of net or a package under net/ accepted has been reviewed.
func TestEveryCryptoSettingOfTheToolchainIsRefused(t *testing.T) {
	out, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatalf("go env GOROOT: %v", err)
	}
	table := filepath.Join(strings.TrimSpace(string(out)), "src", "internal", "godebugs", "table.go")
	settings, err := readGODEBUGTable(table)
	if err != nil {
		t.Fatalf("read the toolchain's GODEBUG table: %v", err)
	}
	var crypto, http int
	for _, setting := range settings {
		name, pkg := setting.name, setting.pkg
		refused := transportsec.CheckGODEBUG(name+"=1") != nil
		switch {
		case pkg == "crypto" || strings.HasPrefix(pkg, "crypto/"):
			crypto++
			if !refused {
				t.Errorf("GODEBUG %s (package %s) is accepted; every crypto setting must be refused", name, pkg)
			}
		case pkg == "net" || strings.HasPrefix(pkg, "net/"):
			http++
			if _, ok := reviewedNetSettings[name]; !refused && !ok {
				t.Errorf("GODEBUG %s (package %s) is accepted but not reviewed; refuse it or review it into reviewedNetSettings", name, pkg)
			}
		}
	}
	if crypto == 0 || http == 0 {
		t.Fatalf("read %d crypto and %d net settings from %s; the table's format has changed", crypto, http, table)
	}
}

type godebugSetting struct{ name, pkg string }

// readGODEBUGTable parses the toolchain's internal/godebugs table with
// go/parser and returns each entry's Name and Package. It fails on anything
// it cannot read as the table's literal form, rather than skip it: a missing
// All, an element that is not a keyed Info literal, a Name or Package that is
// not a string literal, or an entry without either.
func readGODEBUGTable(path string) ([]godebugSetting, error) {
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		return nil, err
	}
	var all *ast.CompositeLit
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.VAR {
			continue
		}
		for _, spec := range gen.Specs {
			vs := spec.(*ast.ValueSpec)
			for i, name := range vs.Names {
				if name.Name != "All" {
					continue
				}
				if len(vs.Values) != len(vs.Names) {
					return nil, fmt.Errorf("All has no value of its own")
				}
				lit, ok := vs.Values[i].(*ast.CompositeLit)
				if !ok {
					return nil, fmt.Errorf("All is not a composite literal")
				}
				all = lit
			}
		}
	}
	if all == nil {
		return nil, fmt.Errorf("no var All")
	}
	settings := make([]godebugSetting, 0, len(all.Elts))
	for i, elt := range all.Elts {
		lit, ok := elt.(*ast.CompositeLit)
		if !ok {
			return nil, fmt.Errorf("element %d is not a literal", i)
		}
		var setting godebugSetting
		for _, field := range lit.Elts {
			kv, ok := field.(*ast.KeyValueExpr)
			if !ok {
				return nil, fmt.Errorf("element %d has an unkeyed field", i)
			}
			key, ok := kv.Key.(*ast.Ident)
			if !ok {
				return nil, fmt.Errorf("element %d has a field key that is not a name", i)
			}
			if key.Name != "Name" && key.Name != "Package" {
				continue
			}
			value, ok := kv.Value.(*ast.BasicLit)
			if !ok || value.Kind != token.STRING {
				return nil, fmt.Errorf("element %d: %s is not a string literal", i, key.Name)
			}
			text, err := strconv.Unquote(value.Value)
			if err != nil {
				return nil, fmt.Errorf("element %d: %s: %v", i, key.Name, err)
			}
			if key.Name == "Name" {
				setting.name = text
			} else {
				setting.pkg = text
			}
		}
		if setting.name == "" || setting.pkg == "" {
			return nil, fmt.Errorf("element %d lacks a Name or a Package", i)
		}
		settings = append(settings, setting)
	}
	return settings, nil
}

// TestTheGODEBUGTableReaderFailsClosed holds readGODEBUGTable to failing on
// a table it cannot read, never skipping an entry.
func TestTheGODEBUGTableReaderFailsClosed(t *testing.T) {
	dir := t.TempDir()
	for name, src := range map[string]string{
		"no All":             `var Other = []Info{}`,
		"All not a literal":  `var All = load()`,
		"an unkeyed element": `var All = []Info{{"tlsmlkem", "crypto/tls"}}`,
		"a computed name":    `var All = []Info{{Name: "tls" + "mlkem", Package: "crypto/tls"}}`,
		"a named package":    `const p = "crypto/tls"; var All = []Info{{Name: "tlsmlkem", Package: p}}`,
		"an element by name": `var x = Info{Name: "tlsmlkem", Package: "crypto/tls"}; var All = []Info{x}`,
		"a missing package":  `var All = []Info{{Name: "tlsmlkem"}}`,
		"a missing name":     `var All = []Info{{Package: "crypto/tls"}}`,
	} {
		path := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".go")
		if err := os.WriteFile(path, []byte("package godebugs\n"+src+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := readGODEBUGTable(path); err == nil {
			t.Errorf("%s: read %v, want a failure", name, got)
		}
	}
	path := filepath.Join(dir, "good.go")
	src := "package godebugs\nvar All = []Info{\n\t{Name: \"tlsmlkem\", Package: \"crypto/tls\", Changed: 24, Old: \"0\"},\n\t{Name: `http2debug`, Package: \"net/http\"},\n}\n"
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readGODEBUGTable(path)
	if err != nil || !slices.Equal(got, []godebugSetting{{"tlsmlkem", "crypto/tls"}, {"http2debug", "net/http"}}) {
		t.Errorf("read %v, %v", got, err)
	}
}

type connectFunc = func(t testing.TB, addr string) (tls.ConnectionState, error)
