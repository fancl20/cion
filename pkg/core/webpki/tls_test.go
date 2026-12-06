package webpki

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"

	"github.com/fancl20/cion/pkg/core/webpki/webpkitest"
	"github.com/fancl20/cion/pkg/libs/underlay"
)

// idPEACMEIdentifierV1 is the certificate extension an ACME TLS-ALPN
// challenge certificate carries (RFC 8737 §6.1).
var idPEACMEIdentifierV1 = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}

// serveHTTPS serves the manager's HTTPS server on the listener under the
// test's supervision.
func serveHTTPS(t *testing.T, m *CertManager, ln net.Listener, handler http.Handler) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.ServeHTTPS(ctx, ln, handler) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("ServeHTTPS(%v) = %v, want nil", ln.Addr(), err)
			}
		case <-time.After(5 * time.Second):
			t.Error("the HTTPS server did not stop")
		}
	})
}

// requireHTTP01Port skips the test on a host that keeps port 80, the one
// the ACME drafts fix for HTTP-01, for privileged processes: an ACME-managed
// identity binds it to answer the challenge.
func requireHTTP01Port(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp", ":80")
	if errors.Is(err, syscall.EACCES) {
		t.Skipf("binding HTTP-01's port 80 takes privileges here: %v", err)
	}
	if err != nil {
		t.Fatalf("binding HTTP-01's port 80: %v", err)
	}
	_ = ln.Close()
}

// TestServeHTTPSHTTP11 checks the serving half against a static-file
// identity: the bind returns with the port held, and a plain HTTP/1.1
// request reaches the mounted handler over the loaded certificate.
func TestServeHTTPSHTTP11(t *testing.T) {
	ca := webpkitest.New(t)
	manager, err := PrepareTLSCert(TLSCertConfig{
		Domain:   webpkitest.Domain,
		CertFile: ca.CertFile,
		KeyFile:  ca.KeyFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/mounted", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("mounted"))
	})
	ln, err := manager.ListenHTTPS("127.0.0.1:0", underlay.Kernel)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	// The bind returns with the port held: the listener answers before
	// anything serves it, so the certificate maintenance can launch
	// against a listening server.
	probe, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("the port is not held after the bind: %v", err)
	}
	_ = probe.Close()
	serveHTTPS(t, manager, ln, mux)

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: ca.Pool,
	}}}
	resp, err := client.Get("https://" + ln.Addr().String() + "/mounted")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.Proto != "HTTP/1.1" {
		t.Errorf("the served protocol = %s, want HTTP/1.1", resp.Proto)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "mounted" {
		t.Errorf("the mounted handler's body = %q, want %q", body, "mounted")
	}
}

// TestServeHTTPSReleasesOnCancel checks the server's stop: once its context
// ends, ServeHTTPS closes the server — the listener and the connection it
// tracks, an idle keep-alive here — and returns nil with the port released,
// the address binding again at once.
func TestServeHTTPSReleasesOnCancel(t *testing.T) {
	ca := webpkitest.New(t)
	manager, err := PrepareTLSCert(TLSCertConfig{
		Domain:   webpkitest.Domain,
		CertFile: ca.CertFile,
		KeyFile:  ca.KeyFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	// The package's own loopback host, where only a wildcard bind can take
	// the port between the release and the rebind below.
	ln, err := manager.ListenHTTPS("127.0.0.129:0", underlay.Kernel)
	if err != nil {
		t.Fatal(err)
	}
	address := ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan error, 1)
	go func() {
		served <- manager.ServeHTTPS(ctx, ln, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	}()

	conn, err := tls.Dial("tcp", address, &tls.Config{RootCAs: ca.Pool, ServerName: webpkitest.Domain})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	req, err := http.NewRequest(http.MethodGet, "https://"+address+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	cancel()
	if err := <-served; err != nil {
		t.Errorf("ServeHTTPS = %v, want nil once its context ended", err)
	}
	// The idle connection's read ends with the server's close; the deadline
	// bounds only a connection the stop left open.
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := reader.ReadByte(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the idle connection outlived the stop: read = %v", err)
	}
	rebound, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatalf("the HTTPS address did not bind again: %v", err)
	}
	_ = rebound.Close()
}

// TestServeHTTPSACMEChallenge checks the challenge answers on the mounted
// server — no dedicated listener: a client offering only acme-tls/1
// completes its handshake against certmagic's challenge certificate,
// served from the cache the challenge was seeded into, with the extension
// RFC 8737 names carried by the certificate itself.
func TestServeHTTPSACMEChallenge(t *testing.T) {
	manager, ln := acmeManager(t, webpkitest.Domain,
		acme.Identifier{Type: "dns", Value: webpkitest.Domain})
	serveHTTPS(t, manager, ln, http.NotFoundHandler())

	// An ACME probe: SNI naming the domain, the challenge name the one
	// protocol offered. The challenge certificate is self-signed — the ACME
	// verifier reads the extension, not a chain — so the client verifies
	// nothing here.
	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		NextProtos:         []string{acmez.ACMETLS1Protocol},
		ServerName:         webpkitest.Domain,
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("the challenge handshake against the mounted server: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if proto := conn.ConnectionState().NegotiatedProtocol; proto != acmez.ACMETLS1Protocol {
		t.Fatalf("the negotiated protocol = %q, want %q", proto, acmez.ACMETLS1Protocol)
	}
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		t.Fatal("the challenge handshake presented no certificate")
	}
	for _, ext := range certs[0].Extensions {
		if ext.Id.Equal(idPEACMEIdentifierV1) {
			return
		}
	}
	t.Errorf("the served certificate carries no ACME identifier extension, "+
		"want the challenge's (subject %q)", certs[0].Subject.CommonName)
}

// acmeManager builds a certmagic-backed identity — PrepareTLSCert's ACME
// arm without its port-80 listener — with a solved TLS-ALPN challenge for
// the identifier seeded into the cache the way a distributed solve stores
// it, and binds the node's HTTPS server for it.
func acmeManager(t *testing.T, domain string, identifier acme.Identifier) (*CertManager, net.Listener) {
	t.Helper()
	magic, issuer := newTestIssuer(t)
	seedChallenge(t, magic, issuer, acme.Challenge{
		Type:             "tls-alpn-01",
		Token:            "token",
		KeyAuthorization: "key-authorization",
		Identifier:       identifier,
	})
	manager := &CertManager{
		tlsCfg: &tls.Config{
			GetCertificate: magic.GetCertificate,
			MinVersion:     tls.VersionTLS13,
		},
		magic:  magic,
		domain: domain,
	}
	ln, err := manager.ListenHTTPS("127.0.0.1:0", underlay.Kernel)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return manager, ln
}

// newTestIssuer builds certmagic's ACME machinery over a throwaway storage,
// the identity the tests seed and read challenges through.
func newTestIssuer(t *testing.T) (*certmagic.Config, *certmagic.ACMEIssuer) {
	t.Helper()
	storage := &certmagic.FileStorage{Path: t.TempDir()}
	var magic *certmagic.Config
	cache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) {
			return magic, nil
		},
	})
	magic = certmagic.New(cache, certmagic.Config{Storage: storage})
	t.Cleanup(cache.Stop)
	issuer, ok := magic.Issuers[0].(*certmagic.ACMEIssuer)
	if !ok {
		t.Fatal("certmagic did not configure an ACME issuer")
	}
	return magic, issuer
}

// seedChallenge stores one solved challenge where certmagic's distributed
// solve leaves it — the store its own handlers read the challenge from. A
// TLS-ALPN challenge's ip identifier keys by the reversed literal, the name
// the validation itself names.
func seedChallenge(
	t *testing.T, magic *certmagic.Config, issuer *certmagic.ACMEIssuer, chal acme.Challenge,
) {

	t.Helper()
	raw, err := json.Marshal(chal)
	if err != nil {
		t.Fatal(err)
	}
	value := chal.Identifier.Value
	if chal.Type == "tls-alpn-01" && chal.Identifier.Type == "ip" {
		value = reverseTreeName(t, value)
	}
	tokenKey := filepath.Join("acme",
		certmagic.StorageKeys.Safe(issuer.IssuerKey()), "challenge_tokens",
		certmagic.StorageKeys.Safe(value)+".json")
	if err := magic.Storage.Store(context.Background(), tokenKey, raw); err != nil {
		t.Fatal(err)
	}
}

// reverseTreeName spells an IPv4 address the way the reverse tree does —
// the SNI an RFC 8738 validation names and the challenge key certmagic
// gives an ip identifier.
func reverseTreeName(t *testing.T, value string) string {
	t.Helper()
	addr, err := netip.ParseAddr(value)
	if err != nil || !addr.Is4() {
		t.Fatalf("the reverse tree of %q: only the tests' IPv4 is spelled", value)
	}
	b := addr.As4()
	return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", b[3], b[2], b[1], b[0])
}

// TestPrepareTLSCertAddressIdentity pins the identity's grammar on the ACME
// arm: an address selects the issuer's shortlived profile — the one the CA
// certifies ip identifiers under — a range no public CA validates refuses
// the boot with the certificate files named, and a domain keeps the default
// profile. The static-file arm takes any certificate and stays on its own
// tests.
func TestPrepareTLSCertAddressIdentity(t *testing.T) {
	for _, tc := range []struct {
		domain string
		reason string
	}{
		{"10.0.0.7", "a private address"},
		{"127.0.0.1", "a loopback address"},
		{"169.254.0.1", "a link-local address"},
		{"100.64.0.1", "a shared address"},
		{"0.0.0.0", "an unspecified address"},
		{"224.0.0.1", "a multicast address"},
		{"::1", "a loopback address"},
		{"fe80::1", "a link-local address"},
		{"fc00::1", "a private address"},
	} {
		_, err := PrepareTLSCert(TLSCertConfig{Domain: tc.domain, Storage: t.TempDir()})
		if err == nil || !strings.Contains(err.Error(), tc.reason) ||
			!strings.Contains(err.Error(), "--trust.cert-file") {
			t.Errorf("PrepareTLSCert(%q) = %v, want the refusal naming %s and the "+
				"certificate files", tc.domain, err, tc.reason)
		}
	}

	// An address the CA validates takes the shortlived profile; the HTTP-01
	// listener it stands is closed before the domain's takes the port.
	requireHTTP01Port(t)
	address, err := PrepareTLSCert(TLSCertConfig{
		Domain:  "192.0.2.20",
		Storage: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	issuer, ok := address.magic.Issuers[0].(*certmagic.ACMEIssuer)
	if !ok {
		t.Fatal("certmagic did not configure an ACME issuer")
	}
	if issuer.Profile != shortlivedProfile {
		t.Errorf("an address identity's issuer profile = %q, want %q",
			issuer.Profile, shortlivedProfile)
	}
	if err := address.Close(); err != nil {
		t.Fatal(err)
	}

	domain, err := PrepareTLSCert(TLSCertConfig{
		Domain:  webpkitest.Domain,
		Storage: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = domain.Close() }()
	issuer, ok = domain.magic.Issuers[0].(*certmagic.ACMEIssuer)
	if !ok {
		t.Fatal("certmagic did not configure an ACME issuer")
	}
	if issuer.Profile != "" {
		t.Errorf("a domain identity's issuer profile = %q, want the default", issuer.Profile)
	}
}

// TestGetCertificateNamelessHello checks the ACME arm's certificate
// selection for the nameless hello: an address identity's clients arrive
// nameless — RFC 6066 admits DNS names alone in SNI — so the identity
// stands as the fallback server name and the hello serves the identity's
// cached certificate, where certmagic's own derivation from the connection's
// local address — the SCION transport's wildcard shape on the QUIC endpoint
// — would name nothing the cache holds.
func TestGetCertificateNamelessHello(t *testing.T) {
	requireHTTP01Port(t)
	identity := "192.0.2.20"
	ca := webpkitest.NewFor(t, netip.MustParseAddr(identity))
	manager, err := PrepareTLSCert(TLSCertConfig{
		Domain:  identity,
		Storage: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })
	seedManagedCert(t, manager, ca.AddrCertFile, ca.AddrKeyFile, identity)

	// The connection the hello arrives on, its local address naming nothing
	// the way the QUIC endpoint's own reports the SCION wildcard.
	conn, peer := net.Pipe()
	t.Cleanup(func() {
		_ = conn.Close()
		_ = peer.Close()
	})
	cert, err := manager.TLSConfig().GetCertificate(&tls.ClientHelloInfo{Conn: conn})
	if err != nil {
		t.Fatalf("the nameless hello against the identity's certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.IPAddresses) != 1 || leaf.IPAddresses[0].String() != identity {
		t.Errorf("the nameless hello served a certificate for %v, want the "+
			"identity %s alone", leaf.IPAddresses, identity)
	}
}

// seedManagedCert stores the identity's certificate the way a completed
// issuance leaves it — the storage the maintenance owns, its metadata beside
// the pair — and loads it into the cache a serving handshake reads.
func seedManagedCert(t *testing.T, m *CertManager, certFile, keyFile, name string) {
	t.Helper()
	issuer, ok := m.magic.Issuers[0].(*certmagic.ACMEIssuer)
	if !ok {
		t.Fatal("certmagic did not configure an ACME issuer")
	}
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	key := issuer.IssuerKey()
	ctx := context.Background()
	for path, value := range map[string][]byte{
		certmagic.StorageKeys.SiteCert(key, name):       certPEM,
		certmagic.StorageKeys.SitePrivateKey(key, name): keyPEM,
		certmagic.StorageKeys.SiteMeta(key, name):       []byte("{}"),
	} {
		if err := m.magic.Storage.Store(ctx, path, value); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.magic.CacheManagedCertificate(ctx, name); err != nil {
		t.Fatal(err)
	}
}

// TestServeHTTPSACMEChallengeIPIdentifier checks the challenge's address
// arm: an ip identifier seeded the way the distributed solve stores it —
// keyed by the reversed literal — answers on the node's HTTPS server, the
// validation an ACME CA performs naming the reverse tree in its SNI
// (RFC 8738), with the extension RFC 8737 names carried by the certificate
// itself.
func TestServeHTTPSACMEChallengeIPIdentifier(t *testing.T) {
	manager, ln := acmeManager(t, webpkitest.Address,
		acme.Identifier{Type: "ip", Value: webpkitest.Address})
	serveHTTPS(t, manager, ln, http.NotFoundHandler())

	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		NextProtos:         []string{acmez.ACMETLS1Protocol},
		ServerName:         reverseTreeName(t, webpkitest.Address),
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("the challenge handshake against the mounted server: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if proto := conn.ConnectionState().NegotiatedProtocol; proto != acmez.ACMETLS1Protocol {
		t.Fatalf("the negotiated protocol = %q, want %q", proto, acmez.ACMETLS1Protocol)
	}
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		t.Fatal("the challenge handshake presented no certificate")
	}
	for _, ext := range certs[0].Extensions {
		if ext.Id.Equal(idPEACMEIdentifierV1) {
			return
		}
	}
	t.Errorf("the served certificate carries no ACME identifier extension, "+
		"want the challenge's (subject %q)", certs[0].Subject.CommonName)
}

// TestHTTP01ChallengeSolves checks the dedicated challenge server: an
// HTTP-01 validation on the conventional port 80 — the number the ACME
// drafts fix for it, the reason the episode binds it — is answered with the
// seeded key authorization, and every other request reaches the wrapped
// handler.
func TestHTTP01ChallengeSolves(t *testing.T) {
	requireHTTP01Port(t)
	magic, issuer := newTestIssuer(t)
	domain := "cion-core-01.test"
	seedChallenge(t, magic, issuer, acme.Challenge{
		Type:             "http-01",
		Token:            "token",
		KeyAuthorization: "token.key-authorization",
		Identifier:       acme.Identifier{Type: "dns", Value: domain},
	})

	srv, done, err := serveHTTP01(issuer)
	if err != nil {
		t.Fatalf("serving the HTTP-01 challenge: %v", err)
	}
	t.Cleanup(func() {
		_ = srv.Close()
		<-done
	})

	// The validation an ACME CA performs: the identifier as the Host, the
	// challenge's resource path.
	req, err := http.NewRequest(http.MethodGet,
		"http://127.0.0.1/.well-known/acme-challenge/token", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = domain
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("the challenge request on port 80: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "token.key-authorization" {
		t.Errorf("the challenge answer = %d %q, want the seeded key authorization",
			resp.StatusCode, body)
	}

	// Every other request reaches the wrapped handler.
	resp, err = http.Get("http://127.0.0.1/")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("an ordinary request = %d, want the wrapped handler's 404",
			resp.StatusCode)
	}
}

// TestCertManagerClose checks the manager's release: an ACME-managed
// manager answers HTTP-01 on port 80 until Close returns, and the port
// binds again at once; a static-file manager's Close releases nothing and
// returns nil.
func TestCertManagerClose(t *testing.T) {
	requireHTTP01Port(t)
	manager, err := PrepareTLSCert(TLSCertConfig{
		Domain:  "cion-core-02.test",
		Storage: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := client.Get("http://127.0.0.1/")
	if err != nil {
		t.Fatalf("the challenge server did not answer on port 80: %v", err)
	}
	_ = resp.Body.Close()
	if err := manager.Close(); err != nil {
		t.Fatalf("Close = %v, want nil", err)
	}
	ln, err := net.Listen("tcp", ":80")
	if err != nil {
		t.Fatalf("port 80 did not bind again after Close: %v", err)
	}
	_ = ln.Close()

	ca := webpkitest.New(t)
	static, err := PrepareTLSCert(TLSCertConfig{
		Domain:   webpkitest.Domain,
		CertFile: ca.CertFile,
		KeyFile:  ca.KeyFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := static.Close(); err != nil {
		t.Errorf("a static-file manager's Close = %v, want nil", err)
	}
}

// TestManageRunsUntilItsContextEnds checks the maintenance against a CA
// that accepts and answers nothing: Manage holds while the issuance waits
// on the CA, and returns nil once its context ends.
func TestManageRunsUntilItsContextEnds(t *testing.T) {
	requireHTTP01Port(t)
	ca, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ca.Close() }()
	manager, err := PrepareTLSCert(TLSCertConfig{
		Domain:  "cion-core-03.test",
		Storage: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = manager.Close() }()
	issuer, ok := manager.magic.Issuers[0].(*certmagic.ACMEIssuer)
	if !ok {
		t.Fatal("certmagic did not configure an ACME issuer")
	}
	issuer.CA = "https://" + ca.Addr().String() + "/directory"

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	managed := make(chan error, 1)
	go func() { managed <- manager.Manage(ctx) }()
	// The issuance reaches the CA, whose silence holds it.
	conn, err := ca.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	select {
	case err := <-managed:
		t.Fatalf("Manage returned %v while the issuance waited on the CA", err)
	default:
	}
	cancel()
	if err := <-managed; err != nil {
		t.Errorf("Manage = %v once its context ended, want nil", err)
	}
}

// logRecord is one log record a logRecorder kept.
type logRecord struct {
	level   slog.Level
	message string
	err     string
}

// logRecorder is a slog handler keeping every record's level, message, and
// err attribute, at whatever level.
type logRecorder struct {
	mtx     sync.Mutex
	records []logRecord
}

// recordLogs makes a logRecorder the default logger until the test ends.
func recordLogs(t *testing.T) *logRecorder {
	t.Helper()
	rec := &logRecorder{}
	previous := slog.Default()
	slog.SetDefault(slog.New(rec))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return rec
}

func (r *logRecorder) Enabled(context.Context, slog.Level) bool { return true }

func (r *logRecorder) Handle(_ context.Context, rec slog.Record) error {
	kept := logRecord{level: rec.Level, message: rec.Message}
	rec.Attrs(func(a slog.Attr) bool {
		if a.Key == "err" {
			kept.err = a.Value.String()
		}
		return true
	})
	r.mtx.Lock()
	defer r.mtx.Unlock()
	r.records = append(r.records, kept)
	return nil
}

func (r *logRecorder) WithAttrs([]slog.Attr) slog.Handler { return r }

func (r *logRecorder) WithGroup(string) slog.Handler { return r }

// kept returns the records kept so far.
func (r *logRecorder) kept() []logRecord {
	r.mtx.Lock()
	defer r.mtx.Unlock()
	return slices.Clone(r.records)
}

// handshakes returns the kept records that report a TLS handshake a client
// failed.
func handshakes(records []logRecord) []logRecord {
	return slices.DeleteFunc(slices.Clone(records), func(r logRecord) bool {
		return !strings.HasPrefix(r.err, tlsHandshakeError)
	})
}

// TestServerLogRoutesHandshakesToDebug checks the servers' error log: a TLS
// handshake a client failed is logged at debug, beneath the default log
// level, every other line a server reports at warn, and each without the
// newline the logger appends.
func TestServerLogRoutesHandshakesToDebug(t *testing.T) {
	rec := recordLogs(t)
	serverLog().Print("http: TLS handshake error from 192.0.2.1:53832: EOF")
	serverLog().Print("http: TLS handshake error from 192.0.2.1:53833: " +
		"tls: client offered only unsupported versions: [302 301]")
	serverLog().Print("http: Accept error: too many open files; retrying in 5ms")
	want := []logRecord{
		{slog.LevelDebug, "HTTP server", "http: TLS handshake error from 192.0.2.1:53832: EOF"},
		{slog.LevelDebug, "HTTP server", "http: TLS handshake error from 192.0.2.1:53833: " +
			"tls: client offered only unsupported versions: [302 301]"},
		{slog.LevelWarn, "HTTP server", "http: Accept error: too many open files; retrying in 5ms"},
	}
	got := rec.kept()
	if len(got) != len(want) {
		t.Fatalf("the records kept = %v, want %d", got, len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("record %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// TestServeHTTPSLogsAnAbandonedHandshakeAtDebug checks the served server: a
// client that closes before its TLS handshake is logged at debug, beneath
// the default log level, and no record at warn or above names that client.
func TestServeHTTPSLogsAnAbandonedHandshakeAtDebug(t *testing.T) {
	rec := recordLogs(t)
	ca := webpkitest.New(t)
	manager, err := PrepareTLSCert(TLSCertConfig{
		Domain:   webpkitest.Domain,
		CertFile: ca.CertFile,
		KeyFile:  ca.KeyFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/mounted", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("mounted"))
	})
	ln, err := manager.ListenHTTPS("127.0.0.1:0", underlay.Kernel)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	serveHTTPS(t, manager, ln, mux)

	// Clients abandon their handshakes, each closing before its first byte;
	// abandoned holds each as the server sees it.
	var abandoned []string
	for range 3 {
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		abandoned = append(abandoned, conn.LocalAddr().String())
		_ = conn.Close()
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: ca.Pool,
	}}}
	resp, err := client.Get("https://" + ln.Addr().String() + "/mounted")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024)); string(body) != "mounted" {
		t.Errorf("the mounted handler's body = %q, want %q", body, "mounted")
	}

	// The server logs each abandoned handshake on its own goroutine.
	for deadline := time.Now().Add(5 * time.Second); ; {
		if len(handshakes(rec.kept())) >= 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the server logged %d abandoned handshakes, want 3; kept %v",
				len(handshakes(rec.kept())), rec.kept())
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, r := range handshakes(rec.kept()) {
		if r.level != slog.LevelDebug {
			t.Errorf("an abandoned handshake is logged at %v, want debug: %q", r.level, r.err)
		}
	}
	for _, r := range rec.kept() {
		if r.level < slog.LevelWarn {
			continue
		}
		for _, client := range abandoned {
			if strings.Contains(r.err, client) {
				t.Errorf("a record at %v names the abandoned client %s: %q", r.level, client, r.err)
			}
		}
	}
}

// TestHTTP01ServerReportsThroughTheNodeLog checks the challenge server's
// error log: a line the server reports reaches the node's logger — a failed
// accept at warn — rather than the standard logger.
func TestHTTP01ServerReportsThroughTheNodeLog(t *testing.T) {
	rec := recordLogs(t)
	srv := http01Server(new(certmagic.ACMEIssuer))
	srv.ErrorLog.Print("http: Accept error: too many open files; retrying in 5ms")
	want := []logRecord{{
		level:   slog.LevelWarn,
		message: "HTTP server",
		err:     "http: Accept error: too many open files; retrying in 5ms",
	}}
	if got := rec.kept(); !slices.Equal(got, want) {
		t.Errorf("the records kept = %v, want %v", got, want)
	}
}
