package scionrpc

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/scrypto/cppki"

	"github.com/fancl20/cion/pkg/core/webpki"
	"github.com/fancl20/cion/pkg/core/webpki/webpkitest"
	"github.com/fancl20/cion/pkg/libs/peeria"
	"github.com/fancl20/cion/pkg/libs/scion"
)

// TestServeHTTP3JoinsItsHandlers checks the endpoint's stop: the context's
// end closes the socket, ending every connection and canceling its
// requests' contexts, and ServeHTTP3 returns only once each handler has
// returned — the node's releases follow the serving loop's return, so a
// handler still running would meet the stores they close — with the socket
// released for the next bind of the port.
func TestServeHTTP3JoinsItsHandlers(t *testing.T) {
	iaCore := addr.MustIAFrom(20, 0xff0000000001)
	iaNode := addr.MustIAFrom(20, 0xff0000000002)
	wpki := webpkitest.New(t)
	extA, extB := freeUDPAddr(t), freeUDPAddr(t)
	core := startTestNode(t, iaCore, iaNode, extA, extB)
	node := startTestNode(t, iaNode, iaCore, extB, extA)
	certMgr, err := webpki.PrepareTLSCert(webpki.TLSCertConfig{
		Domain:   webpkitest.Domain,
		CertFile: wpki.CertFile,
		KeyFile:  wpki.KeyFile,
	})
	if err != nil {
		t.Fatal(err)
	}

	// The handler holds its request past the context's end until the test
	// releases it.
	entered, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	enter := sync.OnceFunc(func() { close(entered) })
	seeCancel := sync.OnceFunc(func() { close(canceled) })
	releaseHandler := sync.OnceFunc(func() { close(release) })
	defer releaseHandler()
	var returned atomic.Bool
	handler := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		enter()
		<-r.Context().Done()
		seeCancel()
		<-release
		returned.Store(true)
	})
	serveCtx, stopServe := context.WithCancel(t.Context())
	defer stopServe()
	endpoint := core.newConn(t, EndpointPort)
	served := make(chan error, 1)
	go func() {
		served <- ServeEndpoint(serveCtx, endpoint, Endpoint{Bootstrap: handler},
			EndpointTLS(EndpointTLSConfig{Domain: webpkitest.Domain, WebPKI: certMgr.TLSConfig()}))
	}()

	client, err := webpki.NewCoreClient(webpki.CoreClientConfig{
		Domain:  webpkitest.Domain,
		Conn:    node.newConn(t, 0),
		RootCAs: wpki.Pool,
		Locator: func() *scion.Addr {
			return &scion.Addr{IA: iaCore, Addr: netip.AddrPortFrom(core.ControlIP, EndpointPort)}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	ctx := t.Context()
	go func() { _, _ = client.TRC(ctx, cppki.TRCID{ISD: iaCore.ISD(), Base: 1, Serial: 1}) }()
	select {
	case <-entered:
	case <-time.After(20 * time.Second):
		t.Fatal("the request never reached the handler")
	}

	stopServe()
	select {
	case <-canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("the request's context did not end with the serve's")
	}
	// The socket's close ends the listener before the connections, so a
	// server that leaves its handlers unjoined returns inside the window.
	select {
	case err := <-served:
		t.Fatalf("ServeHTTP3 returned (%v) while its handler ran", err)
	case <-time.After(100 * time.Millisecond):
	}
	releaseHandler()
	select {
	case err := <-served:
		if !errors.Is(err, net.ErrClosed) {
			t.Errorf("ServeHTTP3 returned (%v), want the closed socket's error", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ServeHTTP3 did not return once its handler had")
	}
	if !returned.Load() {
		t.Error("ServeHTTP3 returned before its handler")
	}
	// The endpoint's port binds again: the serve released its socket.
	core.newConn(t, EndpointPort)
}

// TestSCIONNativeRoundTripBetweenWildcardBinds checks the channel between two
// wildcard-bound endpoints — the deployment shape the default control
// address spells, both sockets binding the wildcard and naming themselves by
// their wildcard hosts: the request names the server's, the reply
// addresses the client's, and each node's own delivery completes the round
// trip a wildcard source would blackhole.
func TestSCIONNativeRoundTripBetweenWildcardBinds(t *testing.T) {
	f := newMTLSFixture(t)
	extA, extB := freeUDPAddr(t), freeUDPAddr(t)
	core := startTestNode(t, nodeIATest, iaLineC, extA, extB)
	peer := startTestNode(t, iaLineC, nodeIATest, extB, extA)

	endpoint := core.newWildcardConn(t, core.ControlIP)
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("round trip"))
	})
	served := make(chan error, 1)
	t.Cleanup(func() {
		select {
		case err := <-served:
			if !errors.Is(err, net.ErrClosed) {
				t.Errorf("ServeHTTP3 returned (%v), want the closed socket's error", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("the endpoint did not stop with the test's context")
		}
	})
	go func() {
		served <- ServeHTTP3(t.Context(), endpoint, handler,
			EndpointTLS(EndpointTLSConfig{Credentials: f.engine, Key: f.engine.Key}))
	}()

	conn := peer.newWildcardConn(t, peer.ControlIP)
	qclt := &quic.Transport{Conn: conn}
	t.Cleanup(func() { _ = qclt.Close() })
	hclt := NewSCIONClient(PeerClientConfig{
		Credentials: f.peer,
		Key:         f.peer.Key,
		Conn:        conn,
	}, qclt, true)

	server := &scion.Addr{IA: nodeIATest, Addr: netip.AddrPortFrom(core.ControlIP, endpoint.LocalPort())}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET",
		"https://"+PeerAuthority(server)+"/probe", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := hclt.Do(req)
	if err != nil {
		t.Fatalf("the wildcard-bound round trip: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "round trip" {
		t.Fatalf("the response = %q, want %q", body, "round trip")
	}
}

// TestServeEndpointIsolatesRegimesAndBindsSourceIA checks that WebPKI
// handshakes reach only the bootstrap handler (and are refused by ServeHTTP3),
// verified mTLS handshakes reach the verified handler with AuthenticatedIA,
// and a peer presenting a valid CP-PKI chain from a mismatched SCION source
// IA has its peer certificates withheld and is refused with 403 Forbidden.
func TestServeEndpointIsolatesRegimesAndBindsSourceIA(t *testing.T) {
	f := newMTLSFixture(t)
	wpki := webpkitest.New(t)
	certMgr, err := webpki.PrepareTLSCert(webpki.TLSCertConfig{
		Domain:   webpkitest.Domain,
		CertFile: wpki.CertFile,
		KeyFile:  wpki.KeyFile,
	})
	if err != nil {
		t.Fatal(err)
	}

	iaSpoof := addr.MustIAFrom(20, 0xff0000000099)
	extCore1, extPeer := freeUDPAddr(t), freeUDPAddr(t)
	extCore2, extSpoof := freeUDPAddr(t), freeUDPAddr(t)
	core := startTestNode(t, nodeIATest, iaLineC, extCore1, extPeer)
	peer := startTestNode(t, iaLineC, nodeIATest, extPeer, extCore1)
	coreForSpoof := startTestNode(t, nodeIATest, iaSpoof, extCore2, extSpoof)
	spoof := startTestNode(t, iaSpoof, nodeIATest, extSpoof, extCore2)

	endpoint := core.newWildcardConn(t, core.ControlIP)
	spoofEndpoint := coreForSpoof.newWildcardConn(t, coreForSpoof.ControlIP)
	tlsConf := EndpointTLS(EndpointTLSConfig{
		Credentials: f.engine,
		Key:         f.engine.Key,
		Domain:      webpkitest.Domain,
		WebPKI:      certMgr.TLSConfig(),
	})

	var (
		verifiedCalls, bootstrapCalls atomic.Int32
		bootstrapSawAuth              atomic.Bool
	)
	ep := Endpoint{
		Verified: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			verifiedCalls.Add(1)
			_, _ = w.Write([]byte(peeria.AuthenticatedIA(r.Context()).String()))
		}),
		Bootstrap: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			bootstrapCalls.Add(1)
			if !peeria.AuthenticatedIA(r.Context()).IsZero() {
				bootstrapSawAuth.Store(true)
			}
			_, _ = w.Write([]byte("bootstrap"))
		}),
	}
	joinServed := func(name string, fn func() error) {
		ch := make(chan error, 1)
		t.Cleanup(func() {
			select {
			case err := <-ch:
				if !errors.Is(err, net.ErrClosed) {
					t.Errorf("%s returned (%v), want net.ErrClosed", name, err)
				}
			case <-time.After(5 * time.Second):
				t.Errorf("%s did not stop with the test's context", name)
			}
		})
		go func() { ch <- fn() }()
	}
	joinServed("ServeEndpoint(core)", func() error {
		return ServeEndpoint(t.Context(), endpoint, ep, tlsConf)
	})
	joinServed("ServeEndpoint(spoof)", func() error {
		return ServeEndpoint(t.Context(), spoofEndpoint, ep, tlsConf)
	})

	// A separate ServeHTTP3 endpoint with WebPKI configured still refuses
	// WebPKI requests because ServeHTTP3 populates only Endpoint.Verified.
	strictConn := core.newWildcardConn(t, core.ControlIP)
	var strictCalls atomic.Int32
	joinServed("ServeHTTP3(strict)", func() error {
		return ServeHTTP3(t.Context(), strictConn, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			strictCalls.Add(1)
			w.WriteHeader(http.StatusOK)
		}), tlsConf)
	})

	serverAddr := &scion.Addr{IA: nodeIATest, Addr: netip.AddrPortFrom(core.ControlIP, endpoint.LocalPort())}
	spoofServerAddr := &scion.Addr{IA: nodeIATest, Addr: netip.AddrPortFrom(coreForSpoof.ControlIP, spoofEndpoint.LocalPort())}
	strictAddr := &scion.Addr{IA: nodeIATest, Addr: netip.AddrPortFrom(core.ControlIP, strictConn.LocalPort())}

	doGet := func(ctx context.Context, hclt *http.Client, authority, path string) (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "GET", "https://"+authority+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := hclt.Do(req)
		if err != nil {
			t.Fatalf("GET %s%s: %v", authority, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(b)
	}

	webPKIClient := func(qt *quic.Transport, dst *scion.Addr) *http.Client {
		h3t := &http3.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    wpki.Pool,
				ServerName: webpkitest.Domain,
				NextProtos: []string{http3.NextProtoH3},
			},
			Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
				return qt.DialEarly(ctx, dst, tlsCfg, cfg)
			},
		}
		t.Cleanup(func() { _ = h3t.Close() })
		return &http.Client{Transport: h3t}
	}

	// 1. WebPKI handshake reaches Bootstrap on ServeEndpoint, and gets 403 on ServeHTTP3.
	bootUDP := peer.newWildcardConn(t, peer.ControlIP)
	bootQT := &quic.Transport{Conn: bootUDP}
	t.Cleanup(func() { _ = bootQT.Close() })

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	code, body := doGet(ctx, webPKIClient(bootQT, serverAddr), webpkitest.Domain, "/trc")
	if code != http.StatusOK || body != "bootstrap" {
		t.Fatalf("WebPKI on ServeEndpoint = %d %q, want 200 \"bootstrap\"", code, body)
	}
	if verifiedCalls.Load() != 0 || bootstrapCalls.Load() != 1 || bootstrapSawAuth.Load() {
		t.Fatalf("calls after WebPKI = verified:%d bootstrap:%d sawAuth:%v, want 0, 1, false",
			verifiedCalls.Load(), bootstrapCalls.Load(), bootstrapSawAuth.Load())
	}

	code, _ = doGet(ctx, webPKIClient(bootQT, strictAddr), webpkitest.Domain, "/trc")
	if code != http.StatusForbidden || strictCalls.Load() != 0 {
		t.Fatalf("WebPKI on ServeHTTP3 = %d (calls=%d), want 403 and 0 calls", code, strictCalls.Load())
	}

	// 2. Spoofed source IA presenting f.peer's valid iaLineC chain from iaSpoof gets 403.
	spoofUDP := spoof.newWildcardConn(t, spoof.ControlIP)
	spoofQT := &quic.Transport{Conn: spoofUDP}
	t.Cleanup(func() { _ = spoofQT.Close() })
	spoofHCLT := NewSCIONClient(PeerClientConfig{
		Credentials: f.peer,
		Key:         f.peer.Key,
		Conn:        spoofUDP,
	}, spoofQT, true)
	code, _ = doGet(ctx, spoofHCLT, PeerAuthority(spoofServerAddr), "/rpc")
	if code != http.StatusForbidden || verifiedCalls.Load() != 0 {
		t.Fatalf("mismatched source IA = %d (verifiedCalls=%d), want 403 and 0 calls", code, verifiedCalls.Load())
	}

	// 3. Matching source IA presenting f.peer's iaLineC chain reaches Verified.
	peerUDP := peer.newWildcardConn(t, peer.ControlIP)
	peerQT := &quic.Transport{Conn: peerUDP}
	t.Cleanup(func() { _ = peerQT.Close() })
	peerHCLT := NewSCIONClient(PeerClientConfig{
		Credentials: f.peer,
		Key:         f.peer.Key,
		Conn:        peerUDP,
	}, peerQT, true)
	code, body = doGet(ctx, peerHCLT, PeerAuthority(serverAddr), "/rpc")
	if code != http.StatusOK || body != iaLineC.String() {
		t.Fatalf("verified mTLS = %d %q, want 200 %q", code, body, iaLineC.String())
	}
}

type failingAnchorCreds struct {
	Credentials
}

func (failingAnchorCreds) AnchorPool() ([]*cppki.TRC, error) {
	return nil, errors.New("trust store read failed")
}

// TestWithholdUnverifiedAndDispatchClosure checks the fail-closed edge cases
// of withholdUnverified, dispatchEndpoint, handshake.outlived, and
// retireOutlived: missing RemoteAddr withholds PeerCertificates, unmarked
// handshakes do not fall through to Unpinned, AnchorPool errors mark pre-pin
// handshakes outlived, and retireOutlived answers 403 even when conn is nil.
func TestWithholdUnverifiedAndDispatchClosure(t *testing.T) {
	f := newMTLSFixture(t)
	chain, err := f.peer.Chain(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	// 1. withholdUnverified strips PeerCertificates when RemoteAddr is nil,
	//    and preserves them when verified && RemoteAddr.IA == certIA.
	var sawCerts int
	wh := withholdUnverified(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawCerts = len(r.TLS.PeerCertificates)
		w.WriteHeader(http.StatusOK)
	}))
	verifiedH := &handshake{}
	verifiedH.verified.Store(true)

	noRemoteReq := httptest.NewRequest("GET", "https://peer/rpc", nil)
	noRemoteReq = noRemoteReq.WithContext(context.WithValue(noRemoteReq.Context(), handshakeKey{}, verifiedH))
	noRemoteReq.TLS = &tls.ConnectionState{PeerCertificates: chain}
	rec := httptest.NewRecorder()
	wh.ServeHTTP(rec, noRemoteReq)
	if sawCerts != 0 {
		t.Fatalf("withholdUnverified with nil RemoteAddr kept %d certs, want 0", sawCerts)
	}

	matchCtx := context.WithValue(noRemoteReq.Context(), http3.RemoteAddrContextKey, &scion.Addr{IA: iaLineC})
	matchReq := httptest.NewRequest("GET", "https://peer/rpc", nil).WithContext(matchCtx)
	matchReq.TLS = &tls.ConnectionState{PeerCertificates: chain}
	wh.ServeHTTP(httptest.NewRecorder(), matchReq)
	if sawCerts == 0 {
		t.Fatal("withholdUnverified stripped certs on matching RemoteAddr.IA")
	}

	// 2. dispatchEndpoint rejects nil and unmarked handshake records with 403
	//    even when Unpinned is populated.
	var unpinnedHit bool
	disp := dispatchEndpoint(Endpoint{
		Unpinned: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			unpinnedHit = true
			w.WriteHeader(http.StatusOK)
		}),
	})
	for _, ctx := range []context.Context{
		t.Context(),
		context.WithValue(t.Context(), handshakeKey{}, &handshake{}),
	} {
		r := httptest.NewRequest("POST", "https://peer/beacon", nil).WithContext(ctx)
		w := httptest.NewRecorder()
		disp.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden || unpinnedHit {
			t.Fatalf("unmarked handshake dispatch = %d (unpinnedHit=%v), want 403 and false", w.Code, unpinnedHit)
		}
	}

	// 3. AnchorPool errors mark unpinned handshakes outlived, and retireOutlived
	//    answers 403 without invoking next even when h.conn is nil.
	var creds Credentials = failingAnchorCreds{Credentials: f.peer}
	outlivedH := &handshake{}
	outlivedH.unpinned.Store(&creds)
	var nextHit bool
	retire := retireOutlived(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		nextHit = true
		w.WriteHeader(http.StatusOK)
	}))
	r := httptest.NewRequest("POST", "https://peer/beacon", nil)
	r = r.WithContext(context.WithValue(r.Context(), handshakeKey{}, outlivedH))
	w := httptest.NewRecorder()
	retire.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden || nextHit {
		t.Fatalf("retireOutlived on AnchorPool error and nil conn = %d (nextHit=%v), want 403 and false", w.Code, nextHit)
	}
}
