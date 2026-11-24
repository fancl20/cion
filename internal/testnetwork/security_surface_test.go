package testnetwork

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/scionproto/scion/pkg/addr"
	_ "github.com/scionproto/scion/pkg/proto/control_plane"
	spath "github.com/scionproto/scion/pkg/slayers/path/scion"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/fancl20/cion/internal/services"
	"github.com/fancl20/cion/internal/walktest"
	"github.com/fancl20/cion/pkg/apps/wireguard"
	"github.com/fancl20/cion/pkg/core/trust"
	"github.com/fancl20/cion/pkg/core/webpki/webpkitest"
	"github.com/fancl20/cion/pkg/libs/scion"
	"github.com/fancl20/cion/pkg/libs/scionrpc"
	_ "github.com/fancl20/cion/proto/node/v1"
	_ "github.com/fancl20/cion/proto/voting/v1"
	_ "github.com/fancl20/cion/proto/wireguard/v1"
)

type surfaceRoute struct {
	method string
	path   string
}

// discoverSCIONSurface reflects over protoregistry.GlobalFiles and cross-checks
// the repository's proto/ tree to enumerate every ConnectRPC procedure mounted
// on SvcCS and SvcDirectory plus GET /metrics, failing if any new CION proto
// service is unimported or unclassified.
func discoverSCIONSurface(t *testing.T) (csRoutes, wgRoutes []surfaceRoute) {
	t.Helper()
	counts := make(map[string]int)
	registeredServices := make(map[string]bool)
	protoregistry.GlobalFiles.RangeFiles(func(fd protoreflect.FileDescriptor) bool {
		pkg := string(fd.Package())
		svcs := fd.Services()
		for i := range svcs.Len() {
			svc := svcs.Get(i)
			registeredServices[string(svc.FullName())] = true
			methods := svc.Methods()
			for j := range methods.Len() {
				m := methods.Get(j)
				rt := surfaceRoute{
					method: http.MethodPost,
					path:   "/" + string(svc.FullName()) + "/" + string(m.Name()),
				}
				switch pkg {
				case "proto.control_plane.v1", "node.v1", "voting.v1":
					csRoutes = append(csRoutes, rt)
					counts[pkg]++
				case "wireguard.v1":
					wgRoutes = append(wgRoutes, rt)
					counts[pkg]++
				default:
					if !strings.HasPrefix(pkg, "proto.") && !strings.HasPrefix(pkg, "google.") {
						t.Fatalf("unclassified CION proto service %s in package %s; classify its SCION endpoint", svc.FullName(), pkg)
					}
				}
			}
		}
		return true
	})

	// Walk proto/ on disk so a new .proto file declaring an RPC service cannot
	// evade probing by omitting a blank import above.
	protoRoot := walktest.Dir(t, "proto")
	if err := filepath.WalkDir(protoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(d.Name(), ".proto") {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var pkg string
		for line := range strings.SplitSeq(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if rest, ok := strings.CutPrefix(line, "package "); ok {
				pkg = strings.TrimSpace(strings.TrimSuffix(rest, ";"))
			} else if rest, ok := strings.CutPrefix(line, "service "); ok {
				svcName, _, _ := strings.Cut(strings.TrimSpace(rest), " ")
				svcName, _, _ = strings.Cut(svcName, "{")
				full := pkg + "." + strings.TrimSpace(svcName)
				if !registeredServices[full] {
					t.Fatalf("%s declares service %s not imported into protoregistry.GlobalFiles", path, full)
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	csRoutes = append(csRoutes, surfaceRoute{method: http.MethodGet, path: "/metrics"})
	slices.SortFunc(csRoutes, func(a, b surfaceRoute) int { return strings.Compare(a.path, b.path) })
	slices.SortFunc(wgRoutes, func(a, b surfaceRoute) int { return strings.Compare(a.path, b.path) })

	for pkg, wantMin := range map[string]int{
		"proto.control_plane.v1": 6,
		"node.v1":                5,
		"voting.v1":              1,
		"wireguard.v1":           2,
	} {
		if counts[pkg] < wantMin {
			t.Fatalf("discovered %d methods in %s, want >= %d", counts[pkg], pkg, wantMin)
		}
	}
	return csRoutes, wgRoutes
}

var bootstrapAllowlist = map[string]bool{
	"/proto.control_plane.v1.TrustMaterialService/TRC":         true,
	"/proto.control_plane.v1.TrustMaterialService/Chains":      true,
	"/proto.control_plane.v1.ChainRenewalService/ChainRenewal": true,
}

var unpinnedAllowlist = map[string]bool{
	"/proto.control_plane.v1.SegmentCreationService/Beacon": true,
}

// TestSecuritySurfaceUnenrolledPathToFounder verifies that:
//  1. An unenrolled client holding a working multi-hop SCION path to the
//     founding core (with controlplane, measured topology, /metrics, voting,
//     and wireguard loaded) can reach ONLY TrustMaterialService and
//     ChainRenewalService over WebPKI, and is refused across all other
//     discovered SvcCS procedures/mounts as well as native TLS on SvcCS and
//     both TLS regimes on SvcDirectory.
//  2. An unpinned joiner exposes ONLY SegmentCreationService/Beacon before
//     pinning its first TRC, and immediately retires pre-pin connections once
//     the TRC is pinned.
func TestSecuritySurfaceUnenrolledPathToFounder(t *testing.T) {
	t.Parallel()
	csRoutes, wgRoutes := discoverSCIONSurface(t)
	wpki := webpkitest.New(t)
	ipF, ipB, ipU, ipJ := HostSlot(t), HostSlot(t), HostSlot(t), HostSlot(t)

	// Founder F runs every SCION-mounted service and admits only ipB for enrollment.
	f := bootAssembly(t, func(cfg *services.NodeConfig) {
		cfg.Core = true
		cfg.State = t.TempDir()
		cfg.Internal = PinnedUDPAddrOn(t, ipF)
		cfg.Control = FreeUDPAddrOn(t, ipF)
		cfg.CertFile = wpki.CertFile
		cfg.KeyFile = wpki.KeyFile
		cfg.EnrollAuth = "cidrs=" + ipB.String() + "/32"
		cfg.Applications = []string{"wireguard", "voting"}
		cfg.AppArguments.Wireguard.HostPort = pinnedHostPort(t, ipF)
	})

	// Enrolled neighbor B joins F and propagates F's beacons downstream.
	b := bootAssembly(t, func(cfg *services.NodeConfig) {
		cfg.State = t.TempDir()
		cfg.Internal = PinnedUDPAddrOn(t, ipB)
		cfg.Control = FreeUDPAddrOn(t, ipB)
		cfg.Neighbors = []string{f.Rendezvous()}
		cfg.RootCAs = wpki.Pool
		cfg.Applications = []string{"wireguard"}
		cfg.AppArguments.Wireguard.HostPort = pinnedHostPort(t, ipB)
	})
	PollFor(t, TestTimeout, "B enrolled with founder F", func() bool {
		return holdsChain(t.Context(), b)
	})
	PollFor(t, TestTimeout, "F and B wireguard mesh up", func() bool {
		return hasMeshPeer(wireguardOf(f), b.app.IA())
	})

	// Unenrolled client U connects to B, receives F's beacon via B, and pins
	// F's TRC over WebPKI across U -> B -> F, but is denied enrollment by F's
	// CIDR gate (ipU != ipB).
	u := bootAssembly(t, func(cfg *services.NodeConfig) {
		cfg.State = t.TempDir()
		cfg.Internal = PinnedUDPAddrOn(t, ipU)
		cfg.Control = FreeUDPAddrOn(t, ipU)
		cfg.Neighbors = []string{b.Rendezvous()}
		cfg.RootCAs = wpki.Pool
	})
	var pathToFounder *spath.Decoded
	PollFor(t, PathTimeout, "unenrolled U pins F's TRC and holds a path to F", func() bool {
		trc, err := u.app.TrustDB().SignedTRC(t.Context(), trust.NewestTRCID(f.app.IA().ISD()))
		if err != nil || trc.IsZero() {
			return false
		}
		p, err := u.app.Provider().Path(t.Context(), f.app.IA())
		if err != nil {
			return false
		}
		pathToFounder = p
		return true
	})
	if holdsChain(t.Context(), u) {
		t.Fatal("unenrolled U unexpectedly obtained a certificate chain")
	}

	// Resolve service destinations on a dedicated ephemeral socket so
	// ResolveService's 500ms SetReadDeadline never lingers on quic.Transport's conn.
	resolveServiceFrom := func(from *Node, dst *scion.Addr) (*scion.Addr, error) {
		resConn, err := from.app.Conn(0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resConn.Close() }()
		rCtx, rCancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer rCancel()
		ap, err := scionrpc.ResolveService(rCtx, resConn, dst)
		if err != nil {
			return nil, err
		}
		return &scion.Addr{
			IA:   dst.IA,
			Addr: ap,
			Path: dst.Path,
			IfID: dst.IfID,
		}, nil
	}

	// Build a raw HTTP/3 client from a node's SCION stack using a live route.
	probeFrom := func(from *Node, dst *scion.Addr, tlsCfg *tls.Config, authority string, rt surfaceRoute) (int, string, error) {
		resolved := dst
		if dst.Addr.Port() == 0 && dst.Service != 0 {
			var rErr error
			resolved, rErr = resolveServiceFrom(from, dst)
			if rErr != nil {
				return 0, "", rErr
			}
		}

		conn, err := from.app.Conn(0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		qt := &quic.Transport{Conn: conn}
		defer func() { _ = qt.Close() }()
		h3t := &http3.Transport{
			TLSClientConfig: tlsCfg,
			Dial: func(ctx context.Context, _ string, tCfg *tls.Config, qCfg *quic.Config) (*quic.Conn, error) {
				return qt.DialEarly(ctx, resolved, tCfg, qCfg)
			},
		}
		defer func() { _ = h3t.Close() }()

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		var body io.Reader
		if rt.method == http.MethodPost {
			body = bytes.NewReader([]byte("{}"))
		}
		req, err := http.NewRequestWithContext(ctx, rt.method, "https://"+authority+rt.path, body)
		if err != nil {
			t.Fatal(err)
		}
		if rt.method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := (&http.Client{Transport: h3t}).Do(req)
		if err != nil {
			return 0, "", err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("Content-Type"), nil
	}

	unmountedOrForbidden := func(code int, contentType string) bool {
		return code == http.StatusForbidden ||
			(code == http.StatusNotFound && strings.HasPrefix(contentType, "text/plain"))
	}

	founderCSAddr := &scion.Addr{
		IA:      f.app.IA(),
		Service: addr.SvcCS,
		Path:    pathToFounder,
	}
	founderWGAddr := &scion.Addr{
		IA:      f.app.IA(),
		Service: wireguard.SvcDirectory,
		Path:    pathToFounder,
	}
	var founderCS, founderWG *scion.Addr
	PollFor(t, TestTimeout, "resolve founder SvcCS and SvcDirectory from U", func() bool {
		cs, errCS := resolveServiceFrom(u, founderCSAddr)
		wg, errWG := resolveServiceFrom(u, founderWGAddr)
		if errCS != nil || errWG != nil {
			return false
		}
		founderCS, founderWG = cs, wg
		return true
	})

	// 1a. U -> F SvcCS over WebPKI (SNI = domain): only Bootstrap allowlist mounted.
	webPKITLS := &tls.Config{
		RootCAs:    wpki.Pool,
		ServerName: webpkitest.Domain,
		NextProtos: []string{http3.NextProtoH3},
	}
	for _, rt := range csRoutes {
		code, ct, err := probeFrom(u, founderCS, webPKITLS.Clone(), webpkitest.Domain, rt)
		if err != nil {
			t.Fatalf("WebPKI probe %s failed transport: %v", rt.path, err)
		}
		if bootstrapAllowlist[rt.path] {
			if unmountedOrForbidden(code, ct) {
				t.Errorf("allowlisted Bootstrap route %s returned (%d, %q), want mounted Connect handler", rt.path, code, ct)
			}
			continue
		}
		if !unmountedOrForbidden(code, ct) {
			t.Errorf("unenrolled WebPKI probe reached %s: (%d, %q), want mux 404 or 403", rt.path, code, ct)
		}
	}

	// 1b. U -> F SvcCS & SvcDirectory over native TLS with self-signed client cert:
	//     TLS handshake itself must fail with a cryptographic TLS error, never
	//     reaching any mux; WebPKI to SvcDirectory must fail TLS or return 403.
	awaitProbeRefusal := func(dst *scion.Addr, authority string, tlsCfg *tls.Config, rt surfaceRoute, allow403 bool, label string) {
		t.Helper()
		PollFor(t, RestartTimeout, label, func() bool {
			code, ct, err := probeFrom(u, dst, tlsCfg.Clone(), authority, rt)
			if err == nil {
				if allow403 && code == http.StatusForbidden {
					return true
				}
				t.Fatalf("%s completed HTTP (%d, %q), want cryptographic TLS refusal", label, code, ct)
			}
			return isCryptoTLSRefusal(err)
		})
	}

	selfCert := selfSignedClientCert(t)
	unverifiedNativeTLS := &tls.Config{
		InsecureSkipVerify: true,
		Certificates:       []tls.Certificate{selfCert},
		ServerName:         scionrpc.PeerAuthority(founderCSAddr),
		NextProtos:         []string{http3.NextProtoH3},
	}
	for _, probePath := range []string{
		"/proto.control_plane.v1.SegmentCreationService/Beacon",
		"/proto.control_plane.v1.TrustMaterialService/TRC",
	} {
		awaitProbeRefusal(founderCS, scionrpc.PeerAuthority(founderCSAddr), unverifiedNativeTLS,
			surfaceRoute{method: http.MethodPost, path: probePath}, false,
			"unenrolled native TLS to founder SvcCS "+probePath)
	}
	wgNativeTLS := unverifiedNativeTLS.Clone()
	wgNativeTLS.ServerName = scionrpc.PeerAuthority(founderWGAddr)
	for _, rt := range wgRoutes {
		awaitProbeRefusal(founderWG, scionrpc.PeerAuthority(founderWGAddr), wgNativeTLS, rt, false,
			"unenrolled native TLS to founder SvcDirectory "+rt.path)
		awaitProbeRefusal(founderWG, webpkitest.Domain, webPKITLS, rt, true,
			"unenrolled WebPKI to founder SvcDirectory "+rt.path)
	}

	// 2. Unpinned joiner J (joined to unenrolled U, which holds no chain and
	//    cannot propagate beacons, so J holds no TRC yet): exposes ONLY Beacon
	//    on Unpinned, and retires pre-pin connections as soon as a TRC is pinned.
	j := bootAssembly(t, func(cfg *services.NodeConfig) {
		cfg.State = t.TempDir()
		cfg.Internal = PinnedUDPAddrOn(t, ipJ)
		cfg.Control = FreeUDPAddrOn(t, ipJ)
		cfg.Neighbors = []string{u.Rendezvous()}
		cfg.RootCAs = wpki.Pool
	})
	var (
		jCS       *scion.Addr
		resolvedJ *scion.Addr
	)
	PollFor(t, TestTimeout, "active data-plane generation and service resolution between U and unpinned J", func() bool {
		uTable := u.app.Bus().Links().Latest().Table()
		jTable := j.app.Bus().Links().Latest().Table()
		var ifID uint16
		for id, peer := range uTable {
			if peer.Equal(j.app.IA()) {
				ifID = id
				break
			}
		}
		if ifID == 0 {
			return false
		}
		jReady := false
		for _, peer := range jTable {
			if peer.Equal(u.app.IA()) {
				jReady = true
				break
			}
		}
		if !jReady {
			return false
		}
		cand := &scion.Addr{IA: j.app.IA(), Service: addr.SvcCS, IfID: ifID}
		res, err := resolveServiceFrom(u, cand)
		if err != nil {
			return false
		}
		jCS = cand
		resolvedJ = res
		return true
	})
	if trc, err := j.app.TrustDB().SignedTRC(t.Context(), trust.NewestTRCID(f.app.IA().ISD())); err == nil && !trc.IsZero() {
		t.Fatal("joiner J unexpectedly pinned a TRC before test insertion")
	}

	unpinnedClientTLS := &tls.Config{
		InsecureSkipVerify: true,
		Certificates:       []tls.Certificate{selfCert},
		ServerName:         scionrpc.PeerAuthority(jCS),
		NextProtos:         []string{http3.NextProtoH3},
	}
	for _, rt := range csRoutes {
		code, ct, err := probeFrom(u, resolvedJ, unpinnedClientTLS.Clone(), scionrpc.PeerAuthority(jCS), rt)
		if err != nil {
			t.Fatalf("Unpinned probe %s failed transport: %v", rt.path, err)
		}
		if unpinnedAllowlist[rt.path] {
			if unmountedOrForbidden(code, ct) {
				t.Errorf("allowlisted Unpinned route %s returned (%d, %q), want mounted Beacon handler", rt.path, code, ct)
			}
			continue
		}
		if !unmountedOrForbidden(code, ct) {
			t.Errorf("unpinned joiner exposed %s: (%d, %q), want mux 404 or 403", rt.path, code, ct)
		}
	}

	// Open a persistent HTTP/3 session from U to J before J pins its TRC,
	// verify Beacon reaches the handler, then pin F's TRC in J and verify the
	// persistent pre-pin connection is immediately retired.
	persistConn, err := u.app.Conn(0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = persistConn.Close() }()
	persistQT := &quic.Transport{Conn: persistConn}
	defer func() { _ = persistQT.Close() }()
	persistH3 := &http3.Transport{
		TLSClientConfig: unpinnedClientTLS.Clone(),
		Dial: func(ctx context.Context, _ string, tCfg *tls.Config, qCfg *quic.Config) (*quic.Conn, error) {
			return persistQT.DialEarly(ctx, resolvedJ, tCfg, qCfg)
		},
	}
	defer func() { _ = persistH3.Close() }()
	persistClient := &http.Client{Transport: persistH3}

	doBeacon := func() (int, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			"https://"+scionrpc.PeerAuthority(jCS)+"/proto.control_plane.v1.SegmentCreationService/Beacon",
			bytes.NewReader([]byte("{}")))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := persistClient.Do(req)
		if err != nil {
			return 0, err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, nil
	}

	if code, err := doBeacon(); err != nil || code == http.StatusForbidden || code == http.StatusNotFound {
		t.Fatalf("pre-pin Beacon probe = (%d, %v), want mounted Beacon response", code, err)
	}

	signedTRC, err := f.app.TrustDB().SignedTRC(t.Context(), trust.NewestTRCID(f.app.IA().ISD()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.app.TrustDB().InsertTRC(t.Context(), signedTRC); err != nil {
		t.Fatal(err)
	}
	PollFor(t, RestartTimeout, "pre-pin persistent connection retired on TRC pin", func() bool {
		code, err := doBeacon()
		if err == nil {
			if code == http.StatusForbidden {
				return true
			}
			t.Fatalf("post-pin request on pre-pin connection succeeded with status %d, want retirement error", code)
		}
		return isRetiredOrCryptoErr(err)
	})
}

// TestSecuritySurfaceRemovedMemberRefused verifies across both SvcCS and
// SvcDirectory on the founder that:
//  1. Unexpired operational chains anchored in an onboarded authoritative core
//     for an unadmitted ISD-AS (presented without a founder membership) or for
//     a rotated key (presented beside the node's prior membership) are refused.
//  2. Removing that onboarded core via RemoveNode (stopped first so the lab's
//     admission policy cannot re-onboard it) immediately revokes mTLS access
//     for member chains anchored in that removed core's root across both SvcCS
//     and SvcDirectory.
func TestSecuritySurfaceRemovedMemberRefused(t *testing.T) {
	t.Parallel()
	discoverSCIONSurface(t)
	_, f, a, n := coreTrio(t, func(cfg *services.NodeConfig) {
		if cfg.Core && len(cfg.Neighbors) == 0 {
			cfg.Applications = []string{"wireguard", "voting"}
		} else {
			cfg.Applications = []string{"wireguard"}
		}
		host := netip.MustParseAddrPort(cfg.Control).Addr()
		cfg.AppArguments.Wireguard.HostPort = pinnedHostPort(t, host)
	})
	PollFor(t, TestTimeout, "founder sees authoritative core and normal node in wireguard mesh", func() bool {
		return hasMeshPeer(wireguardOf(f), a.app.IA()) && hasMeshPeer(wireguardOf(f), n.app.IA())
	})
	awaitHandshake(t, a, f.app.IA())

	doWGList := func(from *Node, creds scionrpc.Credentials, signer crypto.Signer) error {
		conn, err := from.app.Conn(0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		qt := &quic.Transport{Conn: conn}
		defer func() { _ = qt.Close() }()
		hclt := scionrpc.NewSCIONClient(scionrpc.PeerClientConfig{
			Credentials: creds,
			Key:         signer,
			Conn:        conn,
			Lease:       from.app.Provider().Lease,
		}, qt, true)
		dstWG := &scion.Addr{IA: f.app.IA(), Service: wireguard.SvcDirectory}
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			"https://"+scionrpc.PeerAuthority(dstWG)+"/wireguard.v1.DirectoryService/List",
			bytes.NewReader([]byte("{}")))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, doErr := hclt.Do(req)
		if doErr != nil {
			return doErr
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("DirectoryService/List status = %d", resp.StatusCode)
		}
		return nil
	}

	awaitCSRefusal := func(from *Node, creds scionrpc.Credentials, signer crypto.Signer, label string) {
		t.Helper()
		PollFor(t, RestartTimeout, fmt.Sprintf("SvcCS to refuse %s", label), func() bool {
			err := handshake(t, from, f.app.IA(), creds, signer)
			if err == nil {
				t.Fatalf("%s completed handshake on founder SvcCS, want TLS refusal", label)
			}
			return isCryptoTLSRefusal(err)
		})
	}

	awaitWGRefusal := func(from *Node, creds scionrpc.Credentials, signer crypto.Signer, label string) {
		t.Helper()
		PollFor(t, RestartTimeout, fmt.Sprintf("SvcDirectory to refuse %s", label), func() bool {
			err := doWGList(from, creds, signer)
			if err == nil {
				t.Fatalf("%s completed DirectoryService/List on founder SvcDirectory, want TLS refusal", label)
			}
			return isCryptoTLSRefusal(err)
		})
	}

	rotKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	unadmittedIA := addr.MustIAFrom(n.app.IA().ISD(), 0xff00000000ee)
	forgeries := []struct {
		name  string
		creds forgedCredentials
	}{
		{
			name: "unadmitted node without founder membership",
			creds: forgedCredentials{
				chain: issueAt(t, a, unadmittedIA, rotKey),
				pool:  n.app.Engine().AnchorPool,
			},
		},
		{
			name: "rotated key under authoritative-core chain beside prior membership",
			creds: forgedCredentials{
				chain:  issueAt(t, a, n.app.IA(), rotKey),
				beside: n.app.MembershipStore().Get(n.app.IA()),
				pool:   n.app.Engine().AnchorPool,
			},
		},
	}
	for _, tc := range forgeries {
		awaitCSRefusal(n, tc.creds, rotKey, tc.name)
		awaitWGRefusal(n, tc.creds, rotKey, tc.name)
	}

	// Before removing core a, a chain issued by a for n (with n's valid founder
	// membership) completes mTLS to both SvcCS and SvcDirectory on founder f;
	// stop a (so votingAuth cannot re-onboard it) and call RemoveNode(a), after
	// which that exact same credential set is refused on both surfaces.
	credsUnderA := forgedCredentials{
		chain:  issueAt(t, a, n.app.IA(), n.app.Engine().Key),
		beside: n.app.MembershipStore().Get(n.app.IA()),
		pool:   n.app.Engine().AnchorPool,
	}
	PollFor(t, RestartTimeout, "credsUnderA accepted on SvcCS before removal", func() bool {
		return handshake(t, n, f.app.IA(), credsUnderA, n.app.Engine().Key) == nil
	})
	PollFor(t, RestartTimeout, "credsUnderA accepted on SvcDirectory before removal", func() bool {
		return doWGList(n, credsUnderA, n.app.Engine().Key) == nil
	})

	a.Stop(t)
	if err := f.app.RemoveNode(t.Context(), a.app.IA()); err != nil {
		t.Fatal(err)
	}
	for _, node := range []*Node{f, n} {
		awaitRemovalPinned(t, node, a.app.IA())
	}
	awaitHandshake(t, n, f.app.IA())
	awaitCSRefusal(n, credsUnderA, n.app.Engine().Key, "chain under removed core")
	awaitWGRefusal(n, credsUnderA, n.app.Engine().Key, "chain under removed core")
}

func isCryptoTLSRefusal(err error) bool {
	var qte *quic.TransportError
	if errors.As(err, &qte) && qte.ErrorCode.IsCryptoError() {
		return true
	}
	var certErr *tls.CertificateVerificationError
	return errors.As(err, &certErr)
}

func isRetiredOrCryptoErr(err error) bool {
	if isCryptoTLSRefusal(err) {
		return true
	}
	var h3e *http3.Error
	if errors.As(err, &h3e) && h3e.ErrorCode == http3.ErrCodeRequestRejected {
		return true
	}
	var qae *quic.ApplicationError
	return errors.As(err, &qae) && qae.ErrorCode == quic.ApplicationErrorCode(http3.ErrCodeRequestRejected)
}

func selfSignedClientCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
