package services

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/scionproto/scion/pkg/addr"

	"github.com/fancl20/cion/internal/supervise"
	"github.com/fancl20/cion/pkg/apps"
	"github.com/fancl20/cion/pkg/apps/portal"
	"github.com/fancl20/cion/pkg/core/trust"
	"github.com/fancl20/cion/pkg/core/webpki/webpkitest"
	"github.com/fancl20/cion/pkg/libs/underlay"
	"github.com/fancl20/cion/pkg/modules/enrollauth"
	"github.com/fancl20/cion/pkg/modules/links"
)

// setupFounderNode assembles a founding core from the minimal run arguments
// with the mutation applied, its static-file identity minted, on a loopback
// host of the package's own: the founder binds its fixed endpoint and
// rendezvous ports on the control host. The group releases it at cleanup.
func setupFounderNode(t *testing.T, mutate func(*NodeConfig)) *node {
	t.Helper()
	ca := webpkitest.New(t)
	cfg := nodeConfig()
	cfg.State = t.TempDir()
	cfg.Internal = "127.0.0.124:30044"
	cfg.Control = "127.0.0.124:30042"
	cfg.CertFile, cfg.KeyFile = ca.CertFile, ca.KeyFile
	mutate(&cfg)
	group, _ := supervise.New(t.Context())
	n, err := setupNode(t.Context(), group, cfg, DefaultDataplaneOptions(), underlay.Kernel)
	if err != nil {
		t.Fatal(errors.Join(err, group.Stop()))
	}
	t.Cleanup(func() {
		if err := group.Stop(); err != nil {
			t.Errorf("releasing the node: %v", err)
		}
	})
	return n
}

// roleLoopNames returns the names of the role's loops, in the order start
// hands them to the group.
func roleLoopNames(n *node) []string {
	var names []string
	for _, l := range n.roleLoops {
		names = append(names, l.name)
	}
	return names
}

// TestFailedBootReleasesTheHostPort checks the shared host port across a
// boot that fails at the identity, the state directory's ISD-AS unreadable:
// the node holds the port from before the identity loads, and the group's
// stop frees it.
func TestFailedBootReleasesTheHostPort(t *testing.T) {
	ca := webpkitest.New(t)
	host := netip.MustParseAddr("127.0.0.124")
	reserved, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(host, 0)))
	if err != nil {
		t.Fatal(err)
	}
	port := reserved.LocalAddr().(*net.UDPAddr).AddrPort()
	if err := reserved.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := nodeConfig()
	cfg.State = t.TempDir()
	cfg.Internal = "127.0.0.124:30044"
	cfg.Control = "127.0.0.124:30042"
	cfg.CertFile, cfg.KeyFile = ca.CertFile, ca.KeyFile
	cfg.AppArguments.Wireguard.HostPort = port.Port()
	if err := os.WriteFile(filepath.Join(cfg.State, trust.IAFile), []byte("not an ISD-AS"), 0o600); err != nil {
		t.Fatal(err)
	}

	group, _ := supervise.New(t.Context())
	if _, err := setupNode(t.Context(), group, cfg, DefaultDataplaneOptions(), underlay.Kernel); err == nil {
		t.Fatal("a boot on an unreadable ISD-AS succeeded")
	}
	if c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(port)); err == nil {
		_ = c.Close()
		t.Errorf("the failed boot left %v free before its group stopped, want it held", port)
	}
	if err := group.Stop(); err != nil {
		t.Fatalf("releasing the failed boot: %v", err)
	}
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(port))
	if err != nil {
		t.Fatalf("the shared host port after the group stopped: %v", err)
	}
	_ = c.Close()
}

// TestServiceRegistrationsCarryDeliveryHost checks the host the service
// registrations deliver to: the control host a concrete bind names, and —
// under the wildcard bind — the internal address's, the loopback the
// internal link already sends from and every wildcard-bound receiver covers.
func TestServiceRegistrationsCarryDeliveryHost(t *testing.T) {
	n := resolvedNode(t, func(c *NodeConfig) { c.Control = "127.0.0.1:30042" })
	if got, want := n.deliveryHost().IP(), n.cfg.controlAddr.Addr(); got != want {
		t.Errorf("the delivery host = %v, want the control host %v", got, want)
	}
	w := resolvedNode(t, func(c *NodeConfig) { c.Control = "0.0.0.0" })
	if got, want := w.deliveryHost().IP(), w.cfg.internalAddr.Addr(); got != want {
		t.Errorf("the wildcard's delivery host = %v, want the internal address's %v", got, want)
	}
}

// TestSetupNodeConsumesResolution checks the phases hold what resolve built
// once: the trust service, the TRC decision, and the applications'
// environment hold the one authorizer instance, and the applications that
// load are the entries resolve selected.
func TestSetupNodeConsumesResolution(t *testing.T) {
	n := setupFounderNode(t, func(c *NodeConfig) { c.EnrollAuth = "cidrs=192.0.2.0/24" })

	auth := n.cfg.enrollAuth
	if auth == nil {
		t.Fatal("resolve built no authorizer")
	}
	trustService := n.services.TrustService
	decider := n.trcDecision.(*trust.TRCDecider)
	for holder, got := range map[string]enrollauth.AdmissionAuthorizer{
		"the trust service":             trustService.Authorizer,
		"the TRC decision":              decider.Authorizer,
		"the applications' environment": n.appEnvironment().Authorizer,
	} {
		if got != auth {
			t.Errorf("%s holds %p, want resolve's %p", holder, got, auth)
		}
	}

	var selected, loaded []string
	for _, e := range n.cfg.apps {
		selected = append(selected, e.Name)
	}
	for _, l := range n.apps {
		loaded = append(loaded, l.Name)
	}
	if len(selected) == 0 {
		t.Fatal("resolve selected no application")
	}
	if diff := cmp.Diff(selected, loaded); diff != "" {
		t.Errorf("the loaded applications differ from resolve's entries "+
			"(-selected +loaded):\n%s", diff)
	}
}

// TestSetupFounderBuildsItsParts checks the founder's case of the role
// switch: the products the later phases take — no engine remote, a true
// nil, and the issuer, the TRC decision, and the WebPKI identity — and the
// role's loops, enrollment and rotation alone for a static-file identity
// and an unset policy.
func TestSetupFounderBuildsItsParts(t *testing.T) {
	n := setupFounderNode(t, func(*NodeConfig) {})
	if n.remote != nil {
		t.Errorf("the founder's engine remote = %v, want none", n.remote)
	}
	if n.issuer == nil || n.trcDecision == nil || n.certMgr == nil || n.webPKI == nil {
		t.Errorf("the founder's products: issuer %v, decision %v, identity %v, TLS %v; "+
			"want every one", n.issuer, n.trcDecision, n.certMgr, n.webPKI)
	}
	if diff := cmp.Diff([]string{"enrollment", "rotation watch"}, roleLoopNames(n)); diff != "" {
		t.Errorf("the founder's loops (-want +got):\n%s", diff)
	}
}

// TestSetupFounderRunsTheAuthorizer checks the founder's loops under a
// selected method with loops of its own: the Telegram authorizer's poll
// joins them.
func TestSetupFounderRunsTheAuthorizer(t *testing.T) {
	n := setupFounderNode(t, func(c *NodeConfig) {
		c.EnrollAuth = "telegram=-1002147483647:7481532:AAFtoken"
	})
	want := []string{"enrollment", "rotation watch", "enrollment authorizer"}
	if diff := cmp.Diff(want, roleLoopNames(n)); diff != "" {
		t.Errorf("the founder's loops (-want +got):\n%s", diff)
	}
}

// TestSetupFounderServesTheConsole checks the portal's assembly on the
// founder: the method's loop joins the role's, the console application
// loads beside it, the HTTPS server binds for it though nothing else mounts
// and the identity is static files, and the server answers its page and its
// API beneath /admin/.
func TestSetupFounderServesTheConsole(t *testing.T) {
	n := setupFounderNode(t, func(c *NodeConfig) {
		c.EnrollAuth = "portal"
		c.Coordination = &CoordinationOptions{Addr: "127.0.0.124:0"}
	})
	want := []string{"enrollment", "rotation watch", "enrollment authorizer"}
	if diff := cmp.Diff(want, roleLoopNames(n)); diff != "" {
		t.Errorf("the founder's loops (-want +got):\n%s", diff)
	}
	console, ok := apps.AppOf(n.apps, "portal").(*portal.App)
	if !ok {
		t.Fatalf("the founder loaded %v, want the portal application", n.apps)
	}
	if console.SetupLink() == "" {
		t.Error("the fresh console holds no setup link")
	}
	if n.httpsLn == nil {
		t.Fatal("the console's founder bound no HTTPS listener")
	}
	for path, status := range map[string]int{
		"/admin/":            http.StatusOK,
		"/admin/api/session": http.StatusOK,
		"/admin/api/nodes":   http.StatusUnauthorized,
	} {
		rec := httptest.NewRecorder()
		n.httpsHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet,
			"https://"+webpkitest.Domain+path, nil))
		if rec.Code != status {
			t.Errorf("GET %s = %d, want %d", path, rec.Code, status)
		}
	}
}

// TestConnsShareTheECNState checks that every conn the node opens shares
// the node's one ECN state.
func TestConnsShareTheECNState(t *testing.T) {
	n := setupFounderNode(t, func(*NodeConfig) {})
	if got := n.connConfig(0).ECN; n.ecn == nil || got != n.ecn {
		t.Fatalf("the conns' ECN state = %p, want the node's %p", got, n.ecn)
	}
}

// TestLinkStoreWritesSignal checks the node's link store: a write through
// it, whoever makes it, wakes the data plane loop and nudges the link state,
// whose next publish carries the entry the write lands.
func TestLinkStoreWritesSignal(t *testing.T) {
	n := setupFounderNode(t, func(*NodeConfig) {})
	if err := n.publishLinkState(t.Context()); err != nil {
		t.Fatal(err)
	}
	if state := n.bus.Links().Latest(); len(state.Table()) != 0 {
		t.Fatalf("the founder's link table = %v, want empty", state.Table())
	}
	for _, c := range []chan struct{}{n.linkChanges, n.linkNudges} {
		select {
		case <-c:
		default:
		}
	}
	neighbor := addr.MustIAFrom(n.ident.ia.ISD(), 0xfd0000000099)
	l := &links.Link{
		NeighborIA: neighbor,
		Local:      netip.MustParseAddrPort("127.0.0.124:31001"),
		Remote:     netip.MustParseAddrPort("127.0.0.124:31002"),
		State:      links.StateEstablished,
	}
	if err := n.linkStore.Insert(t.Context(), l); err != nil {
		t.Fatal(err)
	}
	select {
	case <-n.linkChanges:
	default:
		t.Error("the write did not wake the data plane loop")
	}
	select {
	case <-n.linkNudges:
	default:
		t.Error("the write did not nudge the link state")
	}
	if err := n.publishLinkState(t.Context()); err != nil {
		t.Fatal(err)
	}
	state := n.bus.Links().Latest()
	if got, ok := state.Table()[l.IfID]; !ok || !got.Equal(neighbor) {
		t.Errorf("the link table after the write = %v, want interface %d naming %v",
			state.Table(), l.IfID, neighbor)
	}
}

// TestLinkStateOf checks the link state the store's entries make up: every
// live entry, its verdict down only where the monitor holds it down — an
// interface the monitor runs no session for is up — and its observation;
// a retired entry is no link.
func TestLinkStateOf(t *testing.T) {
	up := &links.Link{IfID: 1, NeighborIA: addr.MustIAFrom(20, 0xfd0000000001), State: links.StateEstablished}
	down := &links.Link{IfID: 2, NeighborIA: addr.MustIAFrom(20, 0xfd0000000002), State: links.StateEstablished}
	unseen := &links.Link{IfID: 3, NeighborIA: addr.MustIAFrom(20, 0xfd0000000003), State: links.StateCandidate}
	retired := &links.Link{IfID: 4, NeighborIA: addr.MustIAFrom(20, 0xfd0000000004), State: links.StateRetired}
	seen := netip.MustParseAddrPort("192.0.2.1:30000")
	state := linkStateOf(
		[]*links.Link{up, down, unseen, retired},
		map[uint16]bool{1: true, 2: false, 4: true},
		func(ifID uint16) netip.AddrPort {
			if ifID == 1 {
				return seen
			}
			return netip.AddrPort{}
		})

	wantTable := map[uint16]addr.IA{1: up.NeighborIA, 2: down.NeighborIA, 3: unseen.NeighborIA}
	if diff := cmp.Diff(wantTable, state.Table()); diff != "" {
		t.Errorf("link table (-want +got):\n%s", diff)
	}
	wantUsable := map[uint16]addr.IA{1: up.NeighborIA, 3: unseen.NeighborIA}
	if diff := cmp.Diff(wantUsable, state.Usable()); diff != "" {
		t.Errorf("usable links (-want +got):\n%s", diff)
	}
	if got := state.Observed(1); got != seen {
		t.Errorf("interface 1 observed %v, want %v", got, seen)
	}
}
