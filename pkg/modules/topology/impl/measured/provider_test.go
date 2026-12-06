package measured

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fancl20/cion/pkg/core/trust/trusttest"

	"github.com/google/go-cmp/cmp"
	"github.com/scionproto/scion/pkg/addr"

	"github.com/fancl20/cion/pkg/core/trust"
	"github.com/fancl20/cion/pkg/libs/bus"
	"github.com/fancl20/cion/pkg/libs/loops"
	"github.com/fancl20/cion/pkg/libs/scion"
	"github.com/fancl20/cion/pkg/libs/scionrpc"
	"github.com/fancl20/cion/pkg/libs/segment"
	"github.com/fancl20/cion/pkg/libs/underlay"
	"github.com/fancl20/cion/pkg/modules/links"
	"github.com/fancl20/cion/pkg/modules/links/impl/memory"
	"github.com/fancl20/cion/pkg/modules/topology"
	"github.com/fancl20/cion/pkg/modules/topology/impl/providertest"
	nodev1 "github.com/fancl20/cion/proto/node/v1"
	nodev1connect "github.com/fancl20/cion/proto/node/v1/nodev1connect"
)

// zeroconfDraw is a first start's provisional draw: a private-range ISD-AS
// whose ISD the provider completes.
var zeroconfDraw = addr.MustIAFrom(20, 0xfd0000000051)

// TestZeroconfCompletesByEcho checks the measured completion: a first
// start's provisional ISD draw is completed from a bootstrap neighbor's
// rendezvous reply — the AS drawn kept, the ISD the network's — with the
// bootstrap remembered so the seed lands retargeted.
func TestZeroconfCompletesByEcho(t *testing.T) {
	f := newRendezvousFixture(t, func(cfg *RendezvousConfig) {
		cfg.IA = rendezvousIA
	})
	z, err := New(Config{
		Neighbors:   []string{f.addr.String()},
		ControlHost: netip.MustParseAddr("127.0.0.1"),
	})
	if err != nil {
		t.Fatal(err)
	}
	ia, err := z.CompleteIdentity(context.Background(), zeroconfDraw)
	if err != nil {
		t.Fatal(err)
	}
	if ia.ISD() != rendezvousIA.ISD() {
		t.Errorf("completed ISD = %d, want the answering neighbor's %d",
			ia.ISD(), rendezvousIA.ISD())
	}
	if ia.AS() != zeroconfDraw.AS() {
		t.Errorf("completed AS = %x, want the drawn %x", ia.AS(), zeroconfDraw.AS())
	}
	if z.bootstrap == nil || z.bootstrap.target != f.addr {
		t.Error("the bootstrap's reply was not kept for the seed")
	}

	// The seed lands the bootstrap's neighbor retargeted: the reply's
	// addresses carry, the entry a candidate.
	store := memory.New()
	z.Wire(topology.Environment{IA: ia, Store: store, Bus: bus.New()})
	if err := z.Seed(context.Background()); err != nil {
		t.Fatal(err)
	}
	entry, err := store.ByNeighbor(context.Background(), rendezvousIA)
	if err != nil || entry == nil {
		t.Fatalf("no seeded entry (%v)", err)
	}
	if entry.State != links.StateCandidate || entry.Remote != z.bootstrap.reply.LinkAddr {
		t.Errorf("seeded entry = %+v, want the retargeted candidate", entry)
	}
}

// TestZeroconfCoreDrawIsFinal checks the founding core's completion: its
// draw is its network's name already, so the identity returns unchanged and
// no dial is made — a dead rendezvous would fail it.
func TestZeroconfCoreDrawIsFinal(t *testing.T) {
	z, err := New(Config{
		Core:      true,
		Neighbors: []string{"127.0.0.1:1"}, // nothing answers there
	})
	if err != nil {
		t.Fatal(err)
	}
	ia, err := z.CompleteIdentity(context.Background(), zeroconfDraw)
	if err != nil {
		t.Fatal(err)
	}
	if ia != zeroconfDraw {
		t.Errorf("the core's completed identity = %v, want the draw %v", ia, zeroconfDraw)
	}
}

// TestZeroconfFirstStartNeedsNeighbor checks the measured provider's half of
// the first-start neighbor requirement: a non-core with no
// --topology.neighbor and an empty store refuses to start, one with
// a neighbor does not.
func TestZeroconfFirstStartNeedsNeighbor(t *testing.T) {
	z, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := z.CompleteIdentity(context.Background(), zeroconfDraw); err == nil {
		t.Error("a non-core's first start without a --topology.neighbor completed")
	}
	z, err = New(Config{Neighbors: []string{"127.0.0.1:1"}})
	if err != nil {
		t.Fatal(err)
	}
	z.Wire(topology.Environment{Store: memory.New(), Bus: bus.New()})
	if _, err := z.CompleteIdentity(context.Background(), zeroconfDraw); err == nil {
		t.Error("a first start whose bootstrap neighbor never answered completed")
	}
	// The same empty store seeds cleanly once a neighbor is named and
	// answered — the requirement is the neighbor, not the store.
	f := newRendezvousFixture(t, func(cfg *RendezvousConfig) {
		cfg.IA = rendezvousIA
	})
	z, err = New(Config{Neighbors: []string{f.addr.String()}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := z.CompleteIdentity(context.Background(), zeroconfDraw); err != nil {
		t.Fatal(err)
	}
	z.Wire(topology.Environment{Store: memory.New(), Bus: bus.New()})
	if err := z.Seed(context.Background()); err != nil {
		t.Fatalf("seeding with a bootstrap neighbor: %v", err)
	}
}

// TestZeroconfMounts checks the mounts: the measured provider mounts the
// in-band link service and the node directory's service on every node, at
// the patterns the handlers name. The conventional rendezvous port is part
// of what mounts, so each join takes a loopback host of this package's own
// — the shared first host's fixed slot is not this suite's to hold.
func TestZeroconfMounts(t *testing.T) {
	joined := func(t *testing.T, host string, core bool) []string {
		t.Helper()
		z, err := New(Config{
			Core:        core,
			ControlHost: netip.MustParseAddr(host),
			NewConn:     func() (*scion.Conn, error) { return nil, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		z.Wire(topology.Environment{Store: memory.New(), Bus: bus.New()})
		// Mounts binds the rendezvous port; releasing it lets a rerun of the
		// test in the same process bind it again.
		t.Cleanup(func() { _ = z.Close() })
		mounts, err := z.Mounts()
		if err != nil {
			t.Fatal(err)
		}
		patterns := make([]string, 0, len(mounts))
		for _, m := range mounts {
			patterns = append(patterns, m.Pattern)
		}
		return patterns
	}
	linkPath := "/" + nodev1connect.LinkServiceName + "/"
	directoryPath := "/" + nodev1connect.DirectoryServiceName + "/"
	// Hosts no integration lab takes: the testnetwork pool starts above
	// 127.0.0.0/24, so the package-parallel run holds no rendezvous collision.
	want := []string{linkPath, directoryPath}
	if got := joined(t, "127.0.0.119", false); !slices.Equal(got, want) {
		t.Errorf("a non-core's mounts = %v, want %v", got, want)
	}
	if got := joined(t, "127.0.0.120", true); !slices.Equal(got, want) {
		t.Errorf("the core's mounts = %v, want %v", got, want)
	}
}

// TestProviderRunReturnsAndCloseReleases checks the provider's loops and
// sockets: a joiner assembled through Mounts on a loopback host no other
// test of the package takes, with NewConn drawing real conns, holds Run
// while its acceptor answers and returns from it once its context is
// canceled, and after Close a read on each drawn conn reports net.ErrClosed
// and the rendezvous port binds again.
func TestProviderRunReturnsAndCloseReleases(t *testing.T) {
	host := netip.MustParseAddr("127.0.0.122")
	var drawn []*scion.Conn
	z, err := New(Config{
		ControlHost: host,
		NewConn: func() (*scion.Conn, error) {
			conn, err := scion.NewConn(scion.ConnConfig{
				IA:           zeroconfDraw,
				Bind:         netip.AddrPortFrom(host, 0).String(),
				InternalAddr: netip.AddrPortFrom(host, 30001).String(),
				MACKey:       make([]byte, 16),
			})
			if err == nil {
				drawn = append(drawn, conn)
			}
			return conn, err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	z.Wire(topology.Environment{IA: zeroconfDraw, Store: memory.New(), Bus: bus.New()})
	if _, err := z.Mounts(); err != nil {
		t.Fatal(err)
	}
	if len(drawn) != 2 {
		t.Fatalf("NewConn drew %d conns, want the punches' and the probe's", len(drawn))
	}

	ctx, cancel := context.WithCancel(context.Background())
	returned := make(chan struct{})
	go func() {
		z.Run(ctx)
		close(returned)
	}()
	if _, _, _, err := RendezvousEcho(context.Background(), underlay.Kernel, netip.AddrPortFrom(host, 0),
		netip.AddrPortFrom(host, RendezvousPort), addr.IA(0),
		netip.AddrPortFrom(host, 4242)); err != nil {
		t.Fatalf("the acceptor did not answer while Run served: %v", err)
	}
	select {
	case <-returned:
		t.Fatal("Run returned before its context ended")
	default:
	}
	cancel()
	var expired <-chan time.Time
	if deadline, ok := t.Deadline(); ok {
		expired = time.After(time.Until(deadline) - 5*time.Second)
	}
	select {
	case <-returned:
	case <-expired:
		t.Fatal("Run kept running after its context ended")
	}

	if err := z.Close(); err != nil {
		t.Fatalf("Close = %v", err)
	}
	for i, conn := range drawn {
		// A past deadline ends a read on a conn Close left open.
		_ = conn.SetReadDeadline(time.Now())
		if _, _, err := conn.ReadFrom(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
			t.Errorf("a read on drawn conn %d = %v, want net.ErrClosed", i, err)
		}
	}
	rebound, err := net.ListenUDP("udp",
		net.UDPAddrFromAddrPort(netip.AddrPortFrom(host, RendezvousPort)))
	if err != nil {
		t.Fatalf("rebinding the rendezvous port: %v", err)
	}
	_ = rebound.Close()
}

// TestContract runs the module's shared contract suite: a founding core
// whose draw is final, seeding an entry per --topology.neighbor, idempotent by
// rendezvous address.
func TestContract(t *testing.T) {
	providertest.Run(t, providertest.Suite{
		New: func(t *testing.T) topology.Provider {
			z, err := New(Config{
				Core:      true,
				Neighbors: []string{"127.0.0.1:1"}, // nothing answers there
			})
			if err != nil {
				t.Fatal(err)
			}
			return z
		},
		Store: memory.New(),
	})
}

// wiredSelf wires the provider to a bus of its own and returns the bus's
// topic of the node's own state.
func wiredSelf(z *Provider) *bus.Topic[bus.SelfState] {
	b := bus.New()
	z.Wire(topology.Environment{Bus: b})
	return b.Self()
}

// TestSelfHost checks the host the node's own state carries: a joiner's
// names none at wiring and follows its directories' views — the host its
// own entry names first in the scope that holds the founder's entry, else
// in the scope of the least ID that holds one, a view naming neither
// keeping it; the founding core's literal domain publishes at wiring, and a
// name publishes the lookup's answer of the family the control host binds —
// the wildcard's first answer, which names no family to filter by — nothing
// before an answer lands, and the last answer held through a failed lookup.
func TestSelfHost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		control := netip.MustParseAddr("10.0.0.7")
		z, err := New(Config{ControlHost: control})
		if err != nil {
			t.Fatal(err)
		}
		b := bus.New()
		z.Wire(topology.Environment{IA: linkIA, Bus: b})
		if got := b.Self().Latest().Host; got.IsValid() {
			t.Errorf("a joiner's host at wiring = %v, want none", got)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go z.runSelfHost(ctx)
		inside, outside := netip.MustParseAddr("10.0.0.7"), netip.MustParseAddr("203.0.113.7")
		own := func(hosts ...string) bus.DirectoryEntry {
			e := bus.DirectoryEntry{IA: linkIA}
			for _, h := range hosts {
				e.Addresses = append(e.Addresses, bus.Address{
					RendezvousAddr: netip.AddrPortFrom(netip.MustParseAddr(h), RendezvousPort),
				})
			}
			return e
		}
		b.Directory().Publish(bus.NewDirectory(nil,
			bus.NewScope(bus.DirectoryID{2}, own(outside.String())),
			bus.NewScope(bus.DirectoryID{1}, own(inside.String()))))
		synctest.Wait()
		if got := b.Self().Latest().Host; got != inside {
			t.Errorf("with no engine to name the founder the host = %v, want the least ID's %v", got, inside)
		}
		b.Directory().Publish(bus.NewDirectory(nil, bus.NewScope(bus.DirectoryID{3})))
		synctest.Wait()
		if got := b.Self().Latest().Host; got != inside {
			t.Errorf("a view naming no host of its own moved the host to %v, want %v kept", got, inside)
		}

		// The founder's scope wins over the least ID.
		v := bus.NewDirectory(nil,
			bus.NewScope(bus.DirectoryID{2}, own(outside.String(), "203.0.113.8"),
				bus.DirectoryEntry{IA: founderIA}),
			bus.NewScope(bus.DirectoryID{1}, own(inside.String())))
		if got, ok := selfHost(v, linkIA, founderIA); !ok || got != outside {
			t.Errorf("selfHost = %v (%t), want the founder's scope's first host %v", got, ok, outside)
		}
		if _, ok := selfHost(bus.NewDirectory(nil, bus.NewScope(bus.DirectoryID{1},
			bus.DirectoryEntry{IA: founderIA})), linkIA, founderIA); ok {
			t.Error("selfHost named a host of a view holding no entry of the node's own")
		}

		// The core's literal domain is its host from the start.
		literal := netip.MustParseAddr("192.0.2.30")
		lit, err := New(Config{Core: true, Domain: literal.String(), ControlHost: control})
		if err != nil {
			t.Fatal(err)
		}
		if got := wiredSelf(lit).Latest().Host; got != literal {
			t.Errorf("the literal core's host = %v, want %v", got, literal)
		}

		// A name's host is the lookup loop's answer, held through a failure.
		lookups := func(failing *atomic.Bool, addrs ...netip.Addr) underlay.Sockets {
			return underlay.Sockets{LookupNetIP: func(context.Context, string, string) ([]netip.Addr, error) {
				if failing.Load() {
					return nil, errors.New("no such name")
				}
				return addrs, nil
			}}
		}
		lookedUp := func(control netip.Addr, failing *atomic.Bool, addrs ...netip.Addr) *bus.Topic[bus.SelfState] {
			core, err := New(Config{
				Core: true, Domain: "core.example.org", ControlHost: control,
				Sockets: lookups(failing, addrs...),
			})
			if err != nil {
				t.Fatal(err)
			}
			coreSelf := wiredSelf(core)
			if got := coreSelf.Latest().Host; got.IsValid() {
				t.Errorf("the core's host before a lookup = %v, want the zero address", got)
			}
			go core.runDomain(t.Context())
			synctest.Wait()
			return coreSelf
		}
		failing := new(atomic.Bool)
		coreSelf := lookedUp(control, failing,
			netip.MustParseAddr("2001:db8::1"), // the wrong family
			netip.MustParseAddr("192.0.2.20"))
		if got := coreSelf.Latest().Host; got != netip.MustParseAddr("192.0.2.20") {
			t.Errorf("the core's host = %v, want its domain's 192.0.2.20", got)
		}
		failing.Store(true)
		time.Sleep(domainSuccessTTL)
		synctest.Wait()
		if got := coreSelf.Latest().Host; got != netip.MustParseAddr("192.0.2.20") {
			t.Errorf("the core's host after a failed lookup = %v, want the last answer held", got)
		}

		first := netip.MustParseAddr("2001:db8::2")
		wildCore := lookedUp(netip.MustParseAddr("0.0.0.0"), new(atomic.Bool),
			first, netip.MustParseAddr("192.0.2.21"))
		if got := wildCore.Latest().Host; got != first {
			t.Errorf("the wildcard core's host = %v, want the resolver's first answer %v", got, first)
		}

		never := new(atomic.Bool)
		never.Store(true)
		if got := lookedUp(control, never).Latest().Host; got.IsValid() {
			t.Errorf("the core's unanswered host = %v, want the zero address", got)
		}
	})
}

// TestStrandedRedial checks the stranded dialer: an unstranded node's dial
// pass skips the retired entries, and a stranded one — the selection loop's
// window found no reachable candidate from the directory — re-dials the
// rendezvous addresses the table already holds, an answered re-dial reviving
// the entry as a passive candidate, though it retired active, with the
// recorded sides for the sweep to settle by the peer's evidence.
func TestStrandedRedial(t *testing.T) {
	f := newRendezvousFixture(t, func(cfg *RendezvousConfig) {
		cfg.IA = rendezvousIA
	})
	z, err := New(Config{ControlHost: netip.MustParseAddr("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	store := memory.New()
	z.Wire(topology.Environment{IA: zeroconfDraw, Store: store, Bus: bus.New()})
	retired := &links.Link{
		NeighborIA: rendezvousIA,
		Local:      netip.MustParseAddrPort("127.0.0.1:29001"),
		Remote:     netip.MustParseAddrPort("127.0.0.1:29002"),
		Rendezvous: f.addr,
		State:      links.StateRetired,
		Mode:       links.ModeActive,
	}
	if err := store.Insert(context.Background(), retired); err != nil {
		t.Fatal(err)
	}
	entryOf := func() *links.Link {
		entries, err := store.All(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range entries {
			if l.IfID == retired.IfID {
				return l
			}
		}
		t.Fatal("the retired entry vanished")
		return nil
	}

	// Not stranded: the retired entry keeps its state.
	z.dialJoins(context.Background())
	if entry := entryOf(); entry.State != links.StateRetired {
		t.Fatalf("an unstranded dial pass revived the retired entry to %v", entry.State)
	}

	// Stranded: the re-dial revives it as a passive candidate, the reply's
	// sides recorded.
	z.stranded.Store(true)
	z.dialJoins(context.Background())
	entry := entryOf()
	if entry.State != links.StateCandidate || entry.Mode != links.ModePassive {
		t.Errorf("the revived entry = %v, %v, want a passive candidate", entry.State, entry.Mode)
	}
	if !entry.Remote.IsValid() || entry.RemoteIfID == 0 {
		t.Errorf("the revived entry's remote = %v, interface %d, want the reply's side",
			entry.Remote, entry.RemoteIfID)
	}
}

// strandedDialer returns a stranded provider over a store holding the given
// entries, claiming its own ISD-AS so that no two dialers meet in the
// acceptor's per-ISD-AS rate limit.
func strandedDialer(t *testing.T, ia addr.IA, entries ...*links.Link) (*Provider, *memory.DB) {
	t.Helper()
	z, store := wiredProvider(t, ia, entries...)
	z.stranded.Store(true)
	return z, store
}

// TestStrandedRevivalConfirms checks the revival's confirm: a stranded pass
// returns the entry it revived, and the revived entry's link request
// establishes it on the reply's side, whatever the confirm pass did before.
func TestStrandedRevivalConfirms(t *testing.T) {
	f := newRendezvousFixture(t, func(cfg *RendezvousConfig) {
		cfg.IA = rendezvousIA
	})
	retired := retiredLink(rendezvousIA, f.addr, 29021)
	retired.Retired = time.Now().Add(-time.Minute)
	z, store := strandedDialer(t, zeroconfDraw, retired)
	revived := z.dialJoins(context.Background())
	if len(revived) != 1 || revived[0].IfID != retired.IfID {
		t.Fatalf("the pass revived %v, want the retired entry", revived)
	}
	if !revived[0].Retired.IsZero() {
		t.Errorf("the revived link is retired at %v, want its retirement ended", revived[0].Retired)
	}
	fake := &fakeLinkServiceClient{reply: &nodev1.LinkReply{LocalAddr: "127.0.0.1:4242", IfId: 9}}
	z.linker = linkClientOf(map[*links.Link]*fakeLinkServiceClient{revived[0]: fake})
	z.confirmLanded(context.Background(), revived[0])
	entry := entryByIfID(t, store, retired.IfID)
	if entry.State != links.StateEstablished || entry.RemoteIfID != 9 ||
		entry.Remote != netip.MustParseAddrPort("127.0.0.1:4242") {
		t.Errorf("the revived entry = %+v, want established on the reply's side", entry)
	}
	if got := fake.requests.Load(); got != 1 {
		t.Errorf("the revival sent %d link requests, want one", got)
	}
}

// TestStrandedRevivalDropsAMovedLink checks a stranded revival whose entry
// another loop brought back between the dial's read and its landing: a
// revival lands only on the retired entry as it was read, so the entry keeps
// that loop's change and the pass lands nothing.
func TestStrandedRevivalDropsAMovedLink(t *testing.T) {
	f := newRendezvousFixture(t, func(cfg *RendezvousConfig) {
		cfg.IA = rendezvousIA
	})
	retired := retiredLink(rendezvousIA, f.addr, 29022)
	store := &changedStore{DB: memory.New()}
	z, err := New(Config{ControlHost: netip.MustParseAddr("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	z.Wire(topology.Environment{IA: zeroconfDraw, Store: store, Bus: bus.New()})
	z.stranded.Store(true)
	if err := store.Insert(context.Background(), retired); err != nil {
		t.Fatal(err)
	}
	// Another loop brings the link back as the dial reads the table.
	store.afterAll = func(ctx context.Context) error {
		back := *retired
		back.State = links.StateEstablished
		return store.CompareAndSwap(ctx, retired, &back)
	}
	store.all.Store(true)
	if landed := z.dialJoins(context.Background()); len(landed) != 0 {
		t.Errorf("the pass landed %v, want nothing: the revival lost its entry", landed)
	}
	if !acceptorMinted(t, f, retired.Local) {
		t.Fatal("the acceptor holds no entry of the dial; a dial never answered lands nothing all the same")
	}
	if entry := entryByIfID(t, store, retired.IfID); entry.State != links.StateEstablished ||
		entry.Local != retired.Local || entry.Remote != retired.Remote || entry.Mode != retired.Mode {
		t.Errorf("the retired entry after the dropped revival = %+v, want the other loop's link back "+
			"on the retired entry's own side %+v", entry, retired)
	}
}

// TestConfirmPassRetriesSoon checks the confirm pass's first retry: an
// entry whose confirm found no answer is confirmed again confirmPassRetry
// later, well inside a selection window.
func TestConfirmPassRetriesSoon(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		held := liveLink(rendezvousIA, 29041)
		z, _ := wiredProvider(t, zeroconfDraw, held)
		fake := &fakeLinkServiceClient{err: errors.New("the node holds no chain yet")}
		z.linker = linkClientOf(map[*links.Link]*fakeLinkServiceClient{held: fake})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go z.runConfirmPass(ctx)
		synctest.Wait()
		first := fake.requests.Load()
		time.Sleep(confirmPassRetry)
		synctest.Wait()
		if got := fake.requests.Load(); got <= first {
			t.Errorf("%d confirms %v after the first %d, want a retry", got-first, confirmPassRetry, first)
		}
	})
}

// TestConfirmPassWaitsForTheChain checks the confirm pass's start: a node
// holding no chain confirms nothing, for no peer's channel admits it, and
// confirms its entries within a poll of its chain's arrival.
func TestConfirmPassWaitsForTheChain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		founder := newFounded(t)
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		held := liveLink(rendezvousIA, 29051)
		z, _ := wiredProvider(t, directoryIA, held)
		z.env.Engine = trust.NewEngine(directoryIA, key, &trust.NetworkProvider{DB: founder.DB},
			trusttest.Unchecked{})
		fake := &fakeLinkServiceClient{reply: &nodev1.LinkReply{LocalAddr: "127.0.0.1:4242", IfId: 9}}
		z.linker = linkClientOf(map[*links.Link]*fakeLinkServiceClient{held: fake})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go z.runConfirmPass(ctx)
		time.Sleep(time.Minute)
		synctest.Wait()
		if got := fake.requests.Load(); got != 0 {
			t.Fatalf("%d confirms without a chain, want none", got)
		}

		csr, err := trust.CreateCSR(directoryIA, key)
		if err != nil {
			t.Fatal(err)
		}
		chain, err := founder.Issuer.IssueChain(csr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := founder.DB.InsertChain(t.Context(), chain); err != nil {
			t.Fatal(err)
		}
		time.Sleep(confirmPassChainPoll)
		synctest.Wait()
		if got := fake.requests.Load(); got != 1 {
			t.Errorf("%d confirms a poll after the chain, want one", got)
		}
	})
}

// TestJoinDialsConfirmTheLanded checks the join loop's confirms: a landed
// seed's link request is retried on its backoff while the peer refuses it,
// until one answers and establishes the seed, which is then forgotten.
func TestJoinDialsConfirmTheLanded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		seed := liveLink(rendezvousIA, 29031)
		seed.State = links.StateCandidate
		z, store := wiredProvider(t, zeroconfDraw, seed)
		fake := &fakeLinkServiceClient{err: errors.New("the peer holds no chain yet")}
		z.linker = linkClientOf(map[*links.Link]*fakeLinkServiceClient{seed: fake})
		retries := loops.Attempts[uint16]{
			Backoff: loops.Backoff{Base: joinDialInterval, Max: joinDialRetryMax},
		}
		landed := map[uint16]bool{seed.IfID: true}
		z.confirmJoins(t.Context(), landed, &retries)
		refused := fake.requests.Load()
		if !landed[seed.IfID] || refused == 0 {
			t.Fatalf("after %d refused requests the seed is landed %t, want it kept", refused, landed[seed.IfID])
		}
		z.confirmJoins(t.Context(), landed, &retries)
		if got := fake.requests.Load(); got != refused {
			t.Errorf("%d requests inside the backoff, want none", got-refused)
		}

		fake.err = nil
		fake.reply = &nodev1.LinkReply{LocalAddr: "127.0.0.1:4242", IfId: 9}
		time.Sleep(joinDialInterval)
		z.confirmJoins(t.Context(), landed, &retries)
		if entry := entryByIfID(t, store, seed.IfID); entry.State != links.StateEstablished {
			t.Errorf("the answered seed's state = %v, want established", entry.State)
		}
		if landed[seed.IfID] {
			t.Error("the established seed is still landed")
		}
	})
}

// liveLink returns an established entry of the neighbor, retargeted
// already so that no dial pass touches it. The fixtures' link ports, 29000
// up, lie below the kernel's ephemeral range, as the node's own link band
// does: a revival binds its entry's local address, and a port in the range
// is free only until any bind(:0) on the host takes it.
func liveLink(ia addr.IA, port uint16) *links.Link {
	return &links.Link{
		NeighborIA: ia,
		Local:      netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port),
		Remote:     netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port+1),
		State:      links.StateEstablished,
	}
}

// retiredLink returns a retired entry of the neighbor recording the
// rendezvous address, its link addresses at the port and the next: a
// revival's dial claims the local one, and the acceptor holds one serving
// entry per remote address.
func retiredLink(ia addr.IA, rendezvous netip.AddrPort, port uint16) *links.Link {
	l := liveLink(ia, port)
	l.Rendezvous = rendezvous
	l.State = links.StateRetired
	return l
}

// statesOf returns the states of the neighbor's entries.
func statesOf(t *testing.T, store *memory.DB, ia addr.IA) []links.State {
	t.Helper()
	entries, err := store.All(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var states []links.State
	for _, l := range entries {
		if l.NeighborIA.Equal(ia) {
			states = append(states, l.State)
		}
	}
	slices.Sort(states)
	return states
}

// TestStrandedRedialRespectsTable checks what a revival reads from the
// table: a retired entry whose neighbor holds a live one stays retired, the
// passive entries at their bound revive nothing, for a revived entry is
// passive, an answer naming a neighbor the table holds live revives
// nothing, and of two retired entries of one neighbor only the first
// revives, the second reading the first's revival. What the pass itself
// landed stands in the table the later revivals read: a slot a redundant
// seed's retirement freed earlier in the pass is a later revival's to take.
func TestStrandedRedialRespectsTable(t *testing.T) {
	f := newRendezvousFixture(t, func(cfg *RendezvousConfig) {
		cfg.IA = rendezvousIA
	})
	other := addr.MustIAFrom(20, 0xfd0000000061)
	retired := []links.State{links.StateRetired}

	t.Run("a live neighbor", func(t *testing.T) {
		z, store := strandedDialer(t, addr.MustIAFrom(20, 0xfd0000000071),
			retiredLink(rendezvousIA, f.addr, 29001), liveLink(rendezvousIA, 29011))
		z.dialJoins(context.Background())
		want := []links.State{links.StateEstablished, links.StateRetired}
		if got := statesOf(t, store, rendezvousIA); !slices.Equal(got, want) {
			t.Errorf("the neighbor's entries = %v, want %v", got, want)
		}
	})

	t.Run("the passive bound", func(t *testing.T) {
		entries := []*links.Link{retiredLink(rendezvousIA, f.addr, 29003)}
		for i := range PassiveBound {
			entries = append(entries,
				liveLink(addr.MustIAFrom(20, 0xfd0000000080+addr.AS(i)), uint16(40100+2*i)))
		}
		z, store := strandedDialer(t, addr.MustIAFrom(20, 0xfd0000000072), entries...)
		z.dialJoins(context.Background())
		if got := statesOf(t, store, rendezvousIA); !slices.Equal(got, retired) {
			t.Errorf("the retired entry at the passive bound = %v, want %v", got, retired)
		}
	})

	t.Run("an answer naming a live neighbor", func(t *testing.T) {
		z, store := strandedDialer(t, addr.MustIAFrom(20, 0xfd0000000073),
			retiredLink(other, f.addr, 29005), liveLink(rendezvousIA, 29011))
		z.dialJoins(context.Background())
		if got := statesOf(t, store, other); !slices.Equal(got, retired) {
			t.Errorf("the entry answered by a live neighbor = %v, want %v", got, retired)
		}
		if got := statesOf(t, store, rendezvousIA); len(got) != 1 {
			t.Errorf("the answering neighbor's entries = %v, want its live one alone", got)
		}
	})

	t.Run("two retired entries of one neighbor", func(t *testing.T) {
		z, store := strandedDialer(t, addr.MustIAFrom(20, 0xfd0000000074),
			retiredLink(rendezvousIA, f.addr, 29007), retiredLink(rendezvousIA, f.addr, 29009))
		z.dialJoins(context.Background())
		want := []links.State{links.StateCandidate, links.StateRetired}
		if got := statesOf(t, store, rendezvousIA); !slices.Equal(got, want) {
			t.Errorf("the neighbor's entries = %v, want %v", got, want)
		}
	})

	t.Run("a slot the pass's own retirement freed", func(t *testing.T) {
		second := newRendezvousFixture(t, func(cfg *RendezvousConfig) {
			cfg.IA = other
		})
		// The table stands at the passive bound, a redundant seed among the
		// passive entries: its retirement earlier in the pass frees the slot.
		entries := []*links.Link{
			liveLink(rendezvousIA, 29011),
			{Local: netip.MustParseAddrPort("127.0.0.1:29021"), Rendezvous: f.addr, State: links.StateCandidate},
		}
		for i := range PassiveBound - 2 {
			entries = append(entries,
				liveLink(addr.MustIAFrom(20, 0xfd0000000090+addr.AS(i)), uint16(40300+2*i)))
		}
		entries = append(entries, retiredLink(other, second.addr, 29006))
		z, store := strandedDialer(t, addr.MustIAFrom(20, 0xfd000000007a), entries...)
		z.dialJoins(context.Background())
		if got := statesOf(t, store, rendezvousIA); !slices.Equal(got,
			[]links.State{links.StateEstablished, links.StateRetired}) {
			t.Errorf("the answering neighbor's entries = %v, want its live one and the retired seed", got)
		}
		if got := statesOf(t, store, other); !slices.Equal(got, []links.State{links.StateCandidate}) {
			t.Errorf("the retired entry behind the redundant seed = %v, want it revived on the freed slot", got)
		}
	})
}

// TestStrandedRedialAcceptorMinted checks the revival of an entry the
// acceptor minted: it records no rendezvous address, so the re-dial aims at
// the fixed rendezvous port on its remote host, and the revived entry
// records the socket it dialed, for the revival is this node's dial. The
// acceptor binds that port on a loopback host no other test of the package
// takes.
func TestStrandedRedialAcceptorMinted(t *testing.T) {
	host := netip.MustParseAddr("127.0.0.121")
	newRendezvousFixture(t, func(cfg *RendezvousConfig) {
		cfg.IA = rendezvousIA
		cfg.Bind = netip.AddrPortFrom(host, RendezvousPort).String()
		cfg.LinkHost = host
	})
	minted := &links.Link{
		NeighborIA: rendezvousIA,
		Local:      netip.MustParseAddrPort("127.0.0.1:29001"),
		Remote:     netip.AddrPortFrom(host, 29002),
		State:      links.StateRetired,
	}
	z, store := strandedDialer(t, zeroconfDraw, minted)
	z.dialJoins(context.Background())
	want := []links.State{links.StateCandidate}
	if got := statesOf(t, store, rendezvousIA); !slices.Equal(got, want) {
		t.Errorf("the acceptor-minted entry = %v, want %v", got, want)
	}
	revived, err := store.ByNeighbor(context.Background(), rendezvousIA)
	if err != nil {
		t.Fatal(err)
	}
	if target := netip.AddrPortFrom(host, RendezvousPort); revived == nil || revived.Rendezvous != target {
		t.Errorf("the revived entry = %+v, want it recording the dialed %v", revived, target)
	}
}

// TestJoinDialRetiresRedundantEntry checks a live entry whose rendezvous
// answers for a neighbor the table holds live — a second seed of one node:
// the store refuses to name it after that neighbor, and it retires rather
// than dial on, named for the neighbor all the same: a named retired entry is
// not revivable beside a live entry of its neighbor, where an unnamed one is
// dialed again.
func TestJoinDialRetiresRedundantEntry(t *testing.T) {
	f := newRendezvousFixture(t, func(cfg *RendezvousConfig) {
		cfg.IA = rendezvousIA
	})
	seed := &links.Link{
		Local:      netip.MustParseAddrPort("127.0.0.1:29021"),
		Rendezvous: f.addr,
		State:      links.StateCandidate,
	}
	z, store := strandedDialer(t, addr.MustIAFrom(20, 0xfd0000000075),
		liveLink(rendezvousIA, 29011), seed)
	z.dialJoins(context.Background())
	if got := statesOf(t, store, rendezvousIA); !slices.Equal(got,
		[]links.State{links.StateEstablished, links.StateRetired}) {
		t.Errorf("the neighbor's entries = %v, want the live one and the retired seed", got)
	}
	entries, err := store.All(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if revivable(entries, entryByIfID(t, store, seed.IfID)) {
		t.Error("the redundant seed is revivable beside its neighbor's live entry")
	}
}

// TestJoinDialSparesAnEstablishedSeed checks a dial's reply arriving at a seed
// the table holds established meanwhile: a reply no one authenticates re-aims
// no established link, so it lands nothing, the seed keeps the side it was
// established with, and the pass lands nothing.
func TestJoinDialSparesAnEstablishedSeed(t *testing.T) {
	f := newRendezvousFixture(t, func(cfg *RendezvousConfig) {
		cfg.IA = rendezvousIA
	})
	seed := &links.Link{
		Local:      netip.MustParseAddrPort("127.0.0.1:29026"),
		Rendezvous: f.addr,
		State:      links.StateCandidate,
	}
	store := &changedStore{DB: memory.New()}
	z, err := New(Config{ControlHost: netip.MustParseAddr("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	z.Wire(topology.Environment{IA: zeroconfDraw, Store: store, Bus: bus.New()})
	if err := store.Insert(context.Background(), seed); err != nil {
		t.Fatal(err)
	}
	// An exchange the node authenticated establishes the seed as the dial
	// reads the table.
	confirmed := netip.MustParseAddrPort("127.0.0.1:27001")
	store.afterAll = func(ctx context.Context) error {
		entries, err := store.All(ctx)
		if err != nil {
			return err
		}
		for _, l := range entries {
			if l.IfID == seed.IfID {
				established := *l
				established.NeighborIA, established.Remote, established.RemoteIfID = rendezvousIA, confirmed, 6
				established.State = links.StateEstablished
				return store.CompareAndSwap(ctx, l, &established)
			}
		}
		return fmt.Errorf("no entry on interface %d", seed.IfID)
	}
	store.all.Store(true)
	if landed := z.dialJoins(context.Background()); len(landed) != 0 {
		t.Errorf("the pass landed %v, want nothing: the seed is established", landed)
	}
	if !acceptorMinted(t, f, seed.Local) {
		t.Fatal("the acceptor holds no entry of the dial; a dial never answered lands nothing all the same")
	}
	if entry := entryByIfID(t, store, seed.IfID); entry.State != links.StateEstablished ||
		entry.Remote != confirmed || entry.RemoteIfID != 6 {
		t.Errorf("the seed after its dial = %+v, want the side it was established with: %v on interface 6",
			entry, confirmed)
	}
}

// TestStrandedRedialFreshAddress checks a revival's local address: a
// retired entry whose address a live entry now holds — a later allocation
// drew the retired entry's port — revives on a fresh address, the one its
// re-dial claims and the acceptor records, while one whose address no live
// entry holds revives on it.
func TestStrandedRedialFreshAddress(t *testing.T) {
	f := newRendezvousFixture(t, func(cfg *RendezvousConfig) {
		cfg.IA = rendezvousIA
	})
	// revive runs a stranded dial pass over the entries and returns the
	// retired entry as the pass left it and the acceptor's entry for the
	// dialer.
	revive := func(t *testing.T, dialer addr.IA, retired *links.Link,
		others ...*links.Link) (*links.Link, *links.Link) {
		t.Helper()
		z, store := strandedDialer(t, dialer, append([]*links.Link{retired}, others...)...)
		z.dialJoins(context.Background())
		entries, err := store.All(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		var revived *links.Link
		for _, l := range entries {
			if l.IfID == retired.IfID {
				revived = l
			}
		}
		if revived == nil {
			t.Fatal("the retired entry vanished")
		}
		accepted, err := f.store.ByNeighbor(context.Background(), dialer)
		if err != nil {
			t.Fatal(err)
		}
		return revived, accepted
	}

	t.Run("held", func(t *testing.T) {
		retired := retiredLink(rendezvousIA, f.addr, 29001)
		holder := liveLink(addr.MustIAFrom(20, 0xfd0000000076), 29031)
		holder.Local = retired.Local
		revived, accepted := revive(t, addr.MustIAFrom(20, 0xfd0000000077), retired, holder)
		if revived.State != links.StateCandidate {
			t.Fatalf("the revived entry's state = %v, want a candidate", revived.State)
		}
		if !revived.Local.IsValid() || revived.Local == retired.Local {
			t.Errorf("the revived entry lies on %v, want a fresh address, not the held %v",
				revived.Local, retired.Local)
		}
		if accepted == nil || accepted.Remote != revived.Local {
			t.Errorf("the acceptor's entry = %+v, want it aimed at the revived %v",
				accepted, revived.Local)
		}
	})

	t.Run("free", func(t *testing.T) {
		retired := retiredLink(rendezvousIA, f.addr, 29003)
		revived, accepted := revive(t, addr.MustIAFrom(20, 0xfd0000000078), retired)
		if revived.State != links.StateCandidate || revived.Local != retired.Local {
			t.Errorf("the revived entry = %v on %v, want a candidate on its own %v",
				revived.State, revived.Local, retired.Local)
		}
		if accepted == nil || accepted.Remote != retired.Local {
			t.Errorf("the acceptor's entry = %+v, want it aimed at %v", accepted, retired.Local)
		}
	})
}

// TestStrandedRevivalsSeeEachOther checks two retired entries sharing a local
// address — a later allocation drew the first one's port before it retired
// too — in one stranded pass: the first revives on the address, and the
// second, finding it held by a revival of its own pass, revives on a fresh
// one. A pass's checks read its snapshot as the pass's earlier landings left
// the table.
func TestStrandedRevivalsSeeEachOther(t *testing.T) {
	first := newRendezvousFixture(t, func(cfg *RendezvousConfig) {
		cfg.IA = rendezvousIA
	})
	otherIA := addr.MustIAFrom(20, 0xfd0000000081)
	second := newRendezvousFixture(t, func(cfg *RendezvousConfig) {
		cfg.IA = otherIA
	})
	earlier := retiredLink(rendezvousIA, first.addr, 29006)
	later := retiredLink(otherIA, second.addr, 29007)
	later.Local = earlier.Local
	z, store := strandedDialer(t, addr.MustIAFrom(20, 0xfd0000000079), earlier, later)
	if revived := z.dialJoins(context.Background()); len(revived) != 2 {
		t.Fatalf("the pass revived %d entries, want both", len(revived))
	}
	if got := entryByIfID(t, store, earlier.IfID); got.State != links.StateCandidate || got.Local != earlier.Local {
		t.Errorf("the first retired entry = %+v, want a candidate on its own address %v", got, earlier.Local)
	}
	if got := entryByIfID(t, store, later.IfID); got.State != links.StateCandidate ||
		!got.Local.IsValid() || got.Local == earlier.Local {
		t.Errorf("the second retired entry = %+v, want a candidate on a fresh address, the first "+
			"revival holding %v", got, earlier.Local)
	}
}

// fakeSeen is where the fake link service's acceptor sees its requesters.
const fakeSeen = "203.0.113.200:29000"

// fakeLinkServiceClient answers every link request with the side the reply
// it holds names, seeing the requester at fakeSeen with its echo
// unanswered, or fails it with err, counting the requests and keeping the
// last.
type fakeLinkServiceClient struct {
	reply    *nodev1.LinkReply
	err      error
	requests atomic.Int32
	last     atomic.Pointer[nodev1.LinkRequest]
	// refuses makes the peer refuse every activation, holding the link
	// passive.
	refuses bool
	// answers, where nonzero, is the mode every reply names, whatever is
	// asked.
	answers nodev1.LinkMode
	// meanwhile, where set, runs as a request arrives, before it answers:
	// another writer's change landing while the request is in flight.
	meanwhile func(context.Context)
}

func (c *fakeLinkServiceClient) Request(
	ctx context.Context, req *nodev1.LinkRequest,
) (*nodev1.LinkReply, error) {
	c.requests.Add(1)
	c.last.Store(req)
	if c.err != nil {
		return nil, c.err
	}
	if c.meanwhile != nil {
		c.meanwhile(ctx)
	}
	mode := req.Mode
	if c.refuses && mode == nodev1.LinkMode_LINK_MODE_ACTIVE {
		mode = nodev1.LinkMode_LINK_MODE_PASSIVE
	}
	if c.answers != 0 {
		mode = c.answers
	}
	return &nodev1.LinkReply{LocalAddr: c.reply.LocalAddr, IfId: c.reply.IfId, Observed: fakeSeen,
		Mode: mode}, nil
}

func (c *fakeLinkServiceClient) Punch(
	context.Context, *nodev1.PunchRequest,
) (*nodev1.PunchReply, error) {
	return nil, errors.New("the fake punches nothing")
}

func (c *fakeLinkServiceClient) PunchProbe(
	context.Context, *nodev1.PunchProbeRequest,
) (nodev1connect.LinkServicePunchProbeClientStream, error) {
	return nodev1connect.LinkServicePunchProbeClientStream{}, errors.New("the fake probes nothing")
}

// TestProviderEchoes checks the provider's echo, a link exchange's check of
// the other end's rendezvous port: an answering address answers and a silent
// one does not, and the answering peer records nothing.
func TestProviderEchoes(t *testing.T) {
	acceptor := newRendezvousFixture(t, nil)
	z := &Provider{cfg: Config{ControlHost: netip.MustParseAddr("127.0.0.1")}}
	if !z.echo(t.Context(), acceptor.addr) {
		t.Error("the answering address did not answer")
	}
	if z.echo(t.Context(), netip.MustParseAddrPort("127.0.0.1:1")) {
		t.Error("the silent address answered")
	}
	if entries, err := acceptor.store.All(t.Context()); err != nil || len(entries) != 0 {
		t.Errorf("the answering peer recorded %v (%v), want nothing", entries, err)
	}
}

// TestProviderAddresses checks the node's addresses as its entries name
// them, under the default bind on the kernel's sockets: the endpoint and
// rendezvous ports on each host; the loopback, which the machine holds,
// behind no NAT, and documentation space no interface holds behind one; and
// each host's latest echo, a host no peer echoed reporting nothing
// unanswered. A peer's report attaches its link at the host it names, and a
// changed answer re-signs the node's entries.
func TestProviderAddresses(t *testing.T) {
	z, err := New(Config{ControlHost: netip.MustParseAddr("0.0.0.0")})
	if err != nil {
		t.Fatal(err)
	}
	z.directory = NewNodeDirectory(NodeDirectoryConfig{IA: directoryIA})
	held, translated := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.0.2.1")
	z.seen(1, netip.AddrPortFrom(translated, 29001), false)
	if got := z.directory.links[1]; got != translated {
		t.Errorf("the reported link joins the attachment at %v, want %v", got, translated)
	}
	addresses, err := z.addresses([]netip.Addr{held, translated})
	if err != nil {
		t.Fatal(err)
	}
	type address struct {
		Control, Rendezvous   string
		BehindNAT, Unanswered bool
	}
	var got []address
	for _, a := range addresses {
		got = append(got, address{a.ControlAddr, a.RendezvousAddr, a.BehindNat, a.RendezvousUnanswered})
	}
	want := []address{
		{Control: "127.0.0.1:30042", Rendezvous: "127.0.0.1:30043"},
		{Control: "192.0.2.1:30042", Rendezvous: "192.0.2.1:30043", BehindNAT: true, Unanswered: true},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("the addresses (-want +got):\n%s", diff)
	}

	// A changed answer wakes the signing, and an unchanged report does not.
	resigned := func() bool {
		select {
		case <-z.directory.signWake:
			return true
		default:
			return false
		}
	}
	resigned()
	z.seen(1, netip.AddrPortFrom(translated, 29001), true)
	if !resigned() {
		t.Error("a changed answer woke no signing")
	}
	z.seen(1, netip.AddrPortFrom(translated, 29001), true)
	if resigned() {
		t.Error("an unchanged report woke the signing")
	}
	if addresses, err := z.addresses([]netip.Addr{translated}); err != nil ||
		addresses[0].RendezvousUnanswered {
		t.Errorf("after an answered echo the address = %v (%v), want it answering", addresses, err)
	}
}

// TestProviderPeers checks the reports the provider signs: each names the
// node's active link to its peer whose verdict is up, the lowest interface
// where several reach it, as the link state stands at the signing — none
// for a down link, a passive one, a candidate, or a peer with no link — and
// the round trip's bounds; the cluster reported is the one signed, and a
// new report wakes the signing.
func TestProviderPeers(t *testing.T) {
	z, err := New(Config{ControlHost: netip.MustParseAddr("0.0.0.0")})
	if err != nil {
		t.Fatal(err)
	}
	z.directory = NewNodeDirectory(NodeDirectoryConfig{IA: directoryIA})
	z.linkState = new(bus.Topic[bus.LinkState])
	active := func(ia addr.IA, ifID uint16) links.Link {
		return links.Link{NeighborIA: ia, IfID: ifID, State: links.StateEstablished, Mode: links.ModeActive}
	}
	candidate := active(selC, 7)
	candidate.State, candidate.Mode = links.StateCandidate, links.ModePassive
	passive := active(selD, 6)
	passive.Mode = links.ModePassive
	z.linkState.Publish(bus.NewLinkState(
		bus.Link{Entry: active(selA, 4)},
		bus.Link{Entry: active(selA, 2), Down: true},
		bus.Link{Entry: active(selB, 5)},
		bus.Link{Entry: active(selB, 3)},
		bus.Link{Entry: candidate},
		bus.Link{Entry: passive},
	))
	id := bus.DirectoryID{1}
	reliance := []segment.LinkID{{IA: selC, IfID: 3}}
	z.report(selB, map[bus.DirectoryID][]bus.PeerReport{id: {
		{IA: selA, RTT: 5 * time.Millisecond, Low: 4 * time.Millisecond, High: 6 * time.Millisecond, Promoting: true},
		{IA: selB, RTT: 7 * time.Millisecond, Retiring: true, Relies: reliance},
		{IA: selC, RTT: 9 * time.Millisecond},
		{IA: selD, RTT: 11 * time.Millisecond},
	}})
	select {
	case <-z.directory.signWake:
	default:
		t.Error("the new reports woke no signing")
	}
	var got []bus.PeerReport
	for _, p := range z.peers(id) {
		r, err := readPeer(p)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, r)
	}
	want := []bus.PeerReport{
		{IA: selA, RTT: 5 * time.Millisecond, Low: 4 * time.Millisecond, High: 6 * time.Millisecond, IfID: 4,
			Promoting: true},
		{IA: selB, RTT: 7 * time.Millisecond, IfID: 3, Retiring: true, Relies: reliance},
		{IA: selC, RTT: 9 * time.Millisecond},
		{IA: selD, RTT: 11 * time.Millisecond},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("the signed reports (-want +got):\n%s", diff)
	}
	if got := z.cluster(); got != selB {
		t.Errorf("signed cluster %v, want the reported %v", got, selB)
	}
	if len(z.peers(bus.DirectoryID{2})) != 0 {
		t.Error("a directory with no reports reports peers")
	}
}

// linkClientOf returns a link client whose request over each entry's own
// interface the entry's fake answers, whose echoes answer, and which
// records nothing of what the replies report.
func linkClientOf(fakes map[*links.Link]*fakeLinkServiceClient) *linkClient {
	clts := make(map[string]nodev1connect.LinkServiceClient, len(fakes))
	for l, fake := range fakes {
		clts[scionrpc.PeerAuthority(&scion.Addr{
			IA: l.NeighborIA, Service: addr.SvcCS, IfID: l.IfID,
		})] = fake
	}
	return &linkClient{
		newClient: func(authority string) nodev1connect.LinkServiceClient { return clts[authority] },
		echo:      func(context.Context, netip.AddrPort) bool { return true },
		seen:      func(uint16, netip.AddrPort, bool) {},
	}
}

// TestLinkClientExchangesWhatEachEndSees checks the exchange's reports from
// the requester's side: the request names how the node sees the peer — the
// link's observation, else the entry's locator — whether the peer's
// rendezvous port answered there, and the mode asked for; and the node
// records what the reply reports of it, on the entry's interface.
func TestLinkClientExchangesWhatEachEndSees(t *testing.T) {
	l := liveLink(linkIA, 29091)
	fake := &fakeLinkServiceClient{reply: &nodev1.LinkReply{LocalAddr: "127.0.0.1:4242", IfId: 9}}
	c := linkClientOf(map[*links.Link]*fakeLinkServiceClient{l: fake})
	var echoed []netip.AddrPort
	c.echo = func(_ context.Context, target netip.AddrPort) bool {
		echoed = append(echoed, target)
		return false
	}
	type report struct {
		ifID     uint16
		observed netip.AddrPort
		answered bool
	}
	var reports []report
	c.seen = func(ifID uint16, observed netip.AddrPort, answered bool) {
		reports = append(reports, report{ifID, observed, answered})
	}
	peer := &scion.Addr{IA: linkIA, Service: addr.SvcCS}
	if reply, err := c.Link(t.Context(), peer, l, links.ModeActive); err != nil ||
		reply.Mode != nodev1.LinkMode_LINK_MODE_ACTIVE {

		t.Fatalf("the activation answered %v, %v; want the mode the peer grants", reply, err)
	}
	if req := fake.last.Load(); req.Observed != l.Remote.String() || req.RendezvousAnswered ||
		req.Mode != nodev1.LinkMode_LINK_MODE_ACTIVE {

		t.Errorf("the request reports %q (answered %t, %v), want the locator %v unanswered, active",
			req.Observed, req.RendezvousAnswered, req.Mode, l.Remote)
	}
	if want := []report{{l.IfID, netip.MustParseAddrPort(fakeSeen), false}}; !slices.Equal(reports, want) {
		t.Errorf("recorded %v, want %v", reports, want)
	}

	observed := netip.MustParseAddrPort("192.0.2.77:31077")
	c.links = new(bus.Topic[bus.LinkState])
	c.links.Publish(bus.NewLinkState(bus.Link{Entry: *l, Observed: observed}))
	if _, err := c.Link(t.Context(), peer, l, links.ModePassive); err != nil {
		t.Fatal(err)
	}
	if req := fake.last.Load(); req.Observed != observed.String() || req.Mode != nodev1.LinkMode_LINK_MODE_PASSIVE {
		t.Errorf("the request reports %q (%v), want the link's observation %v, passive",
			req.Observed, req.Mode, observed)
	}
	want := []netip.AddrPort{
		netip.AddrPortFrom(l.Remote.Addr(), RendezvousPort),
		netip.AddrPortFrom(observed.Addr(), RendezvousPort),
	}
	if !slices.Equal(echoed, want) {
		t.Errorf("echoed %v, want %v", echoed, want)
	}
}

// TestLinkClientRefusesAnUnknownMode checks the reply's validation: a reply
// naming no known mode fails the request, and the node records nothing it
// reports.
func TestLinkClientRefusesAnUnknownMode(t *testing.T) {
	l := liveLink(linkIA, 29091)
	fake := &fakeLinkServiceClient{reply: &nodev1.LinkReply{LocalAddr: "127.0.0.1:4242", IfId: 9}, answers: 7}
	c := linkClientOf(map[*links.Link]*fakeLinkServiceClient{l: fake})
	recorded := false
	c.seen = func(uint16, netip.AddrPort, bool) { recorded = true }
	peer := &scion.Addr{IA: linkIA, Service: addr.SvcCS}
	if reply, err := c.Link(t.Context(), peer, l, links.ModeActive); err == nil || recorded {
		t.Errorf("a reply naming mode 7 answered %v, %v, recorded %v; want an error, nothing recorded",
			reply, err, recorded)
	}
}

// TestHeldEchoesReuseAnOutcome checks the exchange's memory of echoes: an
// address answers as its latest echo did, echoed only the first time; once
// echoTTL passes it still answers so at once, while a fresh echo behind it
// sets what it answers next.
func TestHeldEchoesReuseAnOutcome(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var echoes atomic.Int32
		h := &heldEchoes{echo: func(context.Context, netip.AddrPort) bool {
			return echoes.Add(1) == 1
		}}
		target := netip.MustParseAddrPort("192.0.2.9:30043")
		first, again := h.at(t.Context(), target), h.at(t.Context(), target)
		if !first || !again || echoes.Load() != 1 {
			t.Errorf("within the hold: %d echoes, want one answered", echoes.Load())
		}
		time.Sleep(echoTTL)
		if !h.at(t.Context(), target) {
			t.Error("past the hold the address no longer answers as its latest echo did")
		}
		synctest.Wait()
		if h.at(t.Context(), target) || echoes.Load() != 2 {
			t.Errorf("after the renewal: %d echoes, want a second, unanswered", echoes.Load())
		}
	})
}

// acceptorMinted reports whether the rendezvous fixture's acceptor holds the
// entry a dial from the local address minted: the dial reached it and was
// answered, which a test expecting the dial's reply to land nothing needs to
// know, for a dial never answered lands nothing all the same.
func acceptorMinted(t *testing.T, f *rendezvousFixture, local netip.AddrPort) bool {
	t.Helper()
	entries, err := f.store.All(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range entries {
		if l.Remote == local {
			return true
		}
	}
	return false
}

// entryByIfID returns the store's entry on the interface.
func entryByIfID(t *testing.T, store links.DB, ifID uint16) *links.Link {
	t.Helper()
	entries, err := store.All(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range entries {
		if l.IfID == ifID {
			return l
		}
	}
	t.Fatalf("no entry on interface %d", ifID)
	return nil
}

// TestConfirmRecordsTheObservation checks the record a node's own confirm
// lands: the address the entry's link observes the peer at, which the
// claim of a peer behind a NAT — the socket it bound inside its NAT —
// cannot name, and the claim rule's record only while the link observed
// nothing.
func TestConfirmRecordsTheObservation(t *testing.T) {
	claim := netip.MustParseAddrPort("10.0.0.5:31005")
	mapped := netip.MustParseAddrPort("203.0.113.9:26001")
	for _, tc := range []struct {
		name           string
		observed, want netip.AddrPort
	}{
		{name: "an observing link", observed: mapped, want: mapped},
		{name: "a link observing nothing", want: claim},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := memory.New()
			b := bus.New()
			z := &Provider{}
			z.Wire(topology.Environment{Store: store, Bus: b})
			l := &links.Link{
				NeighborIA: linkIA,
				Local:      netip.MustParseAddrPort("127.0.0.1:29001"),
				Remote:     netip.MustParseAddrPort("203.0.113.9:26000"),
				State:      links.StateEstablished,
			}
			if err := store.Insert(context.Background(), l); err != nil {
				t.Fatal(err)
			}
			b.Links().Publish(bus.NewLinkState(
				bus.Link{Entry: *l, Observed: tc.observed}))
			z.linker = linkClientOf(map[*links.Link]*fakeLinkServiceClient{
				l: {reply: &nodev1.LinkReply{LocalAddr: claim.String(), IfId: 7}},
			})
			if !z.confirmEntry(context.Background(), l) {
				t.Fatal("the confirm did not land")
			}
			if got := entryByIfID(t, store, l.IfID).Remote; got != tc.want {
				t.Errorf("recorded remote = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestConfirmAsksTheFloorsMode checks the mode a confirm asks for: a
// candidate's, active while the node's active up links are fewer than the
// floor, its passive and down ones aside, and the mode it holds once they
// meet it; an established entry's, the mode it holds, whatever the floor.
func TestConfirmAsksTheFloorsMode(t *testing.T) {
	for _, tc := range []struct {
		name            string
		state           links.State
		mode            links.Mode
		floor, passives int  // the node's other active and passive links
		down            bool // the other links' verdicts
		want            links.Mode
	}{
		{name: "a candidate below the floor", state: links.StateCandidate, floor: NeighborFloor - 1,
			want: links.ModeActive},
		{name: "a candidate beside passive links", state: links.StateCandidate, passives: NeighborFloor,
			want: links.ModeActive},
		{name: "a candidate beside down links", state: links.StateCandidate, floor: NeighborFloor, down: true,
			want: links.ModeActive},
		{name: "a candidate at the floor", state: links.StateCandidate, floor: NeighborFloor,
			want: links.ModePassive},
		{name: "a passive entry below the floor", state: links.StateEstablished, want: links.ModePassive},
		{name: "an active entry at the floor", state: links.StateEstablished, mode: links.ModeActive,
			floor: NeighborFloor, want: links.ModeActive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := memory.New()
			b := bus.New()
			z := &Provider{}
			z.Wire(topology.Environment{Store: store, Bus: b})
			var ls []bus.Link
			for i := range tc.floor + tc.passives {
				other := &links.Link{
					NeighborIA: addr.MustIAFrom(1, 0xff0000000200+addr.AS(i)),
					Local:      netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(40100+i)),
					Remote:     netip.AddrPortFrom(netip.MustParseAddr("203.0.113.9"), uint16(26100+i)),
					State:      links.StateEstablished,
				}
				if i < tc.floor {
					other.Mode = links.ModeActive
				}
				if err := store.Insert(context.Background(), other); err != nil {
					t.Fatal(err)
				}
				ls = append(ls, bus.Link{Entry: *other, Down: tc.down})
			}
			l := &links.Link{
				NeighborIA: linkIA,
				Local:      netip.MustParseAddrPort("127.0.0.1:29001"),
				Remote:     netip.MustParseAddrPort("203.0.113.9:26000"),
				State:      tc.state,
				Mode:       tc.mode,
			}
			if err := store.Insert(context.Background(), l); err != nil {
				t.Fatal(err)
			}
			b.Links().Publish(bus.NewLinkState(append(ls, bus.Link{Entry: *l})...))
			fake := &fakeLinkServiceClient{reply: &nodev1.LinkReply{LocalAddr: "203.0.113.9:26000", IfId: 7}}
			z.linker = linkClientOf(map[*links.Link]*fakeLinkServiceClient{l: fake})
			if !z.confirmEntry(context.Background(), l) {
				t.Fatal("the confirm did not land")
			}
			if got := links.Mode(fake.last.Load().Mode); got != tc.want {
				t.Errorf("the confirm asked %v, want %v", got, tc.want)
			}
		})
	}
}

// TestConfirmLandsThePeersMode checks the mode a confirm records: the one
// the peer's reply names, an active entry the peer holds passive turning
// passive, so a restart finds both ends in one mode.
func TestConfirmLandsThePeersMode(t *testing.T) {
	store := memory.New()
	b := bus.New()
	z := &Provider{}
	z.Wire(topology.Environment{Store: store, Bus: b})
	l := &links.Link{
		NeighborIA: linkIA,
		Local:      netip.MustParseAddrPort("127.0.0.1:29001"),
		Remote:     netip.MustParseAddrPort("203.0.113.9:26000"),
		RemoteIfID: 7,
		State:      links.StateEstablished,
		Mode:       links.ModeActive,
	}
	if err := store.Insert(context.Background(), l); err != nil {
		t.Fatal(err)
	}
	b.Links().Publish(bus.NewLinkState(bus.Link{Entry: *l}))
	z.linker = linkClientOf(map[*links.Link]*fakeLinkServiceClient{
		l: {reply: &nodev1.LinkReply{LocalAddr: "203.0.113.9:26000", IfId: 7}, refuses: true},
	})
	if !z.confirmEntry(context.Background(), l) {
		t.Fatal("the confirm did not land")
	}
	if got := entryByIfID(t, store, l.IfID).Mode; got != links.ModePassive {
		t.Errorf("the entry its peer holds passive is %v", got)
	}
}

// TestFollowKeepsTheLocatorOnTheFlow checks the upkeep's following: an
// established entry its link observes elsewhere sends a confirm once the
// observation held for UpkeepGrace, and records the observation the answer
// leaves; one whose confirm fails retries on the backoff from FollowRetry; a
// candidate takes the observation once its BFD session answers there, and
// not before; an entry observed at its locator sends nothing.
func TestFollowKeepsTheLocatorOnTheFlow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := memory.New()
		b := bus.New()
		z := &Provider{}
		z.Wire(topology.Environment{Store: store, Bus: b})
		entry := func(ia addr.IA, port uint16, state links.State) *links.Link {
			l := &links.Link{
				NeighborIA: ia,
				Local:      netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port),
				Remote:     netip.AddrPortFrom(netip.MustParseAddr("203.0.113.9"), port),
				State:      state,
			}
			if err := store.Insert(context.Background(), l); err != nil {
				t.Fatal(err)
			}
			return l
		}
		moved := entry(linkIA, 29001, links.StateEstablished)
		failing := entry(linkIA2, 29002, links.StateEstablished)
		candidate := entry(addr.MustIAFrom(20, 0xfd0000000034), 29003, links.StateCandidate)
		steady := entry(addr.MustIAFrom(20, 0xfd0000000035), 29004, links.StateEstablished)
		flow := func(port uint16) netip.AddrPort {
			return netip.AddrPortFrom(netip.MustParseAddr("198.51.100.7"), port)
		}
		// publish lands the links' observations, the candidate's verdict as
		// given; the moved entry's link is down, which follows the flow all
		// the same.
		publish := func(candidateUp bool) {
			b.Links().Publish(bus.NewLinkState(
				bus.Link{Entry: *moved, Down: true, Observed: flow(1)},
				bus.Link{Entry: *failing, Observed: flow(2)},
				bus.Link{Entry: *candidate, Down: !candidateUp, Observed: flow(3)},
				bus.Link{Entry: *steady, Observed: steady.Remote},
			))
		}
		publish(false)
		fakes := map[*links.Link]*fakeLinkServiceClient{
			moved:   {reply: &nodev1.LinkReply{LocalAddr: "10.0.0.5:31001", IfId: 7}},
			failing: {err: errors.New("no answer")},
			steady:  {reply: &nodev1.LinkReply{LocalAddr: "10.0.0.5:31004", IfId: 8}},
		}
		z.linker = linkClientOf(fakes)

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go z.runUpkeep(ctx)
		synctest.Wait()
		if n := fakes[moved].requests.Load() + fakes[failing].requests.Load(); n != 0 {
			t.Errorf("%d confirms within UpkeepGrace, want none", n)
		}
		time.Sleep(UpkeepGrace)
		synctest.Wait()
		if got := entryByIfID(t, store, moved.IfID).Remote; got != flow(1) {
			t.Errorf("the moved entry's remote = %v, want the observation %v", got, flow(1))
		}
		if n := fakes[moved].requests.Load(); n != 1 {
			t.Errorf("the moved entry sent %d confirms, want 1", n)
		}
		if n := fakes[failing].requests.Load(); n != 1 {
			t.Errorf("the failing entry sent %d confirms within FollowRetry, want 1", n)
		}
		if got := entryByIfID(t, store, candidate.IfID).Remote; got != candidate.Remote {
			t.Errorf("the candidate followed an observation its session never answered: %v", got)
		}
		if n := fakes[steady].requests.Load(); n != 0 {
			t.Errorf("the steady entry sent %d confirms, want none", n)
		}

		// The session answers at the observation, and the candidate takes
		// it at once; past FollowRetry, the failing entry tries once more.
		publish(true)
		synctest.Wait()
		if got := entryByIfID(t, store, candidate.IfID).Remote; got != flow(3) {
			t.Errorf("the candidate's remote = %v, want the answered observation %v", got, flow(3))
		}
		time.Sleep(FollowRetry)
		synctest.Wait()
		if n := fakes[failing].requests.Load(); n != 2 {
			t.Errorf("the failing entry sent %d confirms past FollowRetry, want 2", n)
		}
		cancel()
	})
}

// TestFollowLeavesALinkEstablishedUnderIt checks a candidate the upkeep read
// before an exchange the node authenticated established it: the flow's
// observation aims a candidate alone, so it lands nothing, and the link keeps
// the side it was established with.
func TestFollowLeavesALinkEstablishedUnderIt(t *testing.T) {
	store := &changedStore{DB: memory.New()}
	b := bus.New()
	z := &Provider{}
	z.Wire(topology.Environment{Store: store, Bus: b})
	candidate := &links.Link{
		NeighborIA: linkIA,
		Local:      netip.MustParseAddrPort("127.0.0.1:29001"),
		Remote:     netip.MustParseAddrPort("127.0.0.1:29002"),
		State:      links.StateCandidate,
	}
	if err := store.Insert(context.Background(), candidate); err != nil {
		t.Fatal(err)
	}
	flow := netip.MustParseAddrPort("127.0.0.1:27001")
	b.Links().Publish(bus.NewLinkState(bus.Link{Entry: *candidate, Observed: flow}))
	// The peer's request, over a channel the node authenticated, establishes
	// the link as the upkeep reads the table.
	confirmed := netip.MustParseAddrPort("127.0.0.1:27002")
	store.afterAll = func(ctx context.Context) error {
		current, err := store.ByNeighbor(ctx, linkIA)
		if err != nil || current == nil {
			return fmt.Errorf("the candidate under the follow = %+v (%v)", current, err)
		}
		established := *current
		established.Remote, established.RemoteIfID, established.State = confirmed, 9, links.StateEstablished
		return store.CompareAndSwap(ctx, current, &established)
	}
	store.all.Store(true)
	ctx := context.Background()
	entries, err := store.All(ctx)
	if err != nil {
		t.Fatal(err)
	}
	u := &upkeep{z: z, links: z.linkState.Latest()}
	u.follow(ctx, entries, time.Now())
	if entry := entryByIfID(t, store, candidate.IfID); entry.State != links.StateEstablished ||
		entry.Remote != confirmed || entry.RemoteIfID != 9 {
		t.Errorf("the link after the follow = %+v, want the side it was established with: %v on interface 9",
			entry, confirmed)
	}
}

// TestRepunchDue checks which punched links the upkeep punches again, and
// when it wakes for the next: an established link the punched set holds,
// down for UpkeepGrace, again on the backoff from RepunchRetry — each wait
// within its band — RepunchAttempts in all, and only at the end with the
// lower ISD-AS; a link whose verdict comes back is forgotten, its next down
// period counted afresh.
func TestRepunchDue(t *testing.T) {
	punched := liveLink(linkIA, 29041)
	punched.IfID = 4
	entries := []*links.Link{punched}
	down := map[uint16]bool{4: false}
	set := map[uint16]bus.DirectoryID{4: {1}}
	t0 := time.Unix(1000, 0)
	st := newRepunchState()
	// Each retry is taken at its wait's upper bound, the earliest step past
	// the band's lower one.
	first := t0.Add(UpkeepGrace)
	second := first.Add(RepunchRetry)
	third := second.Add(2 * RepunchRetry)
	later := third.Add(time.Hour)
	// next bands the wake a step returns: the zero band, none.
	steps := []struct {
		at       time.Time
		verdicts map[uint16]bool
		want     int
		next     [2]time.Time
	}{
		{t0, down, 0, [2]time.Time{first, first}},
		{first.Add(-time.Second), down, 0, [2]time.Time{first, first}},
		{first, down, 1, [2]time.Time{}},
		{first.Add(RepunchRetry/2 - time.Millisecond), down, 0, [2]time.Time{first.Add(RepunchRetry / 2), second}},
		{second, down, 1, [2]time.Time{}},
		{second.Add(RepunchRetry - time.Millisecond), down, 0, [2]time.Time{second.Add(RepunchRetry), third}},
		{third, down, 1, [2]time.Time{}},
		{later, down, 0, [2]time.Time{}},
		{later.Add(time.Second), map[uint16]bool{4: true}, 0, [2]time.Time{}},
		{later.Add(2 * time.Second), down, 0, [2]time.Time{later.Add(2*time.Second + UpkeepGrace), later.Add(2*time.Second + UpkeepGrace)}},
		{later.Add(2*time.Second + UpkeepGrace), down, 1, [2]time.Time{}},
	}
	for _, step := range steps {
		due, next := st.due(rendezvousIA, entries, verdictState(step.verdicts).Up, set, step.at)
		if len(due) != step.want {
			t.Errorf("at %v: %d links due, want %d", step.at.Sub(t0), len(due), step.want)
		}
		if next.Before(step.next[0]) || next.After(step.next[1]) {
			t.Errorf("at %v: next wake %v, want within [%v, %v]", step.at.Sub(t0), next.Sub(t0),
				step.next[0].Sub(t0), step.next[1].Sub(t0))
		}
		for _, l := range due {
			st.attempts.Tried(l.IfID, step.at)
		}
	}

	never := []struct {
		name     string
		mine     addr.IA
		entry    func() *links.Link
		verdicts map[uint16]bool
		set      map[uint16]bus.DirectoryID
	}{
		{"the end with the higher ISD-AS", linkIA2, func() *links.Link { return punched }, down, set},
		{"a link the set lacks", rendezvousIA, func() *links.Link { return punched }, down, nil},
		{"no verdict", rendezvousIA, func() *links.Link { return punched }, nil, set},
		{"a candidate", rendezvousIA, func() *links.Link {
			l := *punched
			l.State = links.StateCandidate
			return &l
		}, down, set},
		{"an entry naming no locator", rendezvousIA, func() *links.Link {
			l := *punched
			l.Remote = netip.AddrPort{}
			return &l
		}, down, set},
	}
	for _, tt := range never {
		st := newRepunchState()
		for _, after := range []time.Duration{0, UpkeepGrace, UpkeepGrace + RepunchRetry} {
			if due, next := st.due(tt.mine, []*links.Link{tt.entry()}, verdictState(tt.verdicts).Up, tt.set,
				t0.Add(after)); len(due) != 0 || !next.IsZero() {
				t.Errorf("%s: due %d at %v, the next wake at %v", tt.name, len(due), after, next)
			}
		}
	}
}

// TestRepunchMovesTheLink checks a re-punch: it punches in the link's
// directory, the entry keeps its interface ID, moves to a fresh link address
// aimed at the peer's reflexive address, and its link request lands; a
// failed punch leaves the entry as it was.
func TestRepunchMovesTheLink(t *testing.T) {
	standing := liveLink(linkIA, 29051)
	z, store := wiredProvider(t, rendezvousIA, standing)
	theirs := netip.MustParseAddrPort("127.0.0.1:26001")
	fake := &fakeLinkServiceClient{reply: &nodev1.LinkReply{LocalAddr: theirs.String(), IfId: 8}}
	z.linker = linkClientOf(map[*links.Link]*fakeLinkServiceClient{standing: fake})

	id := bus.DirectoryID{5}
	z.repunch(context.Background(), &stubPuncher{}, standing, id)
	if entry := entryByIfID(t, store, standing.IfID); entry.Local != standing.Local ||
		entry.Remote != standing.Remote {
		t.Errorf("a failed re-punch left %+v, want the entry unchanged", entry)
	}

	punch := &stubPuncher{reflexive: theirs, ifID: 8}
	z.repunch(context.Background(), punch, standing, id)
	entry := entryByIfID(t, store, standing.IfID)
	if entry.Local == standing.Local || entry.Remote != theirs || entry.RemoteIfID != 8 ||
		entry.State != links.StateEstablished {
		t.Errorf("the re-punched entry = %+v, want interface %d established on a fresh address "+
			"aimed at %v, interface 8", entry, standing.IfID, theirs)
	}
	if want := []addr.IA{linkIA}; !slices.Equal(punch.established, want) {
		t.Errorf("the re-punch punched %v, want %v", punch.established, want)
	}
	if want := []bus.DirectoryID{id}; !slices.Equal(punch.establishedIn, want) {
		t.Errorf("the re-punch punched in %v, want the link's directory %v", punch.establishedIn, want)
	}
	if got := fake.requests.Load(); got != 1 {
		t.Errorf("the re-punch sent %d link requests, want one", got)
	}
}

// TestRepunchDropsAMovedLink checks a re-punch whose entry another loop moved
// while the punch was in flight: the entry keeps that loop's move on its
// standing address, the punch's openings lapse, and no link request follows.
func TestRepunchDropsAMovedLink(t *testing.T) {
	standing := liveLink(linkIA, 29052)
	z, store := wiredProvider(t, rendezvousIA, standing)
	theirs := netip.MustParseAddrPort("127.0.0.1:26001")
	fake := &fakeLinkServiceClient{reply: &nodev1.LinkReply{LocalAddr: theirs.String(), IfId: 8}}
	z.linker = linkClientOf(map[*links.Link]*fakeLinkServiceClient{standing: fake})

	elsewhere := netip.MustParseAddrPort("127.0.0.1:26002")
	punch := &stubPuncher{reflexive: theirs, ifID: 8}
	punch.meanwhile = func(ctx context.Context) {
		current, err := store.ByNeighbor(ctx, linkIA)
		if err != nil || current == nil {
			t.Errorf("the standing entry as the punch asked = %+v (%v)", current, err)
			return
		}
		moved := *current
		moved.Remote = elsewhere
		if err := store.CompareAndSwap(ctx, current, &moved); err != nil {
			t.Errorf("the other loop's move: %v", err)
		}
	}
	z.repunch(context.Background(), punch, standing, bus.DirectoryID{5})
	if entry := entryByIfID(t, store, standing.IfID); entry.Local != standing.Local ||
		entry.Remote != elsewhere || entry.RemoteIfID != 0 {
		t.Errorf("the re-punched entry = %+v, want the other loop's move alone, on the standing "+
			"address %v", entry, standing.Local)
	}
	if got := fake.requests.Load(); got != 0 {
		t.Errorf("the dropped re-punch sent %d link requests, want none", got)
	}
}

// TestRepunchDropsARetiredLink checks a re-punch whose link another loop
// retired while the punch was in flight: the link stays retired on the side it
// was read on, the punch's openings lapse, and no link request follows.
func TestRepunchDropsARetiredLink(t *testing.T) {
	standing := liveLink(linkIA, 29054)
	z, store := wiredProvider(t, rendezvousIA, standing)
	theirs := netip.MustParseAddrPort("127.0.0.1:26001")
	fake := &fakeLinkServiceClient{reply: &nodev1.LinkReply{LocalAddr: theirs.String(), IfId: 8}}
	z.linker = linkClientOf(map[*links.Link]*fakeLinkServiceClient{standing: fake})

	punch := &stubPuncher{reflexive: theirs, ifID: 8}
	punch.meanwhile = func(ctx context.Context) {
		if _, err := (linkTable{store}).retire(ctx, standing.IfID); err != nil {
			t.Errorf("the retirement under the punch: %v", err)
		}
	}
	z.repunch(context.Background(), punch, standing, bus.DirectoryID{5})
	if entry := entryByIfID(t, store, standing.IfID); entry.State != links.StateRetired ||
		entry.Local != standing.Local || entry.Remote != standing.Remote || entry.RemoteIfID != 0 {
		t.Errorf("the re-punched entry = %+v, want the retirement alone, on the side it was read on: "+
			"%v at %v", entry, standing.Local, standing.Remote)
	}
	if got := fake.requests.Load(); got != 0 {
		t.Errorf("the dropped re-punch sent %d link requests, want none", got)
	}
}

// TestRepunchKeepsAModeTurnedUnderIt checks a re-punch whose link a drain turned
// passive while the punch was in flight: the punch depended on the link's state
// and its two addresses alone, so its side lands beside the drain, the mode
// standing.
func TestRepunchKeepsAModeTurnedUnderIt(t *testing.T) {
	standing := liveLink(linkIA, 29053)
	standing.Mode = links.ModeActive
	z, store := wiredProvider(t, rendezvousIA, standing)
	theirs := netip.MustParseAddrPort("127.0.0.1:26001")
	fake := &fakeLinkServiceClient{reply: &nodev1.LinkReply{LocalAddr: theirs.String(), IfId: 8}}
	z.linker = linkClientOf(map[*links.Link]*fakeLinkServiceClient{standing: fake})

	punch := &stubPuncher{reflexive: theirs, ifID: 8}
	punch.meanwhile = func(ctx context.Context) {
		if _, err := (linkTable{store}).hold(ctx, standing.IfID, links.ModePassive); err != nil {
			t.Errorf("the drain under the punch: %v", err)
		}
	}
	z.repunch(context.Background(), punch, standing, bus.DirectoryID{5})
	if entry := entryByIfID(t, store, standing.IfID); entry.Local == standing.Local ||
		entry.Remote != theirs || entry.RemoteIfID != 8 || entry.Mode != links.ModePassive {
		t.Errorf("the re-punched link = %+v, want the punch's side on a fresh address beside the "+
			"drain's passive mode", entry)
	}
	if got := fake.requests.Load(); got != 1 {
		t.Errorf("the re-punch sent %d link requests, want one", got)
	}
}

// TestJoinDialLeavesARetiredSeed checks a dial's reply landing on a seed the
// candidate window retired while the dial was in flight: the reply's facts land
// on the seed, which stays retired, and the pass lands nothing.
func TestJoinDialLeavesARetiredSeed(t *testing.T) {
	f := newRendezvousFixture(t, func(cfg *RendezvousConfig) {
		cfg.IA = rendezvousIA
	})
	seed := &links.Link{
		Local:      netip.MustParseAddrPort("127.0.0.1:29024"),
		Rendezvous: f.addr,
		State:      links.StateCandidate,
	}
	store := &changedStore{DB: memory.New()}
	z, err := New(Config{ControlHost: netip.MustParseAddr("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	z.Wire(topology.Environment{IA: zeroconfDraw, Store: store, Bus: bus.New()})
	if err := store.Insert(context.Background(), seed); err != nil {
		t.Fatal(err)
	}
	// The candidate window retires the seed as the dial reads the table.
	store.afterAll = func(ctx context.Context) error {
		_, err := (linkTable{store}).retire(ctx, seed.IfID)
		return err
	}
	store.all.Store(true)
	if landed := z.dialJoins(context.Background()); len(landed) != 0 {
		t.Errorf("the pass landed %v, want nothing: the seed is retired", landed)
	}
	if entry := entryByIfID(t, store, seed.IfID); entry.State != links.StateRetired ||
		!entry.NeighborIA.Equal(rendezvousIA) || !entry.Remote.IsValid() {
		t.Errorf("the seed after its dial = %+v, want the reply's facts on a retired seed",
			entry)
	}
}

// TestConfirmLandsOnTheHeldLink checks the landing of a link request's reply
// on the link as the table holds it, another writer having changed the link
// while the request was in flight: the reply's side lands, a link retired
// under the request stands established again — whether the reply moved its
// side or named the side the request left with — and the other writer's
// change stands wherever the reply decides nothing.
func TestConfirmLandsOnTheHeldLink(t *testing.T) {
	theirs := netip.MustParseAddrPort("127.0.0.1:26001")
	fresh := netip.MustParseAddrPort("127.0.0.1:29089")
	// retired lands another loop's retirement of the link under the request.
	retired := func(ctx context.Context, store links.DB, l *links.Link) {
		if _, err := (linkTable{store}).retire(ctx, l.IfID); err != nil {
			t.Errorf("the retirement under the request: %v", err)
		}
	}
	for _, tc := range []struct {
		name string
		// held is the link as the table holds it before the request; nil
		// holds the fixture's link, whose side the reply moves.
		held *links.Link
		// answers is the mode the reply names.
		answers   nodev1.LinkMode
		meanwhile func(ctx context.Context, store links.DB, l *links.Link)
		kept      func(*links.Link) bool
	}{
		{
			name:      "retired under a reply moving its side",
			answers:   nodev1.LinkMode_LINK_MODE_ACTIVE,
			meanwhile: retired,
			kept:      func(*links.Link) bool { return true },
		},
		{
			name: "retired under a reply naming its side as read",
			held: &links.Link{
				NeighborIA: linkIA,
				Local:      netip.MustParseAddrPort("127.0.0.1:29081"),
				Remote:     theirs,
				RemoteIfID: 9,
				State:      links.StateEstablished,
				Mode:       links.ModeActive,
			},
			meanwhile: retired,
			kept:      func(entry *links.Link) bool { return entry.Retired.IsZero() },
		},
		{
			name:    "moved while the request was in flight",
			answers: nodev1.LinkMode_LINK_MODE_ACTIVE,
			meanwhile: func(ctx context.Context, store links.DB, l *links.Link) {
				current, err := store.ByNeighbor(ctx, linkIA)
				if err != nil || current == nil {
					t.Errorf("the held link under the request = %+v (%v)", current, err)
					return
				}
				moved := *current
				moved.Local = fresh
				if err := store.CompareAndSwap(ctx, current, &moved); err != nil {
					t.Errorf("the move under the request: %v", err)
				}
			},
			kept: func(entry *links.Link) bool { return entry.Local == fresh },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			held := tc.held
			if held == nil {
				held = liveLink(linkIA, 29081)
			}
			z, store := wiredProvider(t, rendezvousIA, held)
			fake := &fakeLinkServiceClient{
				reply:   &nodev1.LinkReply{LocalAddr: theirs.String(), IfId: 9},
				answers: tc.answers,
			}
			fake.meanwhile = func(ctx context.Context) { tc.meanwhile(ctx, store, held) }
			z.linker = linkClientOf(map[*links.Link]*fakeLinkServiceClient{held: fake})

			if !z.confirmEntry(context.Background(), held) {
				t.Fatal("the confirm did not land")
			}
			entry := entryByIfID(t, store, held.IfID)
			if entry.State != links.StateEstablished || entry.Remote != theirs ||
				entry.RemoteIfID != 9 || !entry.Active() || !tc.kept(entry) {
				t.Errorf("the confirmed link = %+v, want the reply's side — established and active at "+
					"%v on interface 9 — beside the other writer's change", entry, theirs)
			}
		})
	}
}

// failingPunchPaths counts the leases a punch asks for, each composing
// nothing.
type failingPunchPaths struct{ calls atomic.Int32 }

func (p *failingPunchPaths) Lease(dst addr.IA) *scion.Lease {
	p.calls.Add(1)
	return (&scion.PathProvider{IA: rendezvousIA, DB: emptyPathDB{}}).Lease(dst)
}

// reported returns an entry of the ISD-AS naming one address whose report
// says its rendezvous answers, or not.
func reported(ia addr.IA, rendezvous string, unanswered bool) bus.DirectoryEntry {
	return bus.DirectoryEntry{IA: ia, Addresses: []bus.Address{{
		RendezvousAddr: netip.MustParseAddrPort(rendezvous),
		Reach:          bus.Reach{BehindNAT: unanswered, RendezvousUnanswered: unanswered},
	}}}
}

// linkScoped returns a view of one directory holding the entries, each of
// the interfaces' links joining it.
func linkScoped(id bus.DirectoryID, ifIDs []uint16, entries ...bus.DirectoryEntry) bus.Directory {
	joins := make(map[uint16]bus.DirectoryID, len(ifIDs))
	for _, ifID := range ifIDs {
		joins[ifID] = id
	}
	return bus.NewDirectory(joins, bus.NewScope(id, entries...))
}

// TestUpkeepRepunchesOnTheViews checks the upkeep's wake on the views: a
// punched link that went down while the node's own entry in the link's
// directory reported an answering address is punched again once its entry
// reports none, and one that went down while the peer's entry there
// reported an answering address once the peer's reports none, UpkeepGrace
// later, with no link state event between.
func TestUpkeepRepunchesOnTheViews(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		ownAnswered, peerAnswered bool
	}{
		{name: "the node's own report", ownAnswered: true},
		{name: "the peer's report", peerAnswered: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				standing := liveLink(linkIA, 29071)
				z, _ := wiredProvider(t, rendezvousIA, standing)
				id := bus.DirectoryID{5}
				view := func(ownUnanswered, peerUnanswered bool) bus.Directory {
					return linkScoped(id, []uint16{standing.IfID},
						reported(rendezvousIA, "192.0.2.1:30043", ownUnanswered),
						reported(linkIA, "192.0.2.2:30043", peerUnanswered))
				}
				z.directoryState.Publish(view(!tc.ownAnswered, !tc.peerAnswered))
				paths := &failingPunchPaths{}
				z.puncher = &puncher{paths: paths}
				z.linkState.Publish(bus.NewLinkState(bus.Link{Entry: *standing, Down: true}))
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				go z.runUpkeep(ctx)
				time.Sleep(2 * UpkeepGrace)
				synctest.Wait()
				if n := paths.calls.Load(); n != 0 {
					t.Fatalf("punched %d times while an end's address answered, want none", n)
				}

				z.directoryState.Publish(view(true, true))
				time.Sleep(UpkeepGrace + time.Millisecond)
				synctest.Wait()
				if n := paths.calls.Load(); n != 1 {
					t.Errorf("punched %d times after the report flipped, want 1", n)
				}
			})
		})
	}
}

// TestPunchedLinks checks which links count as punched: those whose
// directory holds the node's own entry and the peer's, neither naming an
// answering address; never one whose own end answers there, whose peer
// answers there, or that joins no directory.
func TestPunchedLinks(t *testing.T) {
	entry := func(ia addr.IA, ifID uint16) *links.Link {
		l := liveLink(ia, 29080+ifID)
		l.IfID = ifID
		return l
	}
	entries := []*links.Link{entry(linkIA, 1), entry(linkIA2, 2), entry(addr.MustIAFrom(20, 0xfd0000000036), 3)}
	id := bus.DirectoryID{5}
	view := bus.NewDirectory(map[uint16]bus.DirectoryID{1: id, 2: id},
		bus.NewScope(id,
			reported(rendezvousIA, "192.0.2.1:30043", true),
			reported(linkIA, "192.0.2.2:30043", true),
			reported(linkIA2, "192.0.2.3:30043", false)))
	if got := punchedLinks(rendezvousIA, entries, view); !maps.Equal(got, map[uint16]bus.DirectoryID{1: id}) {
		t.Errorf("punched = %v, want the link to the unanswered peer alone", got)
	}
	answering := bus.NewDirectory(map[uint16]bus.DirectoryID{1: id},
		bus.NewScope(id,
			reported(rendezvousIA, "192.0.2.1:30043", false),
			reported(linkIA, "192.0.2.2:30043", true)))
	if got := punchedLinks(rendezvousIA, entries, answering); len(got) != 0 {
		t.Errorf("punched where the node's own address answers = %v, want none", got)
	}
}

// TestPickReflector checks the reflector's choice: a neighbor in the named
// directory whose own report there says an address answers and whose
// established link joining the directory is up, never one whose link is
// down, nor a candidate, nor a node that reports itself undialable, nor a
// neighbor whose link joins another directory; of several, the one with
// the least round trip reported, one with none reported last.
func TestPickReflector(t *testing.T) {
	entry := func(ia addr.IA, ifID uint16, state links.State) *links.Link {
		l := liveLink(ia, 29060+ifID)
		l.IfID, l.State = ifID, state
		return l
	}
	ms := time.Millisecond
	id, other := bus.DirectoryID{5}, bus.DirectoryID{6}
	view := bus.NewDirectory(map[uint16]bus.DirectoryID{1: id, 2: id, 3: id, 4: other},
		bus.NewScope(id,
			reported(linkIA, "192.0.2.1:30043", false),
			reported(linkIA2, "192.0.2.2:30043", false),
			reported(rendezvousIA, "192.0.2.3:30043", true),
			reported(selPeer, "192.0.2.4:30043", false)),
		bus.NewScope(other, reported(selPeer, "198.51.100.4:30043", false)))
	tests := []struct {
		name     string
		entries  []*links.Link
		verdicts map[uint16]bool
		rtts     map[addr.IA]time.Duration
		want     string
	}{
		{"the first one up", []*links.Link{entry(linkIA, 1, links.StateEstablished),
			entry(linkIA2, 2, links.StateEstablished)}, nil, nil, "192.0.2.1:30043"},
		{"the fastest", []*links.Link{entry(linkIA, 1, links.StateEstablished),
			entry(linkIA2, 2, links.StateEstablished)}, nil,
			map[addr.IA]time.Duration{linkIA: 9 * ms, linkIA2: 3 * ms}, "192.0.2.2:30043"},
		{"one measured before one not", []*links.Link{entry(linkIA, 1, links.StateEstablished),
			entry(linkIA2, 2, links.StateEstablished)}, nil,
			map[addr.IA]time.Duration{linkIA2: 30 * ms}, "192.0.2.2:30043"},
		{"past a down one", []*links.Link{entry(linkIA, 1, links.StateEstablished),
			entry(linkIA2, 2, links.StateEstablished)}, map[uint16]bool{1: false}, nil, "192.0.2.2:30043"},
		{"past a candidate", []*links.Link{entry(linkIA, 1, links.StateCandidate),
			entry(linkIA2, 2, links.StateEstablished)}, nil, nil, "192.0.2.2:30043"},
		{"none dialable", []*links.Link{entry(rendezvousIA, 3, links.StateEstablished)}, nil, nil, ""},
		{"a link of another directory", []*links.Link{entry(selPeer, 4, links.StateEstablished)}, nil, nil, ""},
		{"none up", []*links.Link{entry(linkIA, 1, links.StateEstablished)},
			map[uint16]bool{1: false}, nil, ""},
	}
	for _, tt := range tests {
		got, ok := pickReflector(tt.entries, verdictState(tt.verdicts).Up, view, id, tt.rtts)
		if want := tt.want != ""; ok != want || want && got != netip.MustParseAddrPort(tt.want) {
			t.Errorf("%s: picked %v (%t), want %q", tt.name, got, ok, tt.want)
		}
	}
}

// wiredProvider returns a provider over a store holding the given entries.
func wiredProvider(t *testing.T, ia addr.IA, entries ...*links.Link) (*Provider, *memory.DB) {
	t.Helper()
	z, err := New(Config{ControlHost: netip.MustParseAddr("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	store := memory.New()
	z.Wire(topology.Environment{IA: ia, Store: store, Bus: bus.New()})
	for _, l := range entries {
		if err := store.Insert(context.Background(), l); err != nil {
			t.Fatal(err)
		}
	}
	return z, store
}

// TestDialJoinsRejectsWildcardAndCrossISD checks the join's two rejections.
// CompleteIdentity skips a neighbor returning a wildcard IA, rotates off the
// local port burned on that neighbor's reply, succeeds on the following valid
// neighbor, and Seed reserves both the burned port and z.bootstrap.local when
// allocating preceding neighbors' seed ports; each of its iterations joins
// acceptors of its own, for an acceptor keeps the entry an earlier iteration
// named, and a later iteration's named dial from another of the joiner's
// three ports is refused the move onto the port its unnamed dial just
// claimed, and answered with nothing. dialJoins rejects both wildcard and
// cross-ISD replies without mutating candidate entries.
func TestDialJoinsRejectsWildcardAndCrossISD(t *testing.T) {
	newAcceptor := func(ia addr.IA) func(*testing.T) *rendezvousFixture {
		return func(t *testing.T) *rendezvousFixture {
			return newRendezvousFixture(t, func(cfg *RendezvousConfig) {
				cfg.IA = ia
				cfg.MinInterval = time.Nanosecond
			})
		}
	}
	wildcardAcceptor := newAcceptor(addr.MustIAFrom(20, 0)) // wildcard AS
	validISD := addr.MustIAFrom(22, 0xfd0000000038)
	validAcceptor := newAcceptor(validISD)
	foreignAcceptor := newAcceptor(addr.MustIAFrom(21, 0xfd0000000039)) // mismatched ISD

	p1, p2, p3 := uint16(LinkPortBase+201), uint16(LinkPortBase+202), uint16(LinkPortBase+203)
	narrowSockets := underlay.Sockets{
		ListenUDP: func(local *net.UDPAddr, remoteHint netip.AddrPort) (underlay.UDPConn, error) {
			if local != nil && local.Port >= LinkPortBase && local.Port < LinkPortBase+LinkPortSpan {
				p := uint16(local.Port)
				if p != p1 && p != p2 && p != p3 {
					return nil, syscall.EADDRINUSE
				}
			}
			return underlay.Kernel.NewUDP(local, remoteHint)
		},
	}
	for range 10 {
		t.Run("join", func(t *testing.T) {
			wildcard, valid := wildcardAcceptor(t), validAcceptor(t)
			zComplete, err := New(Config{
				Neighbors:   []string{wildcard.addr.String(), valid.addr.String()},
				ControlHost: bandHost,
				Sockets:     narrowSockets,
			})
			if err != nil {
				t.Fatal(err)
			}
			completed, err := zComplete.CompleteIdentity(context.Background(), zeroconfDraw)
			if err != nil {
				t.Fatalf("CompleteIdentity past wildcard neighbor: %v", err)
			}
			if completed.ISD() != validISD.ISD() {
				t.Fatalf("completed ISD = %d, want %d", completed.ISD(), validISD.ISD())
			}
			if len(zComplete.burned) != 1 || zComplete.burned[0].Local == zComplete.bootstrap.local {
				t.Fatalf("CompleteIdentity reused burned port: burned=%v bootstrap=%v",
					zComplete.burned, zComplete.bootstrap.local)
			}
			seedStore := memory.New()
			zComplete.Wire(topology.Environment{IA: completed, Store: seedStore, Bus: bus.New()})
			if err := zComplete.Seed(context.Background()); err != nil {
				t.Fatalf("Seed after skipped first neighbor: %v", err)
			}
			seeded, err := seedStore.All(context.Background())
			if err != nil || len(seeded) != 2 {
				t.Fatalf("seeded entries = %v (%v), want 2", seeded, err)
			}
			for _, e := range seeded {
				if e.Local == zComplete.burned[0].Local {
					t.Fatalf("Seed reused burned local port %v on %+v", e.Local, e)
				}
			}
		})
	}

	// dialJoins rejects both wildcard and cross-ISD replies without mutating
	// candidate entries.
	localIA := addr.MustIAFrom(20, 0xfd0000000055)
	viaWildcard := &links.Link{
		Local:      linkAddr(t),
		Rendezvous: wildcardAcceptor(t).addr,
		State:      links.StateCandidate,
	}
	z, store := wiredProvider(t, localIA, viaWildcard, &links.Link{
		Local:      linkAddrBeside(t, viaWildcard),
		Rendezvous: foreignAcceptor(t).addr,
		State:      links.StateCandidate,
	})
	landed := z.dialJoins(context.Background())
	if len(landed) != 0 {
		t.Fatalf("dialJoins landed %v, want wildcard and cross-ISD replies rejected", landed)
	}
	entries, err := store.All(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !e.NeighborIA.IsZero() || e.Remote.IsValid() {
			t.Errorf("rejected rendezvous reply mutated candidate entry: %+v", e)
		}
	}
}

// TestAssembleGatesBroadcastRepliesOnEnrolledChain checks that Provider.Mounts
// wires the rendezvous acceptor's Enrolled gate to require a locally valid,
// TRC-anchored operational chain in the trust engine, and leaves Enrolled nil
// when no trust engine is wired so broadcast probes fail closed.
func TestAssembleGatesBroadcastRepliesOnEnrolledChain(t *testing.T) {
	founder := newFounded(t)
	hostNil := netip.MustParseAddr("127.0.0.140")
	hostUnenrolled := netip.MustParseAddr("127.0.0.145")
	hostEnrolled := netip.MustParseAddr("127.0.0.146")

	zNil, err := New(Config{
		Domain:      "core.example.org",
		ControlHost: hostNil,
		NewConn:     func() (*scion.Conn, error) { return nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	zNil.Wire(topology.Environment{IA: strangerKeyIA, Store: memory.New(), Bus: bus.New()})
	t.Cleanup(func() { _ = zNil.Close() })
	if _, err := zNil.Mounts(); err != nil {
		t.Fatal(err)
	}
	if zNil.rendezvous.cfg.Enrolled != nil {
		t.Error("engine-less provider wired non-nil Enrolled gate")
	}

	unKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	unenrolledEngine := trust.NewEngine(strangerKeyIA, unKey,
		&trust.NetworkProvider{DB: founder.DB}, trusttest.Unchecked{})
	zUnenrolled, err := New(Config{
		Domain:      "core.example.org",
		ControlHost: hostUnenrolled,
		NewConn:     func() (*scion.Conn, error) { return nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	zUnenrolled.Wire(topology.Environment{
		IA:     strangerKeyIA,
		Store:  memory.New(),
		Engine: unenrolledEngine,
		Bus:    bus.New(),
	})
	t.Cleanup(func() { _ = zUnenrolled.Close() })
	if _, err := zUnenrolled.Mounts(); err != nil {
		t.Fatal(err)
	}
	if zUnenrolled.rendezvous.cfg.Enrolled == nil || zUnenrolled.rendezvous.cfg.Enrolled() {
		t.Error("unenrolled engine reported Enrolled() = true, want false")
	}

	enrolledIA := addr.MustIAFrom(20, 0xfd0000000049)
	enrolledKey, _ := founder.Enroll(t, enrolledIA)
	enrolledEngine := trust.NewEngine(enrolledIA, enrolledKey,
		&trust.NetworkProvider{DB: founder.DB}, trusttest.Unchecked{})
	zEnrolled, err := New(Config{
		Domain:      "core.example.org",
		ControlHost: hostEnrolled,
		NewConn:     func() (*scion.Conn, error) { return nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	zEnrolled.Wire(topology.Environment{
		IA:     enrolledIA,
		Store:  memory.New(),
		Engine: enrolledEngine,
		Bus:    bus.New(),
	})
	t.Cleanup(func() { _ = zEnrolled.Close() })
	if _, err := zEnrolled.Mounts(); err != nil {
		t.Fatal(err)
	}
	if zEnrolled.rendezvous.cfg.Enrolled == nil || !zEnrolled.rendezvous.cfg.Enrolled() {
		t.Error("enrolled engine reported Enrolled() = false, want true")
	}
}

// TestSilentCandidateReadsTheVerdict checks what makes a live candidate
// silent, the state the dial loop dials it again from: its entry older than
// the candidate window, and its link's verdict down a candidate window,
// counted from the pass that first found the link down. Each case runs the
// loop's passes over one candidate, at the link state a node publishes; the
// window is the pacing names or the production one.
func TestSilentCandidateReadsTheVerdict(t *testing.T) {
	const window = time.Minute
	type pass struct {
		after time.Duration // since the case's first pass
		state links.State   // the case's own where zero
		down  bool          // whether the link's verdict stands down
		want  bool
	}
	cases := []struct {
		name       string
		state      links.State
		created    time.Duration // before the first pass
		noRemote   bool
		production bool // leaves the pacing's window unset, for the production one
		passes     []pass
	}{
		{
			name: "down a window", state: links.StateCandidate, created: 2 * window,
			passes: []pass{{down: true}, {after: window, down: true},
				{after: window + 1, down: true, want: true}},
		},
		{
			name: "up", state: links.StateCandidate, created: 2 * window,
			passes: []pass{{}, {after: 3 * window}},
		},
		{
			name: "a candidate within its window", state: links.StateCandidate,
			created: 10 * time.Second,
			passes: []pass{{down: true}, {after: window, down: true}, {after: 2 * window, down: true},
				{after: 2*window + 1, down: true, want: true}},
		},
		{
			name: "an established link", state: links.StateEstablished, created: 2 * window,
			passes: []pass{{down: true}, {after: 2 * window, down: true}},
		},
		{
			name: "a seed no reply landed on", state: links.StateCandidate, created: 2 * window,
			noRemote: true,
			passes:   []pass{{down: true}, {after: 2 * window, down: true}},
		},
		{
			name: "the production window, outlived", state: links.StateCandidate,
			created: 2 * CandidateWindow, production: true,
			passes: []pass{{down: true}, {after: CandidateWindow + 1, down: true, want: true}},
		},
		{
			name: "down, up, and down again", state: links.StateCandidate, created: 2 * window,
			passes: []pass{{down: true}, {after: window / 2}, {after: window, down: true},
				{after: 2 * window, down: true}, {after: 2*window + 1, down: true, want: true}},
		},
		{
			name: "retired at a pass, and a candidate again", state: links.StateCandidate,
			created: 2 * window,
			passes: []pass{{down: true}, {after: 10 * time.Second, state: links.StateRetired, down: true},
				{after: 20 * time.Second, down: true},
				{after: 20*time.Second + window - time.Second, down: true},
				{after: 20*time.Second + window + time.Second, down: true, want: true}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			z, _ := wiredProvider(t, zeroconfDraw)
			const ifID = 7
			if !tc.production {
				z.cfg.Pacing.CandidateWindow = window
			}
			now := time.Now()
			core := netip.MustParseAddrPort("127.0.0.1:30043")
			live := retiredLink(rendezvousIA, core, 29031)
			live.State, live.Created, live.Updated, live.IfID = tc.state, now.Add(-tc.created),
				now.Add(-tc.created), ifID
			if tc.noRemote {
				live.Remote = netip.AddrPort{}
			}
			for _, p := range tc.passes {
				live.State = tc.state
				if p.state != 0 {
					live.State = p.state
				}
				z.linkState.Publish(verdictState(map[uint16]bool{ifID: !p.down}))
				if got := z.silent(live, now.Add(p.after)); got != p.want {
					t.Errorf("silent %v after the first pass, the link down %t = %t, want %t",
						p.after, p.down, got, p.want)
				}
			}
		})
	}
}

// TestJoinDialRedialsASilentCandidate checks the dial loop on a live
// candidate whose link fell — the joiner whose peer retired its side, on an
// unstranded node. A candidate whose link is up is left alone, its window
// outlived; once the link's verdict falls, the pass at once dials nothing,
// and a pass after the loop's count of its standing down is more than a
// window old dials the entry again from a fresh link address, the serving
// generation's own left behind, landing as a revival does, a candidate on
// the reply's side. The landing starts the count over: the pass at once
// dials nothing, and a window past the new count dials again. The clock is
// the kernel's, for the acceptor is a real socket: each age is polled,
// never assumed.
func TestJoinDialRedialsASilentCandidate(t *testing.T) {
	f := newRendezvousFixture(t, func(cfg *RendezvousConfig) {
		cfg.IA = rendezvousIA
	})
	const window = 20 * time.Millisecond
	candidate := retiredLink(rendezvousIA, f.addr, 29031)
	candidate.State = links.StateCandidate
	z, store := wiredProvider(t, zeroconfDraw, candidate)
	z.cfg.Pacing.CandidateWindow = window
	verdict := func(up bool) {
		z.linkState.Publish(verdictState(map[uint16]bool{candidate.IfID: up}))
	}
	// outlived waits until the loop's count of the candidate's link standing
	// down is more than a window old.
	outlived := func(t *testing.T) {
		t.Helper()
		since, ok := z.downSince[candidate.IfID]
		if !ok {
			t.Fatal("the loop counts no window of the link's standing down")
		}
		for time.Since(since) <= window {
			time.Sleep(time.Millisecond)
		}
	}

	// A candidate whose link is up is left alone, its window outlived.
	verdict(true)
	for time.Since(candidate.Created) <= 2*window {
		time.Sleep(time.Millisecond)
	}
	if landed := z.dialJoins(t.Context()); len(landed) != 0 {
		t.Fatalf("a candidate whose link is up was dialed: %v", landed)
	}

	// The link's verdict falls: the pass at once dials nothing, and a window
	// of standing down dials the candidate again.
	verdict(false)
	if landed := z.dialJoins(t.Context()); len(landed) != 0 {
		t.Fatalf("a candidate whose link fell a moment ago was dialed: %v", landed)
	}
	outlived(t)
	landed := z.dialJoins(t.Context())
	if len(landed) != 1 || landed[0].IfID != candidate.IfID {
		t.Fatalf("the pass landed %v, want the silent candidate alone", landed)
	}
	entry := entryByIfID(t, store, candidate.IfID)
	if entry.State != links.StateCandidate || entry.Mode != links.ModePassive {
		t.Errorf("the entry = %v, %v, want a passive candidate", entry.State, entry.Mode)
	}
	if entry.Local == candidate.Local || !entry.Local.IsValid() {
		t.Errorf("the entry's local address = %v, want a fresh one, not the serving %v",
			entry.Local, candidate.Local)
	}
	if !entry.Remote.IsValid() || entry.RemoteIfID == 0 {
		t.Errorf("the entry's remote = %v, interface %d, want the reply's side",
			entry.Remote, entry.RemoteIfID)
	}

	// The landing starts the count over: the pass at once dials nothing, and
	// a window past the new count dials again.
	if again := z.dialJoins(t.Context()); len(again) != 0 {
		t.Fatalf("a landing a moment old was dialed again: %v", again)
	}
	outlived(t)
	again := z.dialJoins(t.Context())
	if len(again) != 1 || again[0].IfID != candidate.IfID {
		t.Fatalf("a window past its landing the pass landed %v, want the candidate again", again)
	}
	if got := entryByIfID(t, store, candidate.IfID); got.State != links.StateCandidate {
		t.Errorf("the entry = %v, want still a candidate", got.State)
	}
}

// TestJoinDialRestartsTheCountOnARefusedRedial checks the dial loop on a
// live candidate whose link fell and whose stored rendezvous now answers
// for a neighbor the table holds live: the store refuses to name the
// candidate after that neighbor, so the pass lands nothing and leaves the
// candidate as it was, and the answered dial starts the count over as a
// landed one does, so the next dial waits a window instead of returning at
// every pass.
func TestJoinDialRestartsTheCountOnARefusedRedial(t *testing.T) {
	elsewhere := addr.MustIAFrom(20, 0xfd0000000022)
	f := newRendezvousFixture(t, func(cfg *RendezvousConfig) {
		cfg.IA = elsewhere
	})
	candidate := retiredLink(rendezvousIA, f.addr, 29031)
	candidate.State = links.StateCandidate
	z, store := wiredProvider(t, zeroconfDraw, candidate, liveLink(elsewhere, 29041))
	z.cfg.Pacing.CandidateWindow = time.Nanosecond // the candidate has outlived it
	z.linkState.Publish(verdictState(map[uint16]bool{candidate.IfID: false}))

	// The first pass counts the link's standing down; the next dials.
	if landed := z.dialJoins(t.Context()); len(landed) != 0 {
		t.Fatalf("a candidate whose link fell a moment ago was dialed: %v", landed)
	}
	if landed := z.dialJoins(t.Context()); len(landed) != 0 {
		t.Fatalf("the pass landed %v, want nothing for a reply that names a live neighbor",
			landed)
	}
	entry := entryByIfID(t, store, candidate.IfID)
	if entry.NeighborIA != rendezvousIA || entry.State != links.StateCandidate ||
		entry.Local != candidate.Local {
		t.Errorf("the entry = %v %v at %v, want the candidate of %s at %v, as it was",
			entry.NeighborIA, entry.State, entry.Local, rendezvousIA, candidate.Local)
	}

	// The count starts over: the next pass finds the link down afresh, and
	// so dials nothing until a window of it has passed.
	refused := time.Now()
	if _, counted := z.downSince[candidate.IfID]; counted {
		t.Error("a refused re-dial left the link's old count standing, want it started over")
	}
	z.dialJoins(t.Context())
	since, counted := z.downSince[candidate.IfID]
	if !counted || since.Before(refused) {
		t.Errorf("the loop counts the link down since %v, want afresh, at or after %v",
			since, refused)
	}
}
