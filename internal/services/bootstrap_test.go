package services

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/scionproto/scion/pkg/addr"

	"github.com/fancl20/cion/internal/supervise"
	"github.com/fancl20/cion/pkg/core/trust"
	"github.com/fancl20/cion/pkg/libs/bus"
	"github.com/fancl20/cion/pkg/libs/underlay"
	"github.com/fancl20/cion/pkg/modules/links"
	linkbbolt "github.com/fancl20/cion/pkg/modules/links/impl/bbolt"
	"github.com/fancl20/cion/pkg/modules/links/impl/memory"
	"github.com/fancl20/cion/pkg/modules/topology"
	measured "github.com/fancl20/cion/pkg/modules/topology/impl/measured"
)

func TestResolveDomainNeighbors(t *testing.T) {
	ctx := t.Context()
	lookups := 0
	noLookup := underlay.Sockets{
		LookupNetIP: func(context.Context, string, string) ([]netip.Addr, error) {
			lookups++
			return nil, errors.New("unexpected lookup")
		},
	}

	// IP literal matching family resolves directly with zero DNS lookups.
	got := resolveDomainNeighbors(ctx, noLookup, netip.MustParseAddr("10.0.0.1"), "192.0.2.10", nil)
	want := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.10:30043")}
	if !slices.Equal(got, want) {
		t.Errorf("literal resolveDomainNeighbors = %v, want %v", got, want)
	}
	// IP literal mismatched against bind family returns empty.
	if got := resolveDomainNeighbors(ctx, noLookup, netip.MustParseAddr("10.0.0.1"), "2001:db8::1", nil); len(got) != 0 {
		t.Errorf("mismatched literal resolveDomainNeighbors = %v, want empty", got)
	}
	// Wildcard bind accepts IPv6 literal.
	gotWild := resolveDomainNeighbors(ctx, noLookup, netip.IPv4Unspecified(), "2001:db8::1", nil)
	if !slices.Equal(gotWild, []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::1]:30043")}) {
		t.Errorf("wildcard literal resolveDomainNeighbors = %v", gotWild)
	}
	if lookups != 0 {
		t.Errorf("literal resolveDomainNeighbors invoked resolver %d times", lookups)
	}

	// v4-mapped IPv6 bind unmaps cleanly, filters wrong family, deduplicates,
	// and omits targets in skip.
	multi := underlay.Sockets{
		LookupNetIP: func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{
				netip.MustParseAddr("2001:db8::9"),
				netip.MustParseAddr("192.0.2.1"),
				netip.MustParseAddr("192.0.2.2"),
				netip.MustParseAddr("192.0.2.2"),
			}, nil
		},
	}
	gotMulti := resolveDomainNeighbors(
		ctx, multi, netip.MustParseAddr("::ffff:10.0.0.1"), "core.example.org",
		[]netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:30043")})
	wantMulti := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.2:30043")}
	if !slices.Equal(gotMulti, wantMulti) {
		t.Errorf("multi-record resolveDomainNeighbors = %v, want %v", gotMulti, wantMulti)
	}

	// Large DNS RRsets are capped at measured.MaxNeighbors so Seed never
	// exhausts PassiveBound or the link-port band.
	many := underlay.Sockets{
		LookupNetIP: func(context.Context, string, string) ([]netip.Addr, error) {
			var ips []netip.Addr
			for i := 1; i <= measured.MaxNeighbors+5; i++ {
				ips = append(ips, netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}))
			}
			return ips, nil
		},
	}
	gotCap := resolveDomainNeighbors(
		ctx, many, netip.MustParseAddr("10.0.0.1"), "core.example.org", nil)
	if len(gotCap) != measured.MaxNeighbors {
		t.Errorf("capped resolveDomainNeighbors len = %d, want %d", len(gotCap), measured.MaxNeighbors)
	}
}

func TestAutoFillNeighborsPrefersLANAndFallsBackToDomain(t *testing.T) {
	ctx := t.Context()
	clientHost := netip.MustParseAddr("127.0.0.141")
	lanHost := netip.MustParseAddr("127.0.0.142")
	deadDomainHost := netip.MustParseAddr("127.0.0.143")
	liveDomainHost := netip.MustParseAddr("127.0.0.144")

	lanIA := addr.MustIAFrom(21, 0xfd0000000031)
	domainIA := addr.MustIAFrom(22, 0xfd0000000032)

	var lanEnrolled atomic.Bool
	lanEnrolled.Store(true)
	startAcceptor := func(host netip.Addr, ia addr.IA, enrolled func() bool) {
		t.Helper()
		r, err := measured.NewRendezvous(measured.RendezvousConfig{
			Bind:        netip.AddrPortFrom(host, measured.RendezvousPort).String(),
			IA:          ia,
			MinInterval: 10 * time.Millisecond,
			Store:       memory.New(),
			MaxPassive:  8,
			LinkHost:    host,
			DomainTag:   measured.DomainTagOf("core.example.org"),
			Enrolled:    enrolled,
		})
		if err != nil {
			t.Fatal(err)
		}
		rCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			r.Run(rCtx)
		}()
		t.Cleanup(func() {
			cancel()
			_ = r.Close()
			<-done
		})
	}
	startAcceptor(lanHost, lanIA, lanEnrolled.Load)
	startAcceptor(liveDomainHost, domainIA, func() bool { return true })

	var dnsLookups atomic.Int32
	sockets := underlay.Sockets{
		BroadcastAddrs: func() ([]netip.Addr, error) {
			return []netip.Addr{lanHost}, nil
		},
		LookupNetIP: func(context.Context, string, string) ([]netip.Addr, error) {
			dnsLookups.Add(1)
			return []netip.Addr{deadDomainHost, liveDomainHost}, nil
		},
	}

	var nextAS atomic.Uint64
	makeJoiner := func(state string, wait time.Duration) *node {
		t.Helper()
		rc, err := (NodeConfig{
			Domain:   "core.example.org",
			State:    state,
			Internal: netip.AddrPortFrom(clientHost, 30044).String(),
			Control:  netip.AddrPortFrom(clientHost, 30042).String(),
			Pacing:   NodePacing{BroadcastWait: wait},
		}).resolve()
		if err != nil {
			t.Fatal(err)
		}
		return &node{
			cfg:        rc,
			ident:      identity{ia: addr.MustIAFrom(20, addr.AS(0xfd0000000050+nextAS.Add(1)))},
			sockets:    sockets,
			bus:        bus.New(),
			linkNudges: make(chan struct{}, 1),
		}
	}

	// 1. Enrolled LAN peer answers broadcast: Neighbors is auto-filled with
	// the LAN peer alone and DNS is never queried.
	n1 := makeJoiner(t.TempDir(), 2*time.Second)
	if err := n1.prepareTopology(ctx, true); err != nil {
		t.Fatalf("prepareTopology via LAN broadcast: %v", err)
	}
	if n1.ident.ia.ISD() != lanIA.ISD() {
		t.Errorf("completed ISD = %d, want LAN peer's %d", n1.ident.ia.ISD(), lanIA.ISD())
	}
	if !slices.Equal(n1.cfg.Neighbors, []string{netip.AddrPortFrom(lanHost, measured.RendezvousPort).String()}) {
		t.Errorf("auto-filled Neighbors = %v, want LAN peer", n1.cfg.Neighbors)
	}
	if dnsLookups.Load() != 0 {
		t.Errorf("DNS lookups during LAN auto-fill = %d, want 0", dnsLookups.Load())
	}

	// 2. When no LAN peer is enrolled, prepareTopology falls back to
	// --trust.domain, skips the dead first A record, and completes on the
	// second A record.
	lanEnrolled.Store(false)
	n2 := makeJoiner(t.TempDir(), 30*time.Millisecond)
	if err := n2.prepareTopology(ctx, true); err != nil {
		t.Fatalf("prepareTopology via --trust.domain fallback: %v", err)
	}
	if n2.ident.ia.ISD() != domainIA.ISD() {
		t.Errorf("completed ISD = %d, want domain peer's %d", n2.ident.ia.ISD(), domainIA.ISD())
	}

	// 2b. When a LAN responder answers broadcast discovery and then burns a
	// local link port on CompleteIdentity Leg 1 with a wildcard IA before
	// prepareTopology falls back to --trust.domain ([deadDomainHost,
	// liveDomainHost]), the burned port stays reserved across the fallback
	// into CompleteIdentity and Seed.
	rogueHost := netip.MustParseAddr("127.0.0.151")
	rogueConn, err := net.ListenUDP("udp",
		net.UDPAddrFromAddrPort(netip.AddrPortFrom(rogueHost, measured.RendezvousPort)))
	if err != nil {
		t.Fatal(err)
	}
	rogueDone := make(chan struct{})
	go func() {
		defer close(rogueDone)
		buf := make([]byte, 256)
		for {
			nr, src, err := rogueConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			req, err := measured.ParseRendezvousRequest(buf[:nr])
			if err != nil {
				continue
			}
			reply := measured.RendezvousReply{Nonce: req.Nonce}
			if req.Binding {
				reply.IA = lanIA
			} else {
				reply.IA = addr.MustIAFrom(21, 0) // wildcard AS burns Leg 1's port
				reply.LinkAddr = netip.AddrPortFrom(rogueHost, 31999)
				reply.IfID = 1
			}
			if raw, err := reply.Marshal(); err == nil {
				_, _ = rogueConn.WriteToUDP(raw, src)
			}
		}
	}()
	t.Cleanup(func() {
		_ = rogueConn.Close()
		<-rogueDone
	})

	limitPorts := func(free ...uint16) underlay.Sockets {
		return underlay.Sockets{
			BroadcastAddrs: func() ([]netip.Addr, error) {
				return []netip.Addr{rogueHost}, nil
			},
			LookupNetIP: sockets.LookupNetIP,
			ListenUDP: func(local *net.UDPAddr, hint netip.AddrPort) (underlay.UDPConn, error) {
				if local != nil && local.Port >= measured.LinkPortBase &&
					local.Port < measured.LinkPortBase+measured.LinkPortSpan {
					if !slices.Contains(free, uint16(local.Port)) {
						return nil, syscall.EADDRINUSE
					}
				}
				return underlay.Kernel.NewUDP(local, hint)
			},
		}
	}
	// With only 2 free link ports, 1 burned on rogueHost + 2 domain seeds
	// must exhaust the band during Seed; discarding burned would succeed.
	nBurnTwo := makeJoiner(t.TempDir(), 200*time.Millisecond)
	nBurnTwo.sockets = limitPorts(measured.LinkPortBase+301, measured.LinkPortBase+302)
	if err := nBurnTwo.prepareTopology(ctx, true); err != nil {
		t.Fatalf("prepareTopology with 2 free ports: %v", err)
	}
	nBurnTwo.topology.Wire(topology.Environment{
		IA: nBurnTwo.ident.ia, Store: memory.New(), Bus: nBurnTwo.bus,
	})
	if err := nBurnTwo.topology.Seed(ctx); err == nil {
		t.Fatal("Seed succeeded with only 2 free ports after 1 LAN port was burned")
	}
	// With 3 free link ports, 1 burned + 2 domain seeds succeeds cleanly.
	nBurnThree := makeJoiner(t.TempDir(), 200*time.Millisecond)
	nBurnThree.sockets = limitPorts(
		measured.LinkPortBase+304, measured.LinkPortBase+305, measured.LinkPortBase+306)
	if err := nBurnThree.prepareTopology(ctx, true); err != nil {
		t.Fatalf("prepareTopology with 3 free ports: %v", err)
	}
	nBurnThree.topology.Wire(topology.Environment{
		IA: nBurnThree.ident.ia, Store: memory.New(), Bus: nBurnThree.bus,
	})
	if err := nBurnThree.topology.Seed(ctx); err != nil {
		t.Fatalf("Seed with 3 free ports after 1 LAN burn: %v", err)
	}

	// 3a. On a restart (created == false) whose links.db exists on disk with
	// zero stored entries (for instance after a prior boot crashed between
	// openState and Seed), autoFillEmptyLinks discovers neighbors after
	// openState so Seed can proceed.
	emptyLinksDir := t.TempDir()
	if err := trust.PersistIA(emptyLinksDir, n2.ident.ia); err != nil {
		t.Fatal(err)
	}
	emptyDB, err := linkbbolt.New(filepath.Join(emptyLinksDir, "links.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = emptyDB.Close()
	gEmpty, _ := supervise.New(ctx)
	defer func() { _ = gEmpty.Stop() }()
	nEmptyRestart := makeJoiner(emptyLinksDir, 30*time.Millisecond)
	nEmptyRestart.group = gEmpty
	if err := nEmptyRestart.prepareTopology(ctx, false); err != nil {
		t.Fatalf("empty-links restart prepareTopology: %v", err)
	}
	if err := nEmptyRestart.openState(ctx); err != nil {
		t.Fatalf("empty-links restart openState: %v", err)
	}
	if err := nEmptyRestart.autoFillEmptyLinks(ctx); err != nil {
		t.Fatalf("empty-links restart autoFillEmptyLinks: %v", err)
	}
	if len(nEmptyRestart.cfg.Neighbors) == 0 {
		t.Fatal("empty-links restart left Neighbors empty")
	}

	// 3b. On a normal restart (created == false) where links.db already holds
	// stored entries, Neighbors remains empty and no DNS lookup runs.
	restartDir := t.TempDir()
	if err := trust.PersistIA(restartDir, n2.ident.ia); err != nil {
		t.Fatal(err)
	}
	seededDB, err := linkbbolt.New(filepath.Join(restartDir, "links.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := seededDB.Insert(ctx, &links.Link{
		NeighborIA: domainIA,
		Local:      netip.MustParseAddrPort("127.0.0.141:31001"),
		Remote:     netip.MustParseAddrPort("127.0.0.144:31002"),
		State:      links.StateEstablished,
	}); err != nil {
		t.Fatal(err)
	}
	_ = seededDB.Close()
	beforeDNS := dnsLookups.Load()
	gSeeded, _ := supervise.New(ctx)
	defer func() { _ = gSeeded.Stop() }()
	nRestart := makeJoiner(restartDir, 30*time.Millisecond)
	nRestart.group = gSeeded
	if err := nRestart.prepareTopology(ctx, false); err != nil {
		t.Fatalf("restart prepareTopology: %v", err)
	}
	if err := nRestart.openState(ctx); err != nil {
		t.Fatalf("restart openState: %v", err)
	}
	if err := nRestart.autoFillEmptyLinks(ctx); err != nil {
		t.Fatalf("restart autoFillEmptyLinks: %v", err)
	}
	if len(nRestart.cfg.Neighbors) != 0 {
		t.Errorf("restart auto-filled Neighbors = %v, want empty", nRestart.cfg.Neighbors)
	}
	if dnsLookups.Load() != beforeDNS {
		t.Errorf("restart performed %d unexpected DNS lookups", dnsLookups.Load()-beforeDNS)
	}

	// 4. Context cancellation during DNS lookup propagates ctx.Err() instead
	// of masking it as a missing-neighbor configuration error.
	cancelCtx, cancel := context.WithCancel(ctx)
	cancelSockets := underlay.Sockets{
		BroadcastAddrs: func() ([]netip.Addr, error) { return nil, nil },
		LookupNetIP: func(context.Context, string, string) ([]netip.Addr, error) {
			cancel()
			return nil, context.Canceled
		},
	}
	nCancel := makeJoiner(t.TempDir(), 20*time.Millisecond)
	nCancel.sockets = cancelSockets
	if err := nCancel.prepareTopology(cancelCtx, true); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled prepareTopology err = %v, want context.Canceled", err)
	}
	cancelCtx2, cancel2 := context.WithCancel(ctx)
	cancelSockets2 := underlay.Sockets{
		BroadcastAddrs: func() ([]netip.Addr, error) { return nil, nil },
		LookupNetIP: func(context.Context, string, string) ([]netip.Addr, error) {
			cancel2()
			return nil, context.Canceled
		},
	}
	if _, err := discoverBootstrapNeighbors(
		cancelCtx2, cancelSockets2, clientHost, "core.example.org", 20*time.Millisecond,
	); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled discoverBootstrapNeighbors err = %v, want context.Canceled", err)
	}
}
