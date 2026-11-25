package testnetwork

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/scionproto/scion/pkg/addr"

	"github.com/fancl20/cion/internal/services"
	"github.com/fancl20/cion/internal/testnetwork/fabric"
	"github.com/fancl20/cion/pkg/core/trust"
	"github.com/fancl20/cion/pkg/core/webpki/webpkitest"
	"github.com/fancl20/cion/pkg/modules/links/impl/memory"
	"github.com/fancl20/cion/pkg/modules/topology/impl/measured"
)

// TestJoinByDomainFallback proves zero-neighbor bootstrap across an L3 boundary
// where local-network broadcast cannot reach the founder: a local node with no
// --topology.neighbor auto-fills its bootstrap neighbor from --trust.domain,
// completes its ISD-AS, pins the TRC, persists IAFile, enrolls, and carries
// traffic; restarting on the same state directory keeps its identity and stored
// links without re-resolving or re-seeding --trust.domain.
func TestJoinByDomainFallback(t *testing.T) {
	t.Parallel()
	InBubble(t, func(t *testing.T, f *fabric.Fabric, wpki *webpkitest.CA) {
		founderHost := netip.MustParseAddr("127.0.1.1")
		joinerHost := netip.MustParseAddr("127.0.2.1") // distinct /24: broadcast does not cross

		founder := bootOnFabric(t, f, founderHost, func(cfg *services.NodeConfig) {
			cfg.Core = true
			cfg.CertFile = wpki.CertFile
			cfg.KeyFile = wpki.KeyFile
			cfg.RootCAs = wpki.Pool
			cfg.Applications = []string{}
		})
		joiner := bootOnFabric(t, f, joinerHost, func(cfg *services.NodeConfig) {
			cfg.RootCAs = wpki.Pool
			cfg.Applications = []string{}
		})

		if joiner.App().IA().ISD() != founder.App().IA().ISD() {
			t.Fatalf("joiner ISD = %d, want founder ISD %d",
				joiner.App().IA().ISD(), founder.App().IA().ISD())
		}
		PollVirtual(t, TestTimeout, "joiner persists IA after TRC pin and resolves path to founder", func() bool {
			persisted, err := trust.LoadIA(joiner.StateDir())
			if err != nil || persisted != joiner.App().IA() {
				return false
			}
			_, err = joiner.App().Provider().Path(t.Context(), founder.App().IA())
			return err == nil
		})
		pingBetween(t, joiner, founder)

		savedIA := joiner.App().IA()
		stateDir := joiner.StateDir()
		joiner.Stop(t)

		restartStack := f.Node(joinerHost)
		restartSockets := restartStack.Sockets()
		restartSockets.LookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.9.9")}, nil
		}
		restarted := bootOn(t, restartSockets, func(cfg *services.NodeConfig) {
			cfg.State = stateDir
			cfg.Internal = netip.AddrPortFrom(joinerHost, restartStack.DrawPort()).String()
			cfg.Control = netip.AddrPortFrom(joinerHost, restartStack.DrawPort()).String()
			cfg.RootCAs = wpki.Pool
			cfg.Applications = []string{}
		})
		if restarted.App().IA() != savedIA {
			t.Fatalf("restarted IA = %v, want %v", restarted.App().IA(), savedIA)
		}
		PollVirtual(t, TestTimeout, "restarted joiner path to founder", func() bool {
			_, err := restarted.App().Provider().Path(t.Context(), founder.App().IA())
			return err == nil
		})
		pingBetween(t, restarted, founder)
	})
}

// TestJoinByLANBroadcastBehindNAT proves zero-neighbor local-network broadcast
// auto-fill behind a NAT when direct underlay traffic to the --trust.domain
// host is blackholed (simulating broken NAT hairpinning): a new local node
// ignores both a foreign network's core and an unenrolled acceptor on the same
// LAN, bootstraps via an enrolled sibling on the LAN, pins the TRC and enrolls
// with the founder over the multi-hop SCION path, and pings both the sibling
// and the founder.
func TestJoinByLANBroadcastBehindNAT(t *testing.T) {
	t.Parallel()
	InBubble(t, func(t *testing.T, f *fabric.Fabric, wpki *webpkitest.CA) {
		founderHost := netip.MustParseAddr("127.0.1.1")
		natGateway := netip.MustParseAddr("127.0.1.10")
		siblingHost := netip.MustParseAddr("127.0.1.11")
		foreignHost := netip.MustParseAddr("127.0.1.12")
		unenrolledHost := netip.MustParseAddr("127.0.1.13")
		joinerHost := netip.MustParseAddr("127.0.1.14")

		f.NAT(fabric.PortRestricted, natGateway, siblingHost, foreignHost, unenrolledHost, joinerHost)

		founder := bootOnFabric(t, f, founderHost, func(cfg *services.NodeConfig) {
			cfg.Core = true
			cfg.CertFile = wpki.CertFile
			cfg.KeyFile = wpki.KeyFile
			cfg.RootCAs = wpki.Pool
			cfg.Applications = []string{}
		})

		sibling := bootOnFabric(t, f, siblingHost, func(cfg *services.NodeConfig) {
			cfg.RootCAs = wpki.Pool
			cfg.Applications = []string{}
		})
		PollVirtual(t, TestTimeout, "sibling enrolled and path to founder ready", func() bool {
			persisted, err := trust.LoadIA(sibling.StateDir())
			if err != nil || persisted != sibling.App().IA() {
				return false
			}
			_, err = sibling.App().Provider().Path(t.Context(), founder.App().IA())
			return err == nil
		})

		foreignISD := addr.ISD(21)
		if founder.App().IA().ISD() == foreignISD {
			foreignISD = 22
		}
		foreignStack := f.Node(foreignHost)
		foreignRendezvous, err := measured.NewRendezvous(measured.RendezvousConfig{
			Bind:        netip.AddrPortFrom(foreignHost, measured.RendezvousPort).String(),
			IA:          addr.MustIAFrom(foreignISD, 0xfd0000000081),
			MinInterval: 10 * time.Millisecond,
			Store:       memory.New(),
			MaxPassive:  8,
			LinkHost:    foreignHost,
			Sockets:     foreignStack.Sockets(),
			DomainTag:   measured.DomainTagOf("foreign.example.test"),
			Enrolled:    func() bool { return true },
		})
		if err != nil {
			t.Fatal(err)
		}
		auxCtx, auxCancel := context.WithCancel(t.Context())
		var auxDone [2]chan struct{}
		auxDone[0] = make(chan struct{})
		go func() {
			defer close(auxDone[0])
			foreignRendezvous.Run(auxCtx)
		}()

		unenrolledStack := f.Node(unenrolledHost)
		unenrolledRendezvous, err := measured.NewRendezvous(measured.RendezvousConfig{
			Bind:        netip.AddrPortFrom(unenrolledHost, measured.RendezvousPort).String(),
			IA:          addr.MustIAFrom(foreignISD, 0xfd0000000082),
			MinInterval: 10 * time.Millisecond,
			Store:       memory.New(),
			MaxPassive:  8,
			LinkHost:    unenrolledHost,
			Sockets:     unenrolledStack.Sockets(),
			DomainTag:   measured.DomainTagOf(webpkitest.Domain),
			Enrolled:    func() bool { return false },
		})
		if err != nil {
			t.Fatal(err)
		}
		auxDone[1] = make(chan struct{})
		go func() {
			defer close(auxDone[1])
			unenrolledRendezvous.Run(auxCtx)
		}()
		t.Cleanup(func() {
			auxCancel()
			_ = foreignRendezvous.Close()
			_ = unenrolledRendezvous.Close()
			<-auxDone[0]
			<-auxDone[1]
		})

		// Blackhole direct underlay packets between joinerHost and founderHost
		// before NAT translation, simulating broken NAT hairpinning while
		// keeping siblingHost<->founderHost and joinerHost<->siblingHost intact.
		f.Blackhole(joinerHost, founderHost)

		joiner := bootOnFabric(t, f, joinerHost, func(cfg *services.NodeConfig) {
			cfg.RootCAs = wpki.Pool
			cfg.Applications = []string{}
		})
		if joiner.App().IA().ISD() != founder.App().IA().ISD() {
			t.Fatalf("LAN joiner ISD = %d, want founder ISD %d",
				joiner.App().IA().ISD(), founder.App().IA().ISD())
		}

		PollVirtual(t, PathTimeout, "LAN joiner enrolled via sibling and resolves paths", func() bool {
			persisted, err := trust.LoadIA(joiner.StateDir())
			if err != nil || persisted != joiner.App().IA() {
				return false
			}
			if _, err := joiner.App().Provider().Path(t.Context(), founder.App().IA()); err != nil {
				return false
			}
			_, err = joiner.App().Provider().Path(t.Context(), sibling.App().IA())
			return err == nil
		})
		pingBetween(t, joiner, sibling)
		pingBetween(t, joiner, founder)
	})
}
