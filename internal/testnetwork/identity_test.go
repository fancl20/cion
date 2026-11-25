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
	"github.com/fancl20/cion/pkg/libs/ping"
	"github.com/fancl20/cion/pkg/modules/links/impl/memory"
	"github.com/fancl20/cion/pkg/modules/topology/impl/measured"
)

func pingBetween(t *testing.T, src, dst *Node) *ping.Report {
	t.Helper()
	conn, err := src.App().Conn(0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	report, err := ping.Run(t.Context(), ping.Config{
		Conn:     conn,
		Paths:    src.App().Provider(),
		Dst:      dst.App().IA(),
		DstHost:  dst.Host(),
		Count:    3,
		Interval: 50 * time.Millisecond,
		Wait:     2 * time.Second,
	})
	if err != nil {
		t.Fatalf("ping %s -> %s: %v", src.App().IA(), dst.App().IA(), err)
	}
	if report.Received != 3 {
		t.Fatalf("ping %s -> %s received %d/%d, want 3/3",
			src.App().IA(), dst.App().IA(), report.Received, report.Sent)
	}
	return report
}

// TestDeferredIAPersistenceSurvivesSpoofedISD proves that an unauthenticated
// first-contact rendezvous reply claiming a spoofed ISD cannot permanently lock
// a new local node's state directory: while no WebPKI-verified TRC for that ISD
// is pinned, IAFile remains unwritten, and restarting the same state directory
// against the real network clears the uncommitted candidate link, adopts the
// real ISD, pins the TRC, persists IAFile, and enrolls.
func TestDeferredIAPersistenceSurvivesSpoofedISD(t *testing.T) {
	t.Parallel()
	InBubble(t, func(t *testing.T, f *fabric.Fabric, wpki *webpkitest.CA) {
		founderHost := netip.MustParseAddr("127.0.1.1")
		rogueHost := netip.MustParseAddr("127.0.2.50")
		joinerHost := netip.MustParseAddr("127.0.3.1")

		founder := bootOnFabric(t, f, founderHost, func(cfg *services.NodeConfig) {
			cfg.Core = true
			cfg.CertFile = wpki.CertFile
			cfg.KeyFile = wpki.KeyFile
			cfg.RootCAs = wpki.Pool
			cfg.Applications = []string{}
		})

		spoofISD := addr.ISD(25)
		if founder.App().IA().ISD() == spoofISD {
			spoofISD = 26
		}
		rogueStack := f.Node(rogueHost)
		rogueRendezvous, err := measured.NewRendezvous(measured.RendezvousConfig{
			Bind:        netip.AddrPortFrom(rogueHost, measured.RendezvousPort).String(),
			IA:          addr.MustIAFrom(spoofISD, 0xfd0000000099),
			MinInterval: 10 * time.Millisecond,
			Store:       memory.New(),
			MaxPassive:  8,
			LinkHost:    rogueHost,
			Sockets:     rogueStack.Sockets(),
		})
		if err != nil {
			t.Fatal(err)
		}
		rogueCtx, rogueCancel := context.WithCancel(t.Context())
		rogueDone := make(chan struct{})
		go func() {
			defer close(rogueDone)
			rogueRendezvous.Run(rogueCtx)
		}()
		t.Cleanup(func() {
			rogueCancel()
			_ = rogueRendezvous.Close()
			<-rogueDone
		})

		stateDir := t.TempDir()
		boot1 := bootOnFabric(t, f, joinerHost, func(cfg *services.NodeConfig) {
			cfg.State = stateDir
			cfg.Neighbors = []string{rogueHost.String()}
			cfg.RootCAs = wpki.Pool
			cfg.Applications = []string{}
		})
		if boot1.App().IA().ISD() != spoofISD {
			t.Fatalf("boot1 provisional ISD = %d, want spoofed %d",
				boot1.App().IA().ISD(), spoofISD)
		}
		time.Sleep(500 * time.Millisecond)
		if persisted, err := trust.LoadIA(stateDir); err != nil || !persisted.IsZero() {
			t.Fatalf("spoofed boot persisted IAFile = %v (%v), want zero", persisted, err)
		}
		boot1.Stop(t)

		boot2 := bootOnFabric(t, f, joinerHost, func(cfg *services.NodeConfig) {
			cfg.State = stateDir
			cfg.Neighbors = []string{founderHost.String()}
			cfg.RootCAs = wpki.Pool
			cfg.Applications = []string{}
		})
		if boot2.App().IA().ISD() != founder.App().IA().ISD() {
			t.Fatalf("boot2 ISD = %d, want founder ISD %d",
				boot2.App().IA().ISD(), founder.App().IA().ISD())
		}
		PollVirtual(t, TestTimeout, "boot2 persists real IA and resolves founder path", func() bool {
			persisted, err := trust.LoadIA(stateDir)
			if err != nil || persisted != boot2.App().IA() {
				return false
			}
			_, err = boot2.App().Provider().Path(t.Context(), founder.App().IA())
			return err == nil
		})
		entries, err := boot2.App().Links().All(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range entries {
			if l.NeighborIA.ISD() == spoofISD {
				t.Errorf("boot2 retained stale uncommitted link to spoofed ISD: %+v", l)
			}
		}
		pingBetween(t, boot2, founder)
	})
}
