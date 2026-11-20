package testnetwork

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/scionproto/scion/pkg/addr"

	"github.com/fancl20/cion/internal/services"
	"github.com/fancl20/cion/internal/testnetwork/fabric"
	"github.com/fancl20/cion/pkg/core/trust"
	"github.com/fancl20/cion/pkg/core/webpki/webpkitest"
	"github.com/fancl20/cion/pkg/libs/scion"
	"github.com/fancl20/cion/pkg/libs/segment"
	"github.com/fancl20/cion/pkg/modules/links"
)

// coreRingDelay is the one-way delay between each pair of the core ring's
// cores: alike, so that the link between two cores beats the route across
// the third, and the topology links every pair.
const coreRingDelay = 10 * time.Millisecond

// TestCoresReachAroundACutCoreLink checks the fallback around a failed core
// link on the fabric: the founder A, the core B onboarded through it, and
// the core C onboarded through B, each pair of the three linked and active.
// Once the fabric cuts A and B apart, each holds a core segment of the
// other's that crosses C, originated since the cut, composes its path to
// the other across C, and reaches it.
func TestCoresReachAroundACutCoreLink(t *testing.T) {
	InBubble(t, func(t *testing.T, f *fabric.Fabric, wpki *webpkitest.CA) {
		ipA, ipB, ipC := HostSlot(t), HostSlot(t), HostSlot(t)
		for _, pair := range [][2]netip.Addr{{ipA, ipB}, {ipB, ipC}, {ipA, ipC}} {
			f.Delay(pair[0], pair[1], coreRingDelay)
		}
		a := BootInBubble(t, f, ipA, func(cfg *services.NodeConfig) {
			cfg.Core = true
			cfg.CertFile = wpki.CertFile
			cfg.KeyFile = wpki.KeyFile
			cfg.EnrollAuth = votingAuth
		})
		// names reports whether the node's newest pinned TRC names the core
		// and carries its root.
		names := func(n, core *Node) bool {
			trc, err := n.app.TrustDB().SignedTRC(t.Context(), trust.NewestTRCID(n.app.IA().ISD()))
			if err != nil {
				t.Fatal(err)
			}
			return trust.Onboarded(trc.TRC, core.app.IA())
		}
		b := BootInBubble(t, f, ipB, func(cfg *services.NodeConfig) {
			cfg.Core = true
			cfg.Neighbors = []string{a.Rendezvous()}
			cfg.RootCAs = wpki.Pool
		})
		PollVirtual(t, coreLineBudget, "B onboarded", func() bool { return names(b, b) })
		c := BootInBubble(t, f, ipC, func(cfg *services.NodeConfig) {
			cfg.Core = true
			cfg.Neighbors = []string{b.Rendezvous()}
			cfg.RootCAs = wpki.Pool
		})
		PollVirtual(t, coreLineBudget, "C onboarded through B", func() bool {
			return names(a, c) && names(b, c) && names(c, c)
		})
		PollVirtual(t, coreLineBudget, "the cores to link pairwise and actively", func() bool {
			return activeLink(t, a, b) && activeLink(t, b, c) && activeLink(t, a, c)
		})

		f.Cut(ipA, ipB)
		cut := time.Now()
		ias := func(nodes ...*Node) []addr.IA {
			out := make([]addr.IA, len(nodes))
			for i, n := range nodes {
				out[i] = n.app.IA()
			}
			return out
		}
		PollVirtual(t, coreLineBudget, "B to hold A's core segment across C", func() bool {
			return holdsCoreSegment(t, b, ias(a, c, b), cut)
		})
		PollVirtual(t, coreLineBudget, "A to hold B's core segment across C", func() bool {
			return holdsCoreSegment(t, a, ias(b, c, a), cut)
		})
		composes := func(from, to *Node) bool {
			candidates, err := from.app.Provider().Enumerate(t.Context(), to.app.IA())
			return err == nil && slices.ContainsFunc(candidates, func(cand scion.Candidate) bool {
				return slices.ContainsFunc(cand.Crossed, func(l segment.LinkID) bool { return l.IA.Equal(c.app.IA()) })
			})
		}
		PollVirtual(t, coreLineBudget, "A to compose its path to B across C", func() bool { return composes(a, b) })
		PollVirtual(t, coreLineBudget, "B to compose its path to A across C", func() bool { return composes(b, a) })
		for _, p := range []struct {
			from, to *Node
			what     string
		}{
			{a, b, "the founder to reach B around the cut"},
			{b, a, "B to reach the founder around the cut"},
		} {
			PollVirtual(t, coreLineBudget, p.what, func() bool {
				return pingFrom(t.Context(), p.from, p.to.app.IA(), p.to.host)
			})
		}
	})
}

// activeLink reports whether each of the two nodes holds its link to the
// other established and active.
func activeLink(t *testing.T, x, y *Node) bool {
	t.Helper()
	holds := func(n, peer *Node) bool {
		entries, err := n.app.Links().All(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(entries, func(l *links.Link) bool {
			return l.NeighborIA.Equal(peer.app.IA()) && l.State == links.StateEstablished && l.Active()
		})
	}
	return holds(x, y) && holds(y, x)
}
