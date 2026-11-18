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
	"github.com/fancl20/cion/pkg/modules/pathdb"
)

// coreLineBudget bounds, in virtual time, each stage of the core line: a
// core's onboarding, the beacons and the core segments across the line, and
// the first routes across it.
const coreLineBudget = 10 * time.Minute

// TestCoresReachAcrossALineOfCores checks core beaconing across a line of
// cores on the fabric: the founder A, the core B onboarded through it, the
// core C onboarded through B, and D, a plain node under C, the fabric
// carrying nothing between A and C, nor between D and any core but C. Each
// end of the line holds a core segment of the other's that crosses B; the
// two reach each other, and the founder and D reach each other, every route
// across B.
func TestCoresReachAcrossALineOfCores(t *testing.T) {
	InBubble(t, func(t *testing.T, f *fabric.Fabric, wpki *webpkitest.CA) {
		ipA, ipB, ipC, ipD := HostSlot(t), HostSlot(t), HostSlot(t), HostSlot(t)
		for _, pair := range [][2]netip.Addr{{ipA, ipC}, {ipA, ipD}, {ipB, ipD}} {
			f.Cut(pair[0], pair[1])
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
		// Until B names C a core, B forwards C the founder's routes as it
		// forwards them to any non-core: the routes that count are those
		// originated once every core names C.
		PollVirtual(t, coreLineBudget, "C onboarded through B", func() bool {
			return names(a, c) && names(b, c) && names(c, c)
		})
		named := time.Now()
		d := BootInBubble(t, f, ipD, func(cfg *services.NodeConfig) {
			cfg.Neighbors = []string{c.Rendezvous()}
			cfg.RootCAs = wpki.Pool
		})

		ias := func(nodes ...*Node) []addr.IA {
			out := make([]addr.IA, len(nodes))
			for i, n := range nodes {
				out[i] = n.app.IA()
			}
			return out
		}
		PollVirtual(t, coreLineBudget, "C to hold A's core segment across B", func() bool {
			return holdsCoreSegment(t, c, ias(a, b, c), named)
		})
		PollVirtual(t, coreLineBudget, "A to hold C's core segment across B", func() bool {
			return holdsCoreSegment(t, a, ias(c, b, a), named)
		})
		// Each end composes its path to the other from its core segments,
		// beside the bootstrap route the other's beacons give it.
		composes := func(from, to *Node) bool {
			candidates, err := from.app.Provider().Enumerate(t.Context(), to.app.IA())
			return err == nil && slices.ContainsFunc(candidates, func(cand scion.Candidate) bool {
				return slices.ContainsFunc(cand.Crossed, func(l segment.LinkID) bool { return l.IA.Equal(b.app.IA()) })
			})
		}
		PollVirtual(t, coreLineBudget, "A to compose its path to C across B", func() bool { return composes(a, c) })
		PollVirtual(t, coreLineBudget, "C to compose its path to A across B", func() bool { return composes(c, a) })
		for _, p := range []struct {
			from, to *Node
			what     string
		}{
			{a, c, "the founder to reach C"},
			{c, a, "C to reach the founder"},
			{d, a, "D to reach the founder"},
			{a, d, "the founder to reach D"},
		} {
			PollVirtual(t, coreLineBudget, p.what, func() bool {
				return pingFrom(t.Context(), p.from, p.to.app.IA(), p.to.host)
			})
		}
	})
}

// holdsCoreSegment reports whether the node's path database holds a core
// segment whose AS entries name the ASes in order, originated after since.
func holdsCoreSegment(t *testing.T, n *Node, route []addr.IA, since time.Time) bool {
	t.Helper()
	segs, err := n.app.PathDB().Get(t.Context(), pathdb.Query{Type: pathdb.SegmentTypeCore})
	if err != nil {
		t.Fatal(err)
	}
	return slices.ContainsFunc(segs, func(seg *pathdb.Segment) bool {
		var hops []addr.IA
		for _, e := range seg.PCB.Entries {
			hops = append(hops, e.IA)
		}
		return slices.Equal(hops, route) && seg.PCB.Timestamp().After(since)
	})
}
