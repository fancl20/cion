package testnetwork

import (
	"context"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/scionproto/scion/pkg/addr"

	"github.com/fancl20/cion/internal/services"
	"github.com/fancl20/cion/internal/testnetwork/fabric"
	"github.com/fancl20/cion/pkg/core/liveness"
	"github.com/fancl20/cion/pkg/core/trust"
	"github.com/fancl20/cion/pkg/core/webpki/webpkitest"
	"github.com/fancl20/cion/pkg/modules/enrollauth"
	"github.com/fancl20/cion/pkg/modules/links"
	"github.com/fancl20/cion/pkg/modules/topology/impl/measured"
)

// candidateRetired is the sweep's reason for retiring an unconfirmed
// candidate.
const candidateRetired = "candidate window elapsed without a confirmed link"

// candidateVerdictFall is how long a link's verdict can stand after its far
// end stops: the detection time, and the tick that finds it passed.
var candidateVerdictFall = (liveness.BFDDetectMultiplier + 1) * liveness.BFDTransmissionInterval

// candidateRetirementBound is how long after a joiner stops its candidate
// stands at the core at most: the time its link's verdict takes to fall, a
// selection window with its jitter for the sweep to run past it, and ten
// seconds' margin.
var candidateRetirementBound = candidateVerdictFall +
	measured.SelectionInterval + measured.SelectionJitter + 10*time.Second

// candidateRedialBound is how long after a joiner starts again on a stored
// candidate its link no longer reaches it dials the core again at most: the
// time its link's verdict takes to fall, a candidate window of its standing
// down, and thirty seconds for the dial loop's passes and the dial.
var candidateRedialBound = candidateVerdictFall + measured.CandidateWindow + 30*time.Second

// withheld is the labs' stand-in for an operator's verdict not yet given:
// every enrollment pends until open closes, and is admitted after.
type withheld struct{ open chan struct{} }

var _ enrollauth.AdmissionAuthorizer = withheld{}

func (w withheld) Authorize(
	_ context.Context, f enrollauth.AdmissionFacts,
) enrollauth.AdmissionAnswer {

	if f.Boundary != enrollauth.BoundaryEnrollment {
		return enrollauth.AdmissionAnswer{Admission: enrollauth.AdmissionDeny}
	}
	select {
	case <-w.open:
		return enrollauth.AdmissionAnswer{Admission: enrollauth.AdmissionAllow}
	default:
		return enrollauth.AdmissionAnswer{Admission: enrollauth.AdmissionPending}
	}
}

// pendingJoin boots the join the candidate labs hold: a joiner behind a NAT
// that admits an outside packet only from an endpoint its inside socket sent
// to — the joiner's rendezvous socket, which only ever answers, reaches by
// no probe — dialing the core's own rendezvous address, with the core's
// enrollment withheld until the verdict opens. It returns the core, the
// joiner, and the NAT.
func pendingJoin(
	t *testing.T, f *fabric.Fabric, wpki *webpkitest.CA, verdict withheld,
) (a, j *Node, nat *fabric.NAT) {

	t.Helper()
	ipA, gw, ipJ := HostSlot(t), HostSlot(t), HostSlot(t)
	nat = f.NAT(fabric.PortRestricted, gw, ipJ)
	a = BootInBubble(t, f, ipA, func(cfg *services.NodeConfig) {
		cfg.Core = true
		cfg.CertFile, cfg.KeyFile = wpki.CertFile, wpki.KeyFile
		cfg.Admission = verdict
	})
	j = BootInBubble(t, f, ipJ, func(cfg *services.NodeConfig) {
		rendezvous := netip.AddrPortFrom(ipA, measured.RendezvousPort).String()
		cfg.Neighbors = []string{rendezvous}
		cfg.RootCAs = wpki.Pool
	})
	return a, j, nat
}

// linkUp reports the node's verdict on its link to the peer, false with none.
func linkUp(n *Node, peer addr.IA) bool {
	state := n.App().Bus().Links().Latest()
	for ifID, neighbor := range state.Table() {
		if neighbor.Equal(peer) {
			return state.Up(ifID)
		}
	}
	return false
}

// confirmed reports whether both ends hold the link between them
// established.
func confirmed(ctx context.Context, a, b *Node) bool {
	ea, eb := entryOf(ctx, a, b.app.IA()), entryOf(ctx, b, a.app.IA())
	return ea != nil && ea.State == links.StateEstablished &&
		eb != nil && eb.State == links.StateEstablished
}

// TestNATJoinerKeepsItsCandidateWhileEnrollmentPends checks a joiner behind
// a NAT whose enrollment the operator has not decided: its rendezvous port
// answers no probe, so the candidate window alone retires its candidate at
// the core and strands the joiner. The core's sweep reads the joiner's link
// instead, and the candidate stands while the joiner speaks on it, its
// link's verdict up; once the enrollment is admitted the chain lands and the
// link confirms, with no restart. The lab runs in virtual time: the windows
// pass at no wall-clock cost.
func TestNATJoinerKeepsItsCandidateWhileEnrollmentPends(t *testing.T) {
	InBubble(t, func(t *testing.T, f *fabric.Fabric, wpki *webpkitest.CA) {
		verdict := withheld{open: make(chan struct{})}
		a, j, _ := pendingJoin(t, f, wpki, verdict)
		ctx := t.Context()
		iaA, iaJ := a.app.IA(), j.app.IA()
		PollVirtual(t, natBudget, "the joiner's link to stand", func() bool {
			return linkUp(j, iaA) && entryOf(ctx, a, iaJ) != nil
		})
		core, joiner := entryOf(ctx, a, iaJ), entryOf(ctx, j, iaA)
		if core.State != links.StateCandidate ||
			joiner.State != links.StateCandidate {
			t.Fatalf("the core holds the joiner %v and the joiner the core %v, "+
				"want both candidates", core.State, joiner.State)
		}

		// Three candidate windows pass with the enrollment undecided.
		time.Sleep(3 * measured.CandidateWindow)
		synctest.Wait()
		standing := entryOf(ctx, a, iaJ)
		if standing == nil || !standing.Live() {
			t.Fatalf("the core holds no live entry for the joiner three windows on: %v",
				standing)
		}
		if standing.IfID != core.IfID || standing.State != links.StateCandidate {
			t.Errorf("the core's entry = interface %d %v, "+
				"want the candidate on interface %d",
				standing.IfID, standing.State, core.IfID)
		}
		if !linkUp(j, iaA) {
			t.Error("the joiner's link fell while the joiner spoke on it")
		}
		if holdsChain(ctx, j) {
			t.Error("the joiner holds a chain the withheld enrollment never issued")
		}
		if journaled(a, measured.LinkRetired, iaJ, candidateRetired) {
			t.Error("the core retired the candidate whose link was speaking")
		}

		// The operator admits the enrollment: the chain lands, the link
		// confirms, and no restart was needed.
		close(verdict.open)
		PollVirtual(t, natBudget, "the joiner's chain", func() bool {
			return holdsChain(ctx, j)
		})
		PollVirtual(t, natBudget, "the link to confirm", func() bool {
			return confirmed(ctx, a, j)
		})
	})
}

// TestNATJoinerSilenceBoundsItsCandidate checks the bound the grace keeps: a
// joiner behind a NAT that outlives its candidate window on its link, its
// enrollment still undecided, and then stops, has its candidate stand at the
// core only until the sweep after its link's verdict falls, which retires
// it, the reason recorded. The lab runs in virtual time.
func TestNATJoinerSilenceBoundsItsCandidate(t *testing.T) {
	InBubble(t, func(t *testing.T, f *fabric.Fabric, wpki *webpkitest.CA) {
		verdict := withheld{open: make(chan struct{})}
		a, j, _ := pendingJoin(t, f, wpki, verdict)
		ctx := t.Context()
		iaA, iaJ := a.app.IA(), j.app.IA()
		PollVirtual(t, natBudget, "the joiner's link to stand", func() bool {
			return linkUp(j, iaA) && entryOf(ctx, a, iaJ) != nil
		})

		// The candidate outlives its window with the joiner speaking.
		time.Sleep(measured.CandidateWindow + 10*time.Second)
		synctest.Wait()
		if e := entryOf(ctx, a, iaJ); e == nil || !e.Live() {
			t.Fatalf("the core holds no live entry for the speaking joiner "+
				"past the window: %v", e)
		}

		// The joiner stops: the sweep after its link's verdict falls retires
		// the candidate.
		j.Stop(t)
		stopped := time.Now()
		PollVirtual(t, candidateRetirementBound+virtualPollInterval,
			"the silent joiner's candidate to retire", func() bool {
				e := entryOf(ctx, a, iaJ)
				return e != nil && !e.Live()
			})
		if took := time.Since(stopped); took > candidateRetirementBound {
			t.Errorf("the candidate was retired %v after the joiner stopped, "+
				"want within %v", took.Round(time.Second), candidateRetirementBound)
		}
		if !journaled(a, measured.LinkRetired, iaJ, candidateRetired) {
			t.Error("the core's journal names no retirement of " +
				"the silent joiner's candidate")
		}
	})
}

// TestNATJoinerRedialsItsSilentCandidate checks the joiner's recovery from a
// candidate its peer retired: the joiner behind a NAT stops with its
// enrollment undecided, the core retires its side, and the joiner starts
// again on its stored table, no neighbor argument and nothing cleared. Its
// stored candidate names a mapping that died, so its link hears nothing:
// its verdict falls within the detection time and a tick, and a candidate
// window of its standing down later the joiner dials the core again, on its
// stored interface and from a fresh link address. Once the enrollment is
// admitted the chain lands and the link confirms. The lab runs in virtual
// time.
func TestNATJoinerRedialsItsSilentCandidate(t *testing.T) {
	InBubble(t, func(t *testing.T, f *fabric.Fabric, wpki *webpkitest.CA) {
		verdict := withheld{open: make(chan struct{})}
		a, j, nat := pendingJoin(t, f, wpki, verdict)
		jHost, jState, iaJ := j.host, j.stateDir, j.app.IA()
		ctx := t.Context()
		iaA := a.app.IA()
		PollVirtual(t, natBudget, "the joiner's link to stand", func() bool {
			return linkUp(j, iaA) && entryOf(ctx, a, iaJ) != nil
		})
		stale, coreStale := entryOf(ctx, j, iaA), entryOf(ctx, a, iaJ)
		// A joiner persists its name once it pinned the core's TRC: a restart
		// before that is a first start under a new one.
		PollVirtual(t, natBudget, "the joiner to persist its name", func() bool {
			ia, err := trust.LoadIA(jState)
			return err == nil && !ia.IsZero()
		})

		// The joiner stops: the core retires its candidate, and the mapping
		// its link spoke through expires.
		j.Stop(t)
		PollVirtual(t, 3*time.Minute, "the core to retire the joiner's candidate",
			func() bool {
				e := entryOf(ctx, a, iaJ)
				return e != nil && !e.Live()
			})
		PollVirtual(t, natBudget, "the NAT's mapping to expire", func() bool {
			return len(nat.Mappings()) == 0
		})

		// The joiner starts again on its stored table, as it stands.
		restarted := time.Now()
		j2 := BootInBubble(t, f, jHost, func(cfg *services.NodeConfig) {
			cfg.State = jState
			cfg.RootCAs = wpki.Pool
		})
		PollVirtual(t, candidateRedialBound+virtualPollInterval,
			"the joiner to dial the core again", func() bool {
				e := entryOf(ctx, a, iaJ)
				return e != nil && e.Live() && e.IfID != coreStale.IfID && linkUp(j2, iaA)
			})
		if took := time.Since(restarted); took > candidateRedialBound {
			t.Errorf("the joiner dialed the core again %v after its start, "+
				"want within %v", took.Round(time.Second), candidateRedialBound)
		}
		fresh := entryOf(ctx, j2, iaA)
		if fresh.IfID != stale.IfID || fresh.Local == stale.Local ||
			fresh.Remote == stale.Remote {
			t.Errorf("the joiner's entry = interface %d %v -> %v, "+
				"want the stored interface %d on a fresh %v, beyond %v",
				fresh.IfID, fresh.Local, fresh.Remote,
				stale.IfID, stale.Local, stale.Remote)
		}
		if holdsChain(ctx, j2) {
			t.Error("the joiner holds a chain the withheld " +
				"enrollment never issued")
		}

		// The operator admits the enrollment: the chain lands, the link
		// confirms, and the table was never cleared.
		close(verdict.open)
		PollVirtual(t, natBudget, "the joiner's chain", func() bool {
			return holdsChain(ctx, j2)
		})
		PollVirtual(t, natBudget, "the link to confirm", func() bool {
			return confirmed(ctx, a, j2)
		})
	})
}
