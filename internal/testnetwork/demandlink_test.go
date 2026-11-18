package testnetwork

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/slayers"

	"github.com/fancl20/cion/internal/testnetwork/fabric"
	"github.com/fancl20/cion/pkg/core/liveness"
	"github.com/fancl20/cion/pkg/core/webpki/webpkitest"
)

// The demand-mode lab's two nodes, demandA the founding core and the flow's
// sender, and the interface both pin on their link.
var (
	demandA = addr.MustIAFrom(20, 0xff00000000e1)
	demandB = addr.MustIAFrom(20, 0xff00000000e2)
)

const demandIfID = 9

// The demand-mode lab's bounds and flow.
const (
	// demandSwitch bounds each switch of the Demand bit: the detection time,
	// or an interval without an echo, read at the next interval.
	demandSwitch = idleDown
	// demandWatch is how long the lab watches the link in each mode.
	demandWatch = 5 * time.Second
	// demandRate is the flow's rate: past the brake's floor, so the link
	// carries an echo about every grant of 100ms.
	demandRate = 512_000
)

// bfdMessage reports whether a UDP payload is a SCION packet that carries a
// BFD control message: its common header names BFD as the next header.
func bfdMessage(payload []byte) bool {
	return len(payload) > 4 && slayers.L4ProtocolType(payload[4]) == slayers.L4BFD
}

// pollWhileUp polls the condition each 100ms of virtual time until it holds,
// failing the test once the budget passes first or the link goes down.
func pollWhileUp(t *testing.T, up func() bool, budget time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(budget)
	for {
		if !up() {
			t.Fatalf("the link went down waiting for %s", what)
		}
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(100 * time.Millisecond)
		synctest.Wait()
	}
}

// watchUp watches the link for the span, each 100ms of virtual time,
// failing the test once it goes down.
func watchUp(t *testing.T, up func() bool, span time.Duration, while string) {
	t.Helper()
	for end := time.Now().Add(span); time.Now().Before(end); {
		time.Sleep(100 * time.Millisecond)
		synctest.Wait()
		if !up() {
			t.Fatalf("the link went down while %s", while)
		}
	}
}

// TestBFDLoadedLinkInDemandMode checks the switch to demand mode end to end.
// A flow from A to B echoes the link, and the fabric drops A's control
// messages to B, as a load past A's line drops them while the echoes cross:
// B's session sets the Demand bit within a detection time, and the link
// stays up at both ends. Once A's control messages cross again, B's Poll
// sequence ends at A's Final, and A sends none from then on: the echoes
// alone keep the link up. Once the flow stops, B's session clears the bit
// within an interval, and A sends a control message at every interval again.
func TestBFDLoadedLinkInDemandMode(t *testing.T) {
	InBubble(t, func(t *testing.T, f *fabric.Fabric, wpki *webpkitest.CA) {
		nodes := bootFabricTopology(t, f, wpki, staticTopology{
			core:  demandA,
			nodes: []addr.IA{demandA, demandB},
			links: [][2]addr.IA{{demandA, demandB}},
			pins:  map[[2]addr.IA]uint16{{demandA, demandB}: demandIfID, {demandB, demandA}: demandIfID},
		})
		a, b := nodes[demandA], nodes[demandB]
		ctx := t.Context()
		up := func() bool {
			return a.App().Monitor().Up(demandIfID) && b.App().Monitor().Up(demandIfID)
		}
		PollVirtual(t, idleBudget, "the link to stand", func() bool {
			return establishedOf(ctx, a, demandB) && establishedOf(ctx, b, demandA) && up()
		})
		sessionA := a.App().Monitor().Session(entryOf(ctx, a, demandB))
		sessionB := b.App().Monitor().Session(entryOf(ctx, b, demandA))
		flow := StartFlow(t, a, b, flowLabPort, demandRate, flowLabSize)
		PollVirtual(t, idleBudget, "the flow to deliver", func() bool { return flow.Window().Received() > 0 })

		lift := f.DropWhere(a.Host(), b.Host(), bfdMessage)
		pollWhileUp(t, up, demandSwitch, "B's session to set the Demand bit", sessionB.Demand)
		lift()
		watchUp(t, up, 2*liveness.BFDTransmissionInterval, "B's Poll sequence ended")
		sent := sessionA.Transmitted()
		watchUp(t, up, demandWatch, "the echoes alone held it")
		if got := sessionA.Transmitted() - sent; got != 0 || !sessionB.Demand() {
			t.Fatalf("A sent %d control messages in %v, B's Demand bit %v; want none, the bit set",
				got, demandWatch, sessionB.Demand())
		}

		flow.Stop()
		pollWhileUp(t, up, demandSwitch, "B's session to clear the Demand bit", func() bool { return !sessionB.Demand() })
		sent = sessionA.Transmitted()
		watchUp(t, up, demandWatch, "A's control messages resumed")
		if least := uint64(demandWatch/liveness.BFDTransmissionInterval) - 1; sessionA.Transmitted()-sent < least {
			t.Errorf("A sent %d control messages in %v once the flow stopped, want at least %d",
				sessionA.Transmitted()-sent, demandWatch, least)
		}
	})
}
