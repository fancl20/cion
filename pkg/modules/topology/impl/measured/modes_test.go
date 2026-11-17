package measured

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/scionproto/scion/pkg/addr"

	"github.com/fancl20/cion/pkg/libs/bus"
	"github.com/fancl20/cion/pkg/libs/evidence"
	"github.com/fancl20/cion/pkg/libs/segment"
	"github.com/fancl20/cion/pkg/modules/links"
)

// changesOf returns the changes the loop recorded of the subject, by the
// change's name.
func (f *selFixture) changesOf(subject addr.IA) []string {
	f.t.Helper()
	all, _ := f.sel.cfg.Changes.Since(0)
	var out []string
	for _, c := range all {
		if r, ok := c.(evidence.Record); ok && r.Subject == subject.String() {
			out = append(out, r.Change)
		}
	}
	return out
}

// entryOfPeer returns the peer's live entry.
func (f *selFixture) entryOfPeer(t *testing.T, ia addr.IA) *links.Link {
	t.Helper()
	l, err := f.store.ByNeighbor(t.Context(), ia)
	if err != nil || l == nil {
		t.Fatalf("no live entry for %s: %v", ia, err)
	}
	return l
}

// pairsLead is the windows a proposed link's pairs take to weigh it: the
// proposal's next window, whose pairs bound no upper side yet, and the one
// after, whose verdict starts its hold.
const pairsLead = 2

// TestSelectionPromotesWhatItsPairsProve checks a priced promotion's
// proposal and its pairs: the window whose binding requests first read a
// candidate's beaten price better announces it, and once that verdict has
// held for PromoteWindows windows the link policy proposes the link; the
// link's pairs then weigh it against the route, and once their verdict has
// held its windows the link turns active, unannounced. A proposed link its
// pairs find no better closes at its span's end, and its candidate backs
// off.
func TestSelectionPromotesWhatItsPairsProve(t *testing.T) {
	ms := time.Millisecond
	t.Run("a link that beats its route", func(t *testing.T) {
		f := newSelFixture(t, selPeer, selA) // at the floor
		f.candidate(selB, 8*ms, 20*ms)
		f.pass(t)
		if len(f.established) != 0 || !slices.Equal(f.changesOf(selB), []string{PromotionAnnounced}) {
			t.Fatalf("linked %v, recorded %v; want B announced alone", f.established, f.changesOf(selB))
		}
		for range PromoteWindows - 1 {
			f.pass(t)
		}
		if l := f.entryOfPeer(t, selB); !slices.Equal(f.established, []addr.IA{selB}) ||
			l.Mode != links.ModeProposed {

			t.Fatalf("linked %v, B's link %v; want it proposed", f.established, l.Mode)
		}
		for range pairsLead + PromoteWindows - 2 {
			f.pass(t)
		}
		if len(f.activated) != 0 {
			t.Fatalf("activated %v before the pairs' hold stood", f.activated)
		}
		f.pass(t)
		if l := f.entryOfPeer(t, selB); !slices.Equal(f.activated, []addr.IA{selB}) || !l.Active() {
			t.Fatalf("activated %v, B's link %v; want it active alone", f.activated, l.Mode)
		}
		want := []string{PromotionAnnounced, LinkProposed, LinkPromoted}
		if got := f.changesOf(selB); !slices.Equal(got, want) {
			t.Errorf("recorded %v, want %v", got, want)
		}
	})
	closesUnproven := func(t *testing.T, f *selFixture) {
		t.Helper()
		for range PromoteWindows {
			f.pass(t)
		}
		// The link's echoes read 30ms against the route's 20ms.
		sm := f.samples[selB]
		sm.direct = 30 * ms
		f.samples[selB] = sm
		for range int(passiveSpan / SelectionInterval) {
			f.pass(t)
		}
		if len(f.activated) != 0 || f.state(t, selB) != links.StateRetired {
			t.Fatalf("activated %v, %s's link %v; want the proposed link closed", f.activated, selB,
				f.state(t, selB))
		}
		// Its binding requests read it better again, but it backs off.
		sm.direct = 8 * ms
		f.samples[selB] = sm
		for range PromoteWindows + 1 {
			f.pass(t)
		}
		if !slices.Equal(f.established, []addr.IA{selB}) {
			t.Errorf("linked %v, want B backing off its proposal", f.established)
		}
	}
	t.Run("a link no better than its route", func(t *testing.T) {
		f := newSelFixture(t, selPeer, selA)
		f.candidate(selB, 8*ms, 20*ms)
		closesUnproven(t, f)
	})
	t.Run("a link no better than its tier's two routes", func(t *testing.T) {
		f := newSelFixture(t, selPeer, selA)
		// Two routes into B's tier, apart all the way: its pairs weigh the
		// beaten price alone.
		f.candidate(selB, 8*ms, 20*ms, route(-time.Hour, 0, link(selX), link(selB)),
			route(-time.Hour, 0, link(selE), segment.LinkID{IA: selB, IfID: 2}))
		closesUnproven(t, f)
	})
}

// TestSelectionPromotesWhatItsTrafficProves checks the other proof: a
// proposed link data crosses in each window of its hold turns active,
// though its pairs read it no better than the route the traffic left.
func TestSelectionPromotesWhatItsTrafficProves(t *testing.T) {
	ms := time.Millisecond
	f := newSelFixture(t, selPeer, selA) // at the floor
	f.candidate(selB, 8*ms, 20*ms)
	for range PromoteWindows {
		f.pass(t)
	}
	if f.entryOfPeer(t, selB).Mode != links.ModeProposed {
		t.Fatal("B's link was not proposed")
	}
	sm := f.samples[selB]
	sm.direct = 30 * ms
	f.samples[selB] = sm
	f.carrying[selB] = true
	for range PromoteWindows - 1 {
		f.pass(t)
	}
	if len(f.activated) != 0 {
		t.Fatalf("activated %v short of the hold's windows of traffic", f.activated)
	}
	f.pass(t)
	if !slices.Equal(f.activated, []addr.IA{selB}) {
		t.Fatalf("activated %v, want B on its traffic", f.activated)
	}
	records := f.records(t)
	if last := records[len(records)-1]; last.Change != LinkPromoted || last.Subject != selB.String() ||
		!strings.HasPrefix(last.Why, "data crossed it") {
		t.Errorf("recorded %+v last, want B promoted on its traffic", last)
	}
}

// TestSelectionPromotesThePeersProposal checks a link the peer proposed:
// the node weighs it as a proposal of its own, so it never announces the
// peer, and an announcement it made before ends with no withdrawal record;
// once the link's pairs hold their verdict the link turns active.
func TestSelectionPromotesThePeersProposal(t *testing.T) {
	ms := time.Millisecond
	// promoted runs the windows after the proposal, but the ones that ran
	// already, and checks B turns active in the last.
	promoted := func(t *testing.T, f *selFixture, ran int, want []string) {
		t.Helper()
		for range pairsLead + PromoteWindows - 2 - ran {
			f.pass(t)
		}
		if len(f.activated) != 0 {
			t.Fatalf("activated %v before the pairs' hold stood", f.activated)
		}
		f.pass(t)
		if !slices.Equal(f.activated, []addr.IA{selB}) {
			t.Fatalf("activated %v, want B on its pairs", f.activated)
		}
		if got := f.changesOf(selB); !slices.Equal(got, want) {
			t.Errorf("recorded %v, want %v", got, want)
		}
	}
	t.Run("unannounced", func(t *testing.T) {
		f := newSelFixture(t, selPeer, selA) // at the floor
		f.candidate(selB, 8*ms, 20*ms)
		f.opened(t, selB, links.ModeProposed)
		promoted(t, f, 0, []string{LinkPromoted})
	})
	t.Run("announced before", func(t *testing.T) {
		f := newSelFixture(t, selPeer, selA)
		f.candidate(selB, 8*ms, 20*ms)
		f.pass(t)
		if r, _ := f.reported(selB); !r.Promoting {
			t.Fatalf("reported %+v of B, want it announced", r)
		}
		f.opened(t, selB, links.ModeProposed)
		f.pass(t)
		if r, _ := f.reported(selB); r.Promoting {
			t.Fatalf("reported %+v of B once its peer proposed the link, want it no longer announced", r)
		}
		promoted(t, f, 1, []string{PromotionAnnounced, LinkPromoted})
	})
}

// TestSelectionLeavesThePeersPromotion checks the two ends of a proposal
// deciding in one window: a proposed link the peer turned active after the
// window read the table is promoted no second time.
func TestSelectionLeavesThePeersPromotion(t *testing.T) {
	ms := time.Millisecond
	f := newSelFixture(t, selPeer, selA) // at the floor
	f.candidate(selB, 8*ms, 20*ms)
	f.opened(t, selB, links.ModeProposed)
	for range pairsLead + PromoteWindows - 2 {
		f.pass(t)
	}
	// The peer's activation lands while the window pairs the link.
	pairs := f.sel.pairFn
	f.sel.pairFn = func(l *links.Link, sm sample) ([]heard, []heard, time.Duration) {
		if l.NeighborIA == selB {
			stored := f.entryOfPeer(t, selB)
			stored.Mode = links.ModeActive
			if err := f.store.Update(t.Context(), stored); err != nil {
				t.Fatal(err)
			}
		}
		return pairs(l, sm)
	}
	f.pass(t)
	if len(f.activated) != 0 || slices.Contains(f.changesOf(selB), LinkPromoted) {
		t.Errorf("activated %v, recorded %v; want the peer's activation left as it stands", f.activated,
			f.changesOf(selB))
	}
}

// TestSelectionCountsTrafficInARow checks the traffic's windows: each counts
// only data that crossed the link since the window before, and a window none
// crossed in starts the run over, so data that crossed once, or every other
// window, proves nothing, and data in each window proves the link.
func TestSelectionCountsTrafficInARow(t *testing.T) {
	ms := time.Millisecond
	for _, tc := range []struct {
		name     string
		crosses  func(window int) bool
		promoted bool
	}{
		{"data that crossed once", func(window int) bool { return window == 0 }, false},
		{"data every other window", func(window int) bool { return window%2 == 0 }, false},
		{"data in each window", func(int) bool { return true }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newSelFixture(t, selPeer, selA) // at the floor
				f.candidate(selB, 8*ms, 20*ms)
				var crossed time.Time
				f.sel.cfg.Crossed = func(uint16) time.Time { return crossed }
				for range PromoteWindows {
					time.Sleep(SelectionInterval)
					f.pass(t)
				}
				if f.entryOfPeer(t, selB).Mode != links.ModeProposed {
					t.Fatal("B's link was not proposed")
				}
				// The link's pairs read it no better than the route.
				sm := f.samples[selB]
				sm.direct = 30 * ms
				f.samples[selB] = sm
				for window := range 2*PromoteWindows + 1 {
					time.Sleep(SelectionInterval / 2)
					if tc.crosses(window) {
						crossed = time.Now()
					}
					time.Sleep(SelectionInterval / 2)
					f.pass(t)
				}
				if promoted := slices.Equal(f.activated, []addr.IA{selB}); promoted != tc.promoted {
					t.Errorf("activated %v on %s, want B promoted %v", f.activated, tc.name, tc.promoted)
				}
			})
		})
	}
}

// TestSelectionPromotesAtTheSpansEnd checks a proposed link its traffic
// proves in the window its span ends: it turns active, and stays so.
func TestSelectionPromotesAtTheSpansEnd(t *testing.T) {
	ms := time.Millisecond
	f := newSelFixture(t, selPeer, selA) // at the floor
	f.candidate(selB, 8*ms, 20*ms)
	for range PromoteWindows {
		f.pass(t)
	}
	sm := f.samples[selB]
	sm.direct = 30 * ms
	f.samples[selB] = sm
	span := int(passiveSpan / SelectionInterval)
	for range span - PromoteWindows {
		f.pass(t)
	}
	f.carrying[selB] = true
	for range PromoteWindows {
		f.pass(t)
	}
	if l := f.entryOfPeer(t, selB); !slices.Equal(f.activated, []addr.IA{selB}) || !l.Active() {
		t.Errorf("activated %v, B's link %v; want it promoted at its span's end and kept",
			f.activated, l.Mode)
	}
}

// TestSelectionForgetsAProposalItsEntryDrops checks the traffic's reach: it
// proves only a proposed link, so a link whose entry no longer names it
// proposed, as a peer's request asking another mode leaves it, proves
// nothing on the data that crosses it.
func TestSelectionForgetsAProposalItsEntryDrops(t *testing.T) {
	ms := time.Millisecond
	f := newSelFixture(t, selPeer, selA) // at the floor
	f.candidate(selB, 8*ms, 20*ms)
	for range PromoteWindows {
		f.pass(t)
	}
	l := f.entryOfPeer(t, selB)
	l.Mode, l.Rendezvous = links.ModeDormant, netip.AddrPort{}
	if err := f.store.Update(t.Context(), l); err != nil {
		t.Fatal(err)
	}
	sm := f.samples[selB]
	sm.direct = 30 * ms
	f.samples[selB] = sm
	f.carrying[selB] = true
	for range PromoteWindows + 1 {
		f.pass(t)
	}
	if len(f.activated) != 0 {
		t.Errorf("activated %v on the traffic of a link no longer proposed", f.activated)
	}
}

// TestSelectionWeighsADroppedProposalAsDormant checks a proposal its entry
// drops a window on, as a peer's request asking for the dormant mode
// leaves it: the link is weighed as a dormant link, so its pairs promote it
// through the priced case, announced again.
func TestSelectionWeighsADroppedProposalAsDormant(t *testing.T) {
	ms := time.Millisecond
	f := newSelFixture(t, selPeer, selA) // at the floor
	f.candidate(selB, 8*ms, 20*ms)
	for range PromoteWindows + 1 {
		f.pass(t)
	}
	l := f.entryOfPeer(t, selB)
	l.Mode = links.ModeDormant
	if err := f.store.Update(t.Context(), l); err != nil {
		t.Fatal(err)
	}
	for range pairsLead + PromoteWindows {
		f.pass(t)
	}
	announced := 0
	for _, c := range f.changesOf(selB) {
		if c == PromotionAnnounced {
			announced++
		}
	}
	if !slices.Equal(f.activated, []addr.IA{selB}) || announced != 2 {
		t.Errorf("activated %v, recorded %v; want B announced again and promoted", f.activated,
			f.changesOf(selB))
	}
}

// TestSelectionProposesNothingUnconfirmed checks a proposal whose link
// request goes unanswered: the seeded entry stays a candidate, and no
// proposal is recorded.
func TestSelectionProposesNothingUnconfirmed(t *testing.T) {
	f := newSelFixture(t, selPeer, selA) // at the floor
	f.candidate(selB, 8*time.Millisecond, 20*time.Millisecond)
	f.silent[selB] = true
	for range PromoteWindows {
		f.pass(t)
	}
	if got := f.changesOf(selB); !slices.Equal(got, []string{PromotionAnnounced}) {
		t.Errorf("recorded %v, want B announced and nothing proposed", got)
	}
}

// TestSelectionPromotesADormantLinkThroughItsBackoff checks the backoff's
// reach: it holds off the node's proposals alone. A candidate whose proposed
// link closed unproven is promoted all the same once the peer dials a link,
// in the window the proposed one closed, whose pairs, read afresh, prove it;
// and the promotion clears the backoff.
func TestSelectionPromotesADormantLinkThroughItsBackoff(t *testing.T) {
	ms := time.Millisecond
	f := newSelFixture(t, selPeer, selA) // at the floor
	f.candidate(selB, 8*ms, 20*ms)
	for range PromoteWindows {
		f.pass(t)
	}
	sm := f.samples[selB]
	sm.direct = 30 * ms
	f.samples[selB] = sm
	for range int(passiveSpan / SelectionInterval) {
		f.pass(t)
	}
	if f.state(t, selB) != links.StateRetired || f.sel.backoff.Due(selB, time.Now()) {
		t.Fatalf("B's link is %v, its backoff due %v; want it closed and backed off", f.state(t, selB),
			f.sel.backoff.Due(selB, time.Now()))
	}
	sm.direct = 8 * ms
	f.samples[selB] = sm
	f.opened(t, selB, links.ModeDormant)
	for range pairsLead + PromoteWindows - 1 {
		f.pass(t)
	}
	if !slices.Equal(f.activated, []addr.IA{selB}) || !f.sel.backoff.Due(selB, time.Now()) {
		t.Errorf("activated %v, B's backoff due %v; want B promoted on its pairs and its backoff cleared",
			f.activated, f.sel.backoff.Due(selB, time.Now()))
	}
}

// TestSelectionProposesWithinTheCap checks a proposal's cap: at the cap,
// with no link the eviction would pick, the link policy proposes nothing,
// for the link could never turn active.
func TestSelectionProposesWithinTheCap(t *testing.T) {
	f := newSelFixture(t, selPeer, selA) // at the floor, which no eviction goes below
	f.sel.cfg.MaxLinks = 2
	f.candidate(selB, 8*time.Millisecond, 20*time.Millisecond)
	for range PromoteWindows + 1 {
		f.pass(t)
	}
	if len(f.established) != 0 {
		t.Errorf("linked %v at the cap, want no proposal", f.established)
	}
}

// TestSelectionKeepsADrainPassive checks a draining link: it sends no pairs
// and weighs no promotion, though its direct side comes to beat its price,
// and closes at its span's end, holding its candidate off nothing.
func TestSelectionKeepsADrainPassive(t *testing.T) {
	ms := time.Millisecond
	f := newSelFixture(t, selPeer, selA, selB) // above the floor of two
	f.carried(selA, 18*ms, 8*ms, f.via(t, selPeer, 0, selPeer, selA))
	for range DemoteWindows + 1 {
		f.pass(t)
	}
	if !slices.Equal(f.drained, []addr.IA{selA}) {
		t.Fatalf("drained %v, want the useless link", f.drained)
	}
	f.carried(selA, 4*ms, 20*ms)
	for range int(passiveSpan/SelectionInterval) - 1 {
		f.pass(t)
	}
	if _, paired := f.sel.pairs[selA]; len(f.activated) != 0 || paired ||
		f.state(t, selA) != links.StateEstablished {

		t.Fatalf("activated %v, A's link %v and paired %v; want the drain passive and unpaired", f.activated,
			f.state(t, selA), paired)
	}
	f.pass(t)
	if f.state(t, selA) != links.StateRetired || !f.sel.backoff.Due(selA, time.Now()) {
		t.Errorf("A's link is %v past its span, its backoff due %v; want it closed and A due",
			f.state(t, selA), f.sel.backoff.Due(selA, time.Now()))
	}
}

// TestSelectionKeepsThePeersDrainPassive checks the far end of a drain: a
// link the peer drained sends no pairs and weighs no promotion, though its
// direct side beats its price, and stands past its span, the peer's to
// close.
func TestSelectionKeepsThePeersDrainPassive(t *testing.T) {
	f := newSelFixture(t, selPeer, selB) // at the floor
	f.candidate(selA, 4*time.Millisecond, 20*time.Millisecond)
	f.opened(t, selA, links.ModeDraining)
	for range int(passiveSpan/SelectionInterval) + 1 {
		f.pass(t)
	}
	if _, paired := f.sel.pairs[selA]; len(f.activated) != 0 || paired ||
		f.state(t, selA) != links.StateEstablished {

		t.Errorf("activated %v, A's link %v and paired %v; want the drain passive, unpaired, and standing",
			f.activated, f.state(t, selA), paired)
	}
	if got := f.changesOf(selA); len(got) != 0 {
		t.Errorf("recorded %v of A, want nothing", got)
	}
}

// TestSelectionFloorActivatesAtOnce checks the floor's case: below the floor
// of active up links, the fastest reachable candidate is linked and turned
// active in one window, and a passive link to it turns active without a new
// handshake.
func TestSelectionFloorActivatesAtOnce(t *testing.T) {
	ms := time.Millisecond
	f := newSelFixture(t, selPeer) // one below the floor
	f.candidate(selB, 30*ms, 0)
	f.pass(t)
	if !slices.Equal(f.established, []addr.IA{selB}) || !slices.Equal(f.activated, []addr.IA{selB}) {
		t.Fatalf("linked %v and activated %v, want the candidate both in one window", f.established, f.activated)
	}

	g := newSelFixture(t, selPeer)
	l := neighborLink(selC, links.StateEstablished)
	l.Mode = links.ModeDormant
	if err := g.store.Insert(t.Context(), l); err != nil {
		t.Fatal(err)
	}
	g.directory = append(g.directory, entryOf(selC))
	g.samples[selC] = g.priced(selC, 30*ms, 0)
	g.refresh()
	g.pass(t)
	if len(g.established) != 0 || !slices.Equal(g.activated, []addr.IA{selC}) {
		t.Errorf("linked %v and activated %v, want the passive link activated alone", g.established, g.activated)
	}
}

// TestSelectionKeepsWhatThePeerRefuses checks an activation the peer
// refuses at its cap: the link stays passive and no promotion is recorded.
func TestSelectionKeepsWhatThePeerRefuses(t *testing.T) {
	f := newSelFixture(t, selPeer)
	f.refused[selB] = true
	f.candidate(selB, 30*time.Millisecond, 0)
	f.pass(t)
	if len(f.activated) != 0 || f.entryOfPeer(t, selB).Active() {
		t.Fatalf("activated %v, want the refused link passive", f.activated)
	}
	if slices.Contains(f.changesOf(selB), LinkPromoted) {
		t.Error("a refused activation recorded a promotion")
	}
}

// TestSelectionDrainsWhatItRetires checks a useless link's departure: it
// turns passive, recorded as drained, and closes once its passive span has
// run, unless it is the directory's last reflector — down or up, for its
// far end may have closed it first.
func TestSelectionDrainsWhatItRetires(t *testing.T) {
	ms := time.Millisecond
	for _, farEndClosed := range []bool{false, true} {
		f := newSelFixture(t, selPeer, selA, selB) // above the floor of two
		f.carried(selA, 18*ms, 8*ms, f.via(t, selPeer, 0, selPeer, selA))
		for range DemoteWindows + 1 {
			f.pass(t)
		}
		if !slices.Equal(f.drained, []addr.IA{selA}) || f.entryOfPeer(t, selA).Active() {
			t.Fatalf("drained %v, want the useless link passive", f.drained)
		}
		if !slices.Contains(f.changesOf(selA), LinkDrained) || slices.Contains(f.changesOf(selA), LinkRetired) {
			t.Fatalf("recorded %v, want the link drained and not retired", f.changesOf(selA))
		}
		span := int(passiveSpan / SelectionInterval)
		for range span - 1 {
			f.pass(t)
		}
		// The far end's own span ended a window earlier: the link reads
		// down for the last window of the node's span, short of the down
		// count's windows.
		f.down[selA] = farEndClosed
		f.pass(t)
		if f.state(t, selA) != links.StateRetired {
			t.Fatalf("the drained link is %v past its passive span (down %v), want it closed",
				f.state(t, selA), farEndClosed)
		}
		records := f.records(t)
		if last := records[len(records)-1]; last.Change != LinkRetired || last.Why != "its passive span ended" {
			t.Errorf("recorded %+v last (down %v), want the link closed at its span's end", last, farEndClosed)
		}
	}
}

// TestSelectionReconcilesModes checks a lost answer's repair: a peer whose
// entry, signed a window after the node found the link active, names no
// link to the node is asked again; a refusal turns the node's side to the
// mode the peer holds, and no answer turns it draining.
func TestSelectionReconcilesModes(t *testing.T) {
	// publish signs A's entry, naming no link to the node, at the offset
	// from now.
	publish := func(f *selFixture, at time.Duration) {
		f.report(selA, bus.PeerReport{IA: selIA})
		for i := range f.directory {
			if f.directory[i].IA.Equal(selA) {
				f.directory[i].Published = time.Now().Add(at)
			}
		}
	}
	t.Run("a refusal", func(t *testing.T) {
		f := newSelFixture(t, selPeer, selA)
		f.pass(t) // the links found active
		f.refused[selA], f.held[selA] = true, links.ModeDormant
		// An entry signed within a window of the activation may predate it.
		publish(f, SelectionInterval/2)
		f.pass(t)
		if !f.entryOfPeer(t, selA).Active() {
			t.Fatal("the link turned passive on an entry signed within a window of its activation")
		}
		publish(f, 2*SelectionInterval)
		f.pass(t)
		if got := f.entryOfPeer(t, selA).Mode; got != links.ModeDormant ||
			!slices.Contains(f.changesOf(selA), LinkDrained) {

			t.Errorf("the link its peer holds dormant is %v, recorded %v; want it dormant and drained", got,
				f.changesOf(selA))
		}
		if !f.entryOfPeer(t, selPeer).Active() {
			t.Error("a link its peer names turned passive")
		}
	})
	t.Run("no answer", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newSelFixture(t, selPeer, selA)
			f.pass(t)
			f.silent[selA] = true
			publish(f, 2*SelectionInterval)
			f.pass(t)
			if l := f.entryOfPeer(t, selA); l.Mode != links.ModeDraining ||
				!slices.Contains(f.changesOf(selA), LinkDrained) {

				t.Errorf("the link is %v, recorded %v; want it drained, its peer silent", l.Mode,
					f.changesOf(selA))
			}
		})
	})
}

// TestSelectionReachesOverAPassiveLink checks the floor's reach and a
// passive link's measurement: a candidate whose direct side answered
// nothing, but which the node holds an up passive link to, is reachable,
// probed over the link, and below the floor its link turns active.
func TestSelectionReachesOverAPassiveLink(t *testing.T) {
	f := newSelFixture(t, selPeer) // one below the floor
	f.directory = append(f.directory, entryOf(selC))
	f.samples[selC] = f.priced(selC, 0, 0)
	f.opened(t, selC, links.ModeDormant)
	f.pass(t)
	if !f.overLink[selC] {
		t.Error("the peer of a passive link was probed as a candidate, want over its link")
	}
	if !slices.Equal(f.activated, []addr.IA{selC}) || len(f.established) != 0 {
		t.Errorf("activated %v and linked %v, want the passive link activated", f.activated, f.established)
	}
}

// TestSelectionFloorTriesTheNext checks a refused activation below the
// floor and for a stranded tier: the fastest reachable candidate refuses,
// at its cap, and the next one's link turns active in the same window.
func TestSelectionFloorTriesTheNext(t *testing.T) {
	ms := time.Millisecond
	t.Run("below the floor", func(t *testing.T) {
		f := newSelFixture(t, selPeer) // one below the floor
		f.candidate(selB, 10*ms, 0)
		f.candidate(selC, 20*ms, 0)
		f.refused[selB] = true
		f.pass(t)
		if !slices.Equal(f.activated, []addr.IA{selC}) {
			t.Errorf("activated %v, want the next candidate %v", f.activated, selC)
		}
	})
	t.Run("a stranded tier", func(t *testing.T) {
		f := newSelFixture(t, selPeer, selA) // at the floor
		// A slow tier no route reaches into.
		f.candidate(selB, 22*ms, 0)
		f.candidate(selC, 30*ms, 0)
		f.refused[selB] = true
		f.pass(t)
		if !slices.Equal(f.activated, []addr.IA{selC}) {
			t.Errorf("activated %v, want the stranded tier's next member %v", f.activated, selC)
		}
	})
}

// TestSelectionEvictionRetiresADownLink checks the cap's victim whose
// verdict stayed down: it carries nothing to drain, so it retires, and the
// candidate below the floor takes its slot.
func TestSelectionEvictionRetiresADownLink(t *testing.T) {
	f := newSelFixture(t, selPeer, selA)
	f.sel.cfg.MaxLinks = 2
	f.down[selA] = true
	f.candidate(selC, 20*time.Millisecond, 0)
	for range DemoteWindows {
		f.pass(t)
	}
	if !slices.Equal(f.activated, []addr.IA{selC}) || slices.Contains(f.drained, selA) ||
		f.state(t, selA) != links.StateRetired {

		t.Errorf("activated %v, drained %v, A's link %v; want A retired for C", f.activated, f.drained,
			f.state(t, selA))
	}
}

// TestSelectionDrainsASilentPeer checks a deactivation no answer comes for:
// the node holds the link passive all the same, for a node may always stop
// beaconing. The windows pass in the bubble's time, so each holds fresh
// samples and the unanswered request spends its bound at once.
func TestSelectionDrainsASilentPeer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ms := time.Millisecond
		f := newSelFixture(t, selPeer, selA, selB) // above the floor of two
		f.carried(selA, 18*ms, 8*ms, f.via(t, selPeer, 0, selPeer, selA))
		f.silent[selA] = true
		for range DemoteWindows + 1 {
			time.Sleep(SelectionInterval)
			f.pass(t)
		}
		if f.entryOfPeer(t, selA).Active() || !slices.Contains(f.changesOf(selA), LinkDrained) {
			t.Errorf("the link is active %v, recorded %v; want it drained, its peer silent",
				f.entryOfPeer(t, selA).Active(), f.changesOf(selA))
		}
	})
}

// TestSelectionProposalWaitsOnAnotherNode checks a promotion's wait: a
// candidate whose beaten price alone reads better, while another node's
// announced promotion would leave the price unbeaten, is neither announced
// nor proposed.
func TestSelectionProposalWaitsOnAnotherNode(t *testing.T) {
	ms := time.Millisecond
	f := newSelFixture(t, selPeer, selA)
	// Two routes into B's tier, apart all the way: no second route to buy.
	f.candidate(selB, 8*ms, 20*ms, route(-time.Hour, 0, link(selX), link(selB)),
		route(-time.Hour, 0, link(selE), segment.LinkID{IA: selB, IfID: 2}))
	// Peer, linked to the node at 1ms, announces its promotion of B at 5ms:
	// B over Peer would cost the node 10ms with Peer's transit, which B's
	// 8ms does not beat by the promotion ratio.
	f.report(selPeer, bus.PeerReport{IA: selIA, RTT: ms, IfID: 1},
		bus.PeerReport{IA: selB, RTT: 5 * ms, Promoting: true})
	f.report(selB, bus.PeerReport{IA: selIA, RTT: 8 * ms})
	for range PromoteWindows {
		f.pass(t)
	}
	if len(f.established) != 0 || slices.Contains(f.changesOf(selB), PromotionAnnounced) {
		t.Errorf("linked %v, recorded %v; want B waiting on Peer's promotion", f.established,
			f.changesOf(selB))
	}
}

// TestSelectionRestoresTheFloor checks the directory's floor: in a directory
// a punch runs in, a node holding no up link to a dialable node links, at
// its window, the dialable candidate with the least round trip, passive,
// and the next one where that fails; never an undialable one, and none
// while a link to a dialable node serves.
func TestSelectionRestoresTheFloor(t *testing.T) {
	ms := time.Millisecond
	// floored returns a fixture at the floor whose candidates no price
	// buys: C the fastest, undialable, then B, then A; its neighbors are
	// undialable but those dialable given.
	floored := func(t *testing.T, dialable ...addr.IA) *selFixture {
		f := newSelFixture(t, selPeer, selE)
		f.candidate(selA, 30*ms, 10*ms)
		f.candidate(selB, 25*ms, 10*ms)
		f.candidate(selC, 22*ms, 10*ms)
		for _, ia := range []addr.IA{selPeer, selE, selC} {
			if !slices.Contains(dialable, ia) {
				f.undialable(ia)
			}
		}
		return f
	}
	t.Run("the fastest dialable node", func(t *testing.T) {
		f := floored(t)
		f.pass(t)
		if !slices.Equal(f.established, []addr.IA{selB}) || len(f.activated) != 0 ||
			f.entryOfPeer(t, selB).Active() {

			t.Fatalf("linked %v, activated %v; want the fastest dialable %v linked passive",
				f.established, f.activated, selB)
		}
		records := f.records(t)
		if last := records[len(records)-1]; last.Change != LinkOpened || last.Why != "the directory's floor" {
			t.Errorf("recorded %+v last, want B's link opened for the directory's floor", last)
		}
	})
	t.Run("the next on a failure", func(t *testing.T) {
		f := floored(t)
		f.unreachable[selB] = true
		f.pass(t)
		if !slices.Equal(f.established, []addr.IA{selA}) {
			t.Errorf("linked %v, want the next dialable %v", f.established, selA)
		}
	})
	t.Run("none beside a reflector", func(t *testing.T) {
		f := floored(t, selE)
		f.pass(t)
		if len(f.established) != 0 {
			t.Errorf("linked %v beside E's link to a dialable node, want none", f.established)
		}
	})
}

// TestSelectionProposesBesideAProposal checks the proposals' pace: a
// proposed link's pairs move no path, so the next candidate is announced
// and proposed while they run, each link turning active once its own pairs
// prove it.
func TestSelectionProposesBesideAProposal(t *testing.T) {
	ms := time.Millisecond
	f := newSelFixture(t, selPeer, selA) // at the floor
	f.candidate(selB, 5*ms, 20*ms)
	f.candidate(selD, 6*ms, 20*ms)
	// B is announced and proposed first, D in the windows after; each
	// turns active once its pairs' verdict has held.
	proposedD := 2 * PromoteWindows
	activeB := PromoteWindows + pairsLead + PromoteWindows - 1
	activeD := proposedD + pairsLead + PromoteWindows - 1
	for range proposedD {
		f.pass(t)
	}
	if !slices.Equal(f.established, []addr.IA{selB, selD}) || len(f.activated) != 0 {
		t.Fatalf("linked %v and activated %v, want B and D proposed", f.established, f.activated)
	}
	for range activeB - proposedD {
		f.pass(t)
	}
	if !slices.Equal(f.activated, []addr.IA{selB}) {
		t.Fatalf("activated %v, want B once its pairs' hold stood", f.activated)
	}
	for range activeD - activeB {
		f.pass(t)
	}
	if !slices.Equal(f.activated, []addr.IA{selB, selD}) {
		t.Errorf("activated %v, want D after B", f.activated)
	}
}

// TestSelectionPromotesAndAnnouncesInOneWindow checks that a proposed link's
// promotion, which moves no path its initial beaconing did not bring, leaves
// the window's change to the priced cases: the window that turns B's link
// active announces E.
func TestSelectionPromotesAndAnnouncesInOneWindow(t *testing.T) {
	ms := time.Millisecond
	f := newSelFixture(t, selPeer, selA) // at the floor
	f.candidate(selB, 5*ms, 20*ms)
	f.candidate(selD, 6*ms, 20*ms)
	f.candidate(selE, 7*ms, 20*ms)
	// B is announced and proposed, then D; B's pairs' hold stands at
	// activeB, E's turn to be announced.
	activeB := PromoteWindows + pairsLead + PromoteWindows - 1
	for range activeB {
		f.pass(t)
	}
	if !slices.Equal(f.activated, []addr.IA{selB}) || !slices.Equal(f.established, []addr.IA{selB, selD}) {
		t.Fatalf("activated %v, linked %v; want B active and D proposed", f.activated, f.established)
	}
	if !slices.Contains(f.changesOf(selE), PromotionAnnounced) {
		t.Errorf("recorded %v of E, want E announced in the window B turned active", f.changesOf(selE))
	}
}

// TestSelectionClosesWhatTheClustersForbid checks a passive link the node
// dialed to a node the clusters link elsewhere, proposed with data crossing
// it or not: its pairs read better, but the link can never turn active, so
// it closes once its span ends.
func TestSelectionClosesWhatTheClustersForbid(t *testing.T) {
	for _, mode := range []links.Mode{links.ModeDormant, links.ModeProposed} {
		t.Run(mode.String(), func(t *testing.T) {
			f := newSelFixture(t, selPeer, selB) // at the floor
			f.candidate(selA, 5*time.Millisecond, 20*time.Millisecond)
			l := neighborLink(selA, links.StateEstablished)
			l.Mode = mode
			if err := f.store.Insert(t.Context(), l); err != nil {
				t.Fatal(err)
			}
			f.carrying[selA] = mode == links.ModeProposed
			f.clustered(false)
			for range int(passiveSpan/SelectionInterval) + 1 {
				f.pass(t)
			}
			if p := f.sel.promotions[selA]; f.state(t, selA) != links.StateRetired || p.beaten != evidence.Better {
				t.Fatalf("A's link is %v, its pairs reading %v; want it closed though better", f.state(t, selA),
					p.beaten)
			}
			records := f.records(t)
			if last := records[len(records)-1]; last.Change != LinkRetired || last.Why != "its passive span ended" {
				t.Errorf("recorded %+v last, want A's link closed at its span's end", last)
			}
		})
	}
}

// TestSelectionLeavesThePeersPassiveLink checks a passive link a peer
// dialed: it is the peer's to close, so it stands past its span here, and
// its verdict takes it once the peer's close silences it.
func TestSelectionLeavesThePeersPassiveLink(t *testing.T) {
	f := newSelFixture(t, selPeer, selB) // at the floor
	f.candidate(selA, 30*time.Millisecond, 20*time.Millisecond)
	f.opened(t, selA, links.ModeDormant)
	for range int(passiveSpan/SelectionInterval) + 1 {
		f.pass(t)
	}
	if f.state(t, selA) != links.StateEstablished {
		t.Fatalf("A's link is %v past its span, want it the peer's to close", f.state(t, selA))
	}
	f.down[selA] = true
	for range DemoteWindows {
		f.pass(t)
	}
	records := f.records(t)
	if last := records[len(records)-1]; f.state(t, selA) != links.StateRetired ||
		last.Change != LinkRetired || last.Why != "its verdict stayed down" {
		t.Errorf("A's link is %v, recorded %+v last; want it retired on its verdict", f.state(t, selA), last)
	}
}
