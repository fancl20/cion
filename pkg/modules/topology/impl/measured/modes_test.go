package measured

import (
	"context"
	"slices"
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

// withdrawalsOf returns why each withdrawal of the subject's announced
// promotion ended it, in order.
func (f *selFixture) withdrawalsOf(t *testing.T, subject addr.IA) []string {
	t.Helper()
	var out []string
	for _, r := range f.records(t) {
		if r.Change == PromotionWithdrawn && r.Subject == subject.String() {
			out = append(out, r.Why)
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

// meanwhile runs the change as the window probes the peer, after the window
// read the store: as a request of the peer's lands on the node meanwhile.
func (f *selFixture) meanwhile(ia addr.IA, change func(ctx context.Context)) {
	probe := f.sel.probeFn
	f.sel.probeFn = func(ctx context.Context, e target, l *links.Link) sample {
		if e.IA.Equal(ia) {
			change(ctx)
		}
		return probe(ctx, e, l)
	}
}

// pairsLead is the windows the pairs of a passive link take to weigh it
// where no proposal sent its first: the window that first finds the link,
// whose pairs bound no upper side yet, and the one after, whose verdict
// starts its hold.
const pairsLead = 2

// TestSelectionPromotesWhatItsPairsProve checks a priced promotion's
// proposal and its pairs: the window whose binding requests first read a
// candidate's beaten price better announces it, and once that verdict has
// held for PromoteWindows windows the link policy proposes the link, sends
// its first pairs, twice PairsPerWindow, and turns the link active on their
// verdict better, all in one window. A proposed link its pairs find no
// better stays passive and announced, closes at its span's end, its
// announcement withdrawn with it, and its candidate backs off.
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
			!slices.Equal(f.activated, []addr.IA{selB}) || !l.Active() {

			t.Fatalf("linked %v, activated %v, B's link %v; want it proposed and active in one window",
				f.established, f.activated, l.Mode)
		}
		if pr := f.sel.pairs[selB]; pr == nil || len(pr.link) != 2*PairsPerWindow {
			t.Fatalf("B's pairs %v, want the proposal's window to send twice PairsPerWindow", pr)
		}
		want := []string{PromotionAnnounced, LinkProposed, LinkPromoted}
		if got := f.changesOf(selB); !slices.Equal(got, want) {
			t.Errorf("recorded %v, want %v", got, want)
		}
	})
	closesUnproven := func(t *testing.T, f *selFixture) {
		t.Helper()
		// The link's echoes read 30ms against the route's 20ms.
		pairs := f.sel.pairFn
		f.sel.pairFn = func(l *links.Link, sm sample) ([]heard, []heard, time.Duration) {
			sm.direct = 30 * ms
			return pairs(l, sm)
		}
		for range PromoteWindows {
			f.pass(t)
		}
		if !slices.Equal(f.established, []addr.IA{selB}) || len(f.activated) != 0 {
			t.Fatalf("linked %v, activated %v; want B's link proposed and passive", f.established, f.activated)
		}
		for range int(passiveSpan/SelectionInterval) - 1 {
			f.pass(t)
		}
		if r, _ := f.reported(selB); !r.Promoting || len(f.withdrawalsOf(t, selB)) != 0 {
			t.Fatalf("reported %+v of B, withdrawn %v; want its proposal standing", r, f.withdrawalsOf(t, selB))
		}
		f.pass(t)
		if len(f.activated) != 0 || f.state(t, selB) != links.StateRetired {
			t.Fatalf("activated %v, %s's link %v; want the proposed link closed", f.activated, selB,
				f.state(t, selB))
		}
		want := []string{PromotionAnnounced, LinkProposed, PromotionWithdrawn, LinkRetired}
		if got := f.changesOf(selB); !slices.Equal(got, want) {
			t.Fatalf("recorded %v, want %v", got, want)
		}
		if r, _ := f.reported(selB); r.Promoting {
			t.Fatalf("reported %+v of B, want its announcement gone with its link", r)
		}
		// Its binding requests read it better still, but it backs off.
		f.sel.pairFn = pairs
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

// TestSelectionPromotesAtTheSpansEnd checks a proposed link its pairs
// confirm only at its span's end. Still announced, it turns active once their
// verdict better has held, in the window its span ends, and stays so; a
// window later, the span ends first: its link closes, its announcement
// withdrawn with it, and nothing more is recorded of it while it backs off.
func TestSelectionPromotesAtTheSpansEnd(t *testing.T) {
	ms := time.Millisecond
	span := int(passiveSpan / SelectionInterval)
	// The pairs answer from the window that leaves their first verdict
	// PromoteWindows-1 windows before the span's end, or one window later.
	from := PromoteWindows + span - (PromoteWindows - 1) - (pairsLead - 1)
	setup := func(t *testing.T, from int) (*selFixture, func()) {
		f := newSelFixture(t, selPeer, selA) // at the floor
		f.candidate(selB, 8*ms, 20*ms)
		pairs, window := f.sel.pairFn, 0
		f.sel.pairFn = func(l *links.Link, sm sample) ([]heard, []heard, time.Duration) {
			if window < from {
				return nil, nil, 0
			}
			return pairs(l, sm)
		}
		return f, func() {
			window++
			f.pass(t)
		}
	}
	t.Run("in its span's last window", func(t *testing.T) {
		f, pass := setup(t, from)
		for range PromoteWindows + span + 1 {
			pass()
		}
		if l := f.entryOfPeer(t, selB); !slices.Equal(f.activated, []addr.IA{selB}) || !l.Active() {
			t.Errorf("activated %v, B's link %v; want it promoted at its span's end and kept",
				f.activated, l.Mode)
		}
		if got, want := f.changesOf(selB), []string{PromotionAnnounced, LinkProposed, LinkPromoted}; !slices.Equal(got, want) {
			t.Errorf("recorded %v, want %v", got, want)
		}
	})
	t.Run("a window late", func(t *testing.T) {
		f, pass := setup(t, from+1)
		for range PromoteWindows + span + PromoteWindows {
			pass()
		}
		if len(f.activated) != 0 || f.state(t, selB) != links.StateRetired {
			t.Fatalf("activated %v, B's link %v; want it closed at its span's end", f.activated, f.state(t, selB))
		}
		want := []string{PromotionAnnounced, LinkProposed, PromotionWithdrawn, LinkRetired}
		if got := f.changesOf(selB); !slices.Equal(got, want) {
			t.Errorf("recorded %v, want %v", got, want)
		}
		if got := f.withdrawalsOf(t, selB); !slices.Equal(got, []string{"its passive span ended"}) {
			t.Errorf("withdrawn %v, want once as its span ended", got)
		}
	})
}

// TestSelectionHoldsAnUnconfirmedProposal checks a proposed link its first
// pairs do not confirm, for they answer nothing in the proposal's window: it
// stays passive and announced, though its pairs read it better in no window
// until their verdict starts its hold, and turns active once that verdict
// has held for PromoteWindows windows, its announcement neither withdrawn
// nor made again.
func TestSelectionHoldsAnUnconfirmedProposal(t *testing.T) {
	ms := time.Millisecond
	f := newSelFixture(t, selPeer, selA) // at the floor
	f.candidate(selB, 8*ms, 20*ms)
	pairs, window := f.sel.pairFn, 0
	f.sel.pairFn = func(l *links.Link, sm sample) ([]heard, []heard, time.Duration) {
		if window <= PromoteWindows {
			return nil, nil, 0
		}
		return pairs(l, sm)
	}
	pass := func() {
		window++
		f.pass(t)
	}
	for range PromoteWindows {
		pass()
	}
	if !slices.Equal(f.established, []addr.IA{selB}) || len(f.activated) != 0 {
		t.Fatalf("linked %v, activated %v; want B's link proposed and passive", f.established, f.activated)
	}
	for range pairsLead {
		pass()
		if r, _ := f.reported(selB); len(f.activated) != 0 || !r.Promoting {
			t.Fatalf("activated %v, reported %+v of B; want it announced and not yet promoted", f.activated, r)
		}
	}
	for range PromoteWindows - 1 {
		pass()
	}
	if !slices.Equal(f.activated, []addr.IA{selB}) {
		t.Errorf("activated %v, recorded %v; want B promoted once its pairs' verdict held", f.activated,
			f.changesOf(selB))
	}
	if got, want := f.changesOf(selB), []string{PromotionAnnounced, LinkProposed, LinkPromoted}; !slices.Equal(got, want) {
		t.Errorf("recorded %v, want %v", got, want)
	}
}

// TestSelectionPromotesAStandingProposalAtOnce checks a standing proposal
// behind a faster candidate: D, beaten on its binding requests while B's
// unconfirmed proposal stands, is announced beside it and promoted first;
// the window after, B, whose pairs' verdict has held meanwhile, turns active
// at once, announced already.
func TestSelectionPromotesAStandingProposalAtOnce(t *testing.T) {
	ms := time.Millisecond
	f := newSelFixture(t, selPeer, selA) // at the floor
	f.candidate(selB, 8*ms, 20*ms)
	pairs, window := f.sel.pairFn, 0
	f.sel.pairFn = func(l *links.Link, sm sample) ([]heard, []heard, time.Duration) {
		if window <= PromoteWindows {
			return nil, nil, 0
		}
		return pairs(l, sm)
	}
	pass := func() {
		window++
		f.pass(t)
	}
	for range PromoteWindows + pairsLead - 1 {
		pass()
	}
	f.candidate(selD, 5*ms, 20*ms)
	pass()
	if r, _ := f.reported(selB); !r.Promoting || !slices.Equal(f.changesOf(selD), []string{PromotionAnnounced}) {
		t.Fatalf("reported %+v of B, recorded %v of D; want both announced", r, f.changesOf(selD))
	}
	for range PromoteWindows - 1 {
		pass()
	}
	if !slices.Equal(f.activated, []addr.IA{selD}) {
		t.Fatalf("activated %v, want D promoted first", f.activated)
	}
	pass()
	if !slices.Equal(f.activated, []addr.IA{selD, selB}) {
		t.Errorf("activated %v, want B promoted the window after D", f.activated)
	}
	if got, want := f.changesOf(selB), []string{PromotionAnnounced, LinkProposed, LinkPromoted}; !slices.Equal(got, want) {
		t.Errorf("recorded %v of B, want %v", got, want)
	}
}

// TestSelectionWithdrawsAReflectorsProposal checks a standing proposal whose
// link becomes the directory's last reflector: its span's end keeps the
// link, passive, and withdraws the promotion it stood for.
func TestSelectionWithdrawsAReflectorsProposal(t *testing.T) {
	ms := time.Millisecond
	f := newSelFixture(t, selPeer, selA, selE) // above the floor of two
	f.candidate(selB, 8*ms, 20*ms)
	f.undialable(selPeer, selA)
	f.sel.pairFn = func(*links.Link, sample) ([]heard, []heard, time.Duration) { return nil, nil, 0 }
	for range PromoteWindows {
		f.pass(t)
	}
	if !slices.Equal(f.established, []addr.IA{selB}) || len(f.activated) != 0 {
		t.Fatalf("linked %v, activated %v; want B's link proposed and passive", f.established, f.activated)
	}
	// E's link, the directory's other reflector, fails: B's is the last.
	f.down[selE] = true
	for range int(passiveSpan / SelectionInterval) {
		f.pass(t)
	}
	if l := f.entryOfPeer(t, selB); l.Active() || l.State != links.StateEstablished {
		t.Fatalf("B's link %v, %v; want it kept passive as the last reflector", l.State, l.Mode)
	}
	if got := f.withdrawalsOf(t, selB); !slices.Equal(got, []string{"its passive span ended"}) {
		t.Errorf("withdrawn %v, want once as its span ended", got)
	}
	if r, _ := f.reported(selB); r.Promoting {
		t.Errorf("reported %+v of B, want it no longer announced", r)
	}
}

// TestSelectionWithdrawsAProposalWhoseLinkFails checks a standing proposal
// whose link goes down before its span ends: once its verdict has stayed
// down for DemoteWindows windows the link retires, and the next window
// withdraws the promotion it stood for, the candidate announced afresh on
// its binding requests.
func TestSelectionWithdrawsAProposalWhoseLinkFails(t *testing.T) {
	ms := time.Millisecond
	f := newSelFixture(t, selPeer, selA) // at the floor
	f.candidate(selB, 8*ms, 20*ms)
	f.sel.pairFn = func(*links.Link, sample) ([]heard, []heard, time.Duration) { return nil, nil, 0 }
	for range PromoteWindows {
		f.pass(t)
	}
	if !slices.Equal(f.established, []addr.IA{selB}) || len(f.activated) != 0 {
		t.Fatalf("linked %v, activated %v; want B's link proposed and passive", f.established, f.activated)
	}
	f.down[selB] = true
	for range DemoteWindows {
		f.pass(t)
	}
	if f.state(t, selB) != links.StateRetired || len(f.withdrawalsOf(t, selB)) != 0 {
		t.Fatalf("B's link %v, withdrawn %v; want it retired, its proposal standing a window more",
			f.state(t, selB), f.withdrawalsOf(t, selB))
	}
	f.pass(t)
	if got := f.withdrawalsOf(t, selB); !slices.Equal(got, []string{"its link closed"}) {
		t.Errorf("withdrawn %v, want once as its link closed", got)
	}
	want := []string{PromotionAnnounced, LinkProposed, LinkRetired, PromotionWithdrawn, PromotionAnnounced}
	if got := f.changesOf(selB); !slices.Equal(got, want) {
		t.Errorf("recorded %v, want %v", got, want)
	}
}

// TestSelectionHoldsAnUnroutedProposal checks a proposal no route pairs: a
// candidate no route reaches, its beaten price the tier's offer, is
// proposed, and its pairs, which no route pairs, confirm nothing in the
// proposal's window; the link's own echoes weigh it from the next window,
// and it turns active once their verdict has held.
func TestSelectionHoldsAnUnroutedProposal(t *testing.T) {
	f := newSelFixture(t, selPeer, selA) // at the floor
	f.candidate(selD, 8*time.Millisecond, 0)
	for range PromoteWindows {
		f.pass(t)
	}
	if pr := f.sel.pairs[selD]; !slices.Equal(f.established, []addr.IA{selD}) || len(f.activated) != 0 ||
		pr == nil || !pr.unrouted {

		t.Fatalf("linked %v, activated %v, D's pairs %+v; want D's link proposed, unrouted, and passive",
			f.established, f.activated, pr)
	}
	f.pass(t)
	if len(f.activated) != 0 {
		t.Fatalf("activated %v on the link's first window of echoes", f.activated)
	}
	for range PromoteWindows - 1 {
		f.pass(t)
	}
	if !slices.Equal(f.activated, []addr.IA{selD}) {
		t.Errorf("activated %v, recorded %v; want D promoted once its echoes' verdict held", f.activated,
			f.changesOf(selD))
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

// TestSelectionBacksOffARefusedActivation checks an activation the peer
// refuses: the link stays passive and its peer backs off, so the priced
// cases ask nothing more of it and withdraw its announcement while the
// backoff holds; the link closes at its span's end.
func TestSelectionBacksOffARefusedActivation(t *testing.T) {
	ms := time.Millisecond
	f := newSelFixture(t, selPeer, selA) // at the floor
	f.candidate(selB, 8*ms, 20*ms)
	f.dialPassive(t, selB)
	f.refused[selB] = true
	for range pairsLead + PromoteWindows - 1 {
		f.pass(t)
	}
	if f.entryOfPeer(t, selB).Active() || f.sel.backoff.Due(selB, time.Now()) || f.asked[selB] != 1 {
		t.Fatalf("B's link active %v, its backoff due %v, asked %d times; want it refused once and backed off",
			f.entryOfPeer(t, selB).Active(), f.sel.backoff.Due(selB, time.Now()), f.asked[selB])
	}
	span := int(passiveSpan / SelectionInterval)
	for range span - pairsLead - PromoteWindows + 1 {
		f.pass(t)
	}
	if f.asked[selB] != 1 || f.state(t, selB) != links.StateEstablished {
		t.Fatalf("asked %d times, B's link %v; want nothing more asked while B backs off", f.asked[selB],
			f.state(t, selB))
	}
	want := []string{PromotionAnnounced, PromotionWithdrawn}
	if got := f.changesOf(selB); !slices.Equal(got, want) {
		t.Errorf("recorded %v, want %v", got, want)
	}
	f.pass(t)
	if f.state(t, selB) != links.StateRetired {
		t.Errorf("B's link is %v past its span, want it closed", f.state(t, selB))
	}
}

// TestSelectionActivationClearsTheBackoff checks the backoff's end: a peer
// whose refused activation backed it off is due again once its link turns
// active, here below the floor, which no backoff holds off.
func TestSelectionActivationClearsTheBackoff(t *testing.T) {
	f := newSelFixture(t, selPeer) // one below the floor
	f.candidate(selB, 30*time.Millisecond, 0)
	f.dialPassive(t, selB)
	f.refused[selB] = true
	f.pass(t)
	if f.sel.backoff.Due(selB, time.Now()) {
		t.Fatal("B's refused activation left it due, want it backed off")
	}
	f.refused[selB] = false
	f.pass(t)
	if !slices.Equal(f.activated, []addr.IA{selB}) || !f.sel.backoff.Due(selB, time.Now()) {
		t.Errorf("activated %v, B due %v; want B active and due", f.activated, f.sel.backoff.Due(selB, time.Now()))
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
	l.Mode = links.ModePassive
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
// run — down or up, for its far end may have closed it first — and its
// candidate backs off.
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
		if f.sel.backoff.Due(selA, time.Now()) {
			t.Errorf("A is due past its link's close (down %v), want it backed off", farEndClosed)
		}
	}
}

// TestSelectionPromotesADrainedLinkAgain checks a drained link its dialer
// holds: its pairs weigh it as any passive link's, so once its direct side
// comes to beat its price it is announced and turned active again before
// its span ends.
func TestSelectionPromotesADrainedLinkAgain(t *testing.T) {
	ms := time.Millisecond
	f := newSelFixture(t, selPeer, selA, selB) // above the floor of two
	f.carried(selA, 18*ms, 8*ms, f.via(t, selPeer, 0, selPeer, selA))
	for range DemoteWindows + 1 {
		f.pass(t)
	}
	if !slices.Equal(f.drained, []addr.IA{selA}) || f.entryOfPeer(t, selA).Active() {
		t.Fatalf("drained %v, want the useless link passive", f.drained)
	}
	f.carried(selA, 4*ms, 20*ms, f.via(t, selPeer, 0, selPeer, selA))
	for range pairsLead + PromoteWindows - 1 {
		f.pass(t)
	}
	if !slices.Equal(f.activated, []addr.IA{selA}) || !f.entryOfPeer(t, selA).Active() {
		t.Errorf("activated %v, recorded %v; want the drained link active again on its pairs", f.activated,
			f.changesOf(selA))
	}
}

// TestSelectionStartsANewLinksRecordsOver checks a passive link another link
// to the peer replaces: the new link's span and pairs start over, so it
// stands a whole span from its own first window.
func TestSelectionStartsANewLinksRecordsOver(t *testing.T) {
	f := newSelFixture(t, selPeer, selA)                        // at the floor
	f.candidate(selB, 30*time.Millisecond, 20*time.Millisecond) // beats no price
	f.dialPassive(t, selB)
	span := int(passiveSpan / SelectionInterval)
	for range span - 1 {
		f.pass(t)
	}
	// The link breaks, and another replaces it.
	current := f.entryOfPeer(t, selB)
	old := *current
	old.State, old.Retired = links.StateRetired, time.Now()
	if err := f.store.CompareAndSwap(t.Context(), current, &old); err != nil {
		t.Fatal(err)
	}
	f.dialPassive(t, selB)
	live := func() bool {
		l, err := f.store.ByNeighbor(t.Context(), selB)
		return err == nil && l != nil
	}
	for range span {
		f.pass(t)
	}
	if !live() {
		t.Fatal("the new link closed within its own span, want it standing")
	}
	f.pass(t)
	if live() {
		t.Error("the new link stands past its own span, want it closed")
	}
}

// TestSelectionReconcilesModes checks a lost answer's repair: a peer whose
// entry, signed a window after the node found the link active, names no
// link to the node is asked again; a refusal turns the node's side to the
// mode the peer holds, and no answer turns it passive. The link is read
// again first: a drain the peer asked for while the window probed stands,
// and a link that replaced the window's waits for a window of its own, the
// peer asked nothing.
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
		f.refused[selA], f.held[selA] = true, links.ModePassive
		// An entry signed within a window of the activation may predate it.
		publish(f, SelectionInterval/2)
		f.pass(t)
		if !f.entryOfPeer(t, selA).Active() {
			t.Fatal("the link turned passive on an entry signed within a window of its activation")
		}
		publish(f, 2*SelectionInterval)
		f.pass(t)
		if got := f.entryOfPeer(t, selA).Mode; got != links.ModePassive ||
			!slices.Contains(f.changesOf(selA), LinkDrained) {

			t.Errorf("the link its peer holds passive is %v, recorded %v; want it passive and drained", got,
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
			if l := f.entryOfPeer(t, selA); l.Mode != links.ModePassive ||
				!slices.Contains(f.changesOf(selA), LinkDrained) {

				t.Errorf("the link is %v, recorded %v; want it drained, its peer silent", l.Mode,
					f.changesOf(selA))
			}
		})
	})
	t.Run("a drain landed meanwhile", func(t *testing.T) {
		f := newSelFixture(t, selPeer, selA)
		f.pass(t)
		f.meanwhile(selA, func(ctx context.Context) {
			current := f.entryOfPeer(t, selA)
			drained := *current
			drained.Mode = links.ModePassive
			if err := f.store.CompareAndSwap(ctx, current, &drained); err != nil {
				t.Error(err)
			}
		})
		publish(f, 2*SelectionInterval)
		f.pass(t)
		if l := f.entryOfPeer(t, selA); f.asked[selA] != 0 || l.Active() {
			t.Errorf("asked A %d activations, its link %v; want none, the drain standing", f.asked[selA],
				l.Mode)
		}
	})
	t.Run("a link replaced meanwhile", func(t *testing.T) {
		f := newSelFixture(t, selPeer, selA)
		f.pass(t)
		f.meanwhile(selA, func(ctx context.Context) {
			current := f.entryOfPeer(t, selA)
			old := *current
			old.State, old.Retired = links.StateRetired, time.Now()
			if err := f.store.CompareAndSwap(ctx, current, &old); err != nil {
				t.Error(err)
			}
			if err := f.store.Insert(ctx, neighborLink(selA, links.StateEstablished)); err != nil {
				t.Error(err)
			}
		})
		publish(f, 2*SelectionInterval)
		f.pass(t)
		if f.asked[selA] != 0 {
			t.Errorf("asked A %d activations of the link that replaced the window's, want none", f.asked[selA])
		}
	})
}

// TestHoldLeavesARetiredLink checks a mode change of a link the selection
// read before another writer retired it: the link stands retired in the mode
// it held whatever mode is asked, the one it held included, and the change
// reports it holds no mode.
func TestHoldLeavesARetiredLink(t *testing.T) {
	f := newSelFixture(t, selPeer, selA)
	f.pass(t)
	l := f.entryOfPeer(t, selA)
	if _, err := (linkTable{f.store}).retire(context.Background(), l.IfID); err != nil {
		t.Fatal(err)
	}
	held := l.Mode
	for _, asked := range []links.Mode{links.ModePassive, links.ModeActive} {
		if f.sel.hold(context.Background(), l, asked) {
			t.Errorf("the mode change of a retired link to %v reported the link holds the mode", asked)
		}
		if entry := entryByIfID(t, f.store, l.IfID); entry.State != links.StateRetired || entry.Mode != held {
			t.Errorf("the link after the mode change to %v = %+v, want it retired in the mode it held, %v",
				asked, entry, held)
		}
	}
}

// TestSelectionReachesOverAPassiveLink checks the floor's reach and a
// passive link's measurement: a candidate whose direct side answered
// nothing, but which the node holds an up passive link to, is reachable,
// probed over the link, and below the floor its link turns active.
func TestSelectionReachesOverAPassiveLink(t *testing.T) {
	f := newSelFixture(t, selPeer) // one below the floor
	f.directory = append(f.directory, entryOf(selC))
	f.samples[selC] = f.priced(selC, 0, 0)
	f.opened(t, selC)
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

// TestSelectionPromotesOneLinkAWindow checks that a promotion takes its
// window's change: the window that proposes B's link and turns it active
// announces nothing more, so D, whose price is beaten too, is announced the
// window after, and promoted the window after that, its hold having stood
// meanwhile.
func TestSelectionPromotesOneLinkAWindow(t *testing.T) {
	ms := time.Millisecond
	f := newSelFixture(t, selPeer, selA) // at the floor
	f.candidate(selB, 5*ms, 20*ms)
	f.candidate(selD, 6*ms, 20*ms)
	for range PromoteWindows {
		f.pass(t)
	}
	if !slices.Equal(f.activated, []addr.IA{selB}) || len(f.changesOf(selD)) != 0 {
		t.Fatalf("activated %v, recorded %v of D; want B active and D unannounced", f.activated,
			f.changesOf(selD))
	}
	f.pass(t)
	if !slices.Equal(f.changesOf(selD), []string{PromotionAnnounced}) || len(f.established) != 1 {
		t.Fatalf("linked %v, recorded %v of D; want D announced alone the window after", f.established,
			f.changesOf(selD))
	}
	f.pass(t)
	if !slices.Equal(f.activated, []addr.IA{selB, selD}) {
		t.Errorf("activated %v, want D after B", f.activated)
	}
}

// TestSelectionClosesWhatTheClustersForbid checks a passive link the node
// dialed to a node the clusters link elsewhere: its pairs read better, but
// the link can never turn active, so it closes once its span ends.
func TestSelectionClosesWhatTheClustersForbid(t *testing.T) {
	f := newSelFixture(t, selPeer, selB) // at the floor
	f.candidate(selA, 5*time.Millisecond, 20*time.Millisecond)
	f.dialPassive(t, selA)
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
}

// TestSelectionRetiresADownLinkOnce checks a passive link whose verdict stays
// down into the window its passive span ends: the window withdraws it once, on
// its verdict, and the steps it runs afterwards find the link retired in the
// window's own snapshot, so the span's end does not take it a second time.
func TestSelectionRetiresADownLinkOnce(t *testing.T) {
	f := newSelFixture(t, selPeer, selB) // at the floor
	f.candidate(selA, 5*time.Millisecond, 20*time.Millisecond)
	f.dialPassive(t, selA)
	f.clustered(false)
	// The verdict turns down DemoteWindows windows before the span ends.
	for range int(passiveSpan/SelectionInterval) + 1 - DemoteWindows {
		f.pass(t)
	}
	f.down[selA] = true
	for range DemoteWindows {
		f.pass(t)
	}
	if f.state(t, selA) != links.StateRetired {
		t.Fatalf("A's link is %v, want it withdrawn", f.state(t, selA))
	}
	var why []string
	for _, r := range f.records(t) {
		if r.Change == LinkRetired && r.Subject == selA.String() {
			why = append(why, r.Why)
		}
	}
	if !slices.Equal(why, []string{"its verdict stayed down"}) {
		t.Errorf("A's link was withdrawn with the records %v, want it withdrawn once, on its verdict", why)
	}
}

// TestSelectionLeavesALinkThePeerOpenedFirst checks a proposal that lands on
// the link the peer's own request opened first: the link is the peer's, so
// the node records no proposal, sends it no pairs, keeps it past its span,
// and ends its announcement without a withdrawal.
func TestSelectionLeavesALinkThePeerOpenedFirst(t *testing.T) {
	ms := time.Millisecond
	f := newSelFixture(t, selPeer, selA) // at the floor
	f.candidate(selB, 8*ms, 20*ms)
	f.peerDialed[selB] = true
	for range PromoteWindows + int(passiveSpan/SelectionInterval) + 1 {
		f.pass(t)
	}
	if _, paired := f.sel.pairs[selB]; paired || len(f.activated) != 0 ||
		f.state(t, selB) != links.StateEstablished {

		t.Fatalf("activated %v, B's link %v and paired %v; want it the peer's, unpaired and standing",
			f.activated, f.state(t, selB), paired)
	}
	if got := f.changesOf(selB); !slices.Equal(got, []string{PromotionAnnounced}) {
		t.Errorf("recorded %v, want B announced alone", got)
	}
}

// TestSelectionLeavesThePeersPassiveLink checks a passive link a peer
// dialed: it is the peer's to pair, promote, and close, so though its direct
// side beats its price the node sends it no pairs and records nothing of
// it, and the link stands past its span here; its verdict takes it once the
// peer's close silences it.
func TestSelectionLeavesThePeersPassiveLink(t *testing.T) {
	f := newSelFixture(t, selPeer, selB) // at the floor
	f.candidate(selA, 4*time.Millisecond, 20*time.Millisecond)
	f.opened(t, selA)
	for range int(passiveSpan/SelectionInterval) + 1 {
		f.pass(t)
	}
	if _, paired := f.sel.pairs[selA]; len(f.activated) != 0 || paired ||
		f.state(t, selA) != links.StateEstablished {

		t.Fatalf("activated %v, A's link %v and paired %v; want it unpaired and standing", f.activated,
			f.state(t, selA), paired)
	}
	if got := f.changesOf(selA); len(got) != 0 {
		t.Fatalf("recorded %v of A, want nothing", got)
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
