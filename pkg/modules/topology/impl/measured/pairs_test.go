package measured

import (
	"slices"
	"testing"
	"time"

	"github.com/scionproto/scion/pkg/addr"

	"github.com/fancl20/cion/pkg/libs/bus"
	"github.com/fancl20/cion/pkg/libs/scion"
	"github.com/fancl20/cion/pkg/modules/links"
)

// TestPairedRoute checks the route a passive link's pairs pair it with: of
// the peer's clean routes that avoid the link, the cheapest by offer charged
// its transits; else, none offering, the freshest; none where every route
// crosses the link.
func TestPairedRoute(t *testing.T) {
	ms := time.Millisecond
	s := &selection{cfg: SelectionConfig{IA: selIA, Links: new(bus.Topic[bus.LinkState])}}
	// across offers the least, over the link's own interface 3; transit
	// offers 9ms, its transit through X charged on top; direct offers 10ms;
	// fresh offers nothing and is the freshest.
	across := measured(route(0, 0, local(3), link(selB)), 5*ms)
	transit := measured(route(-2*time.Minute, 0, local(2), link(selX), link(selB)), 9*ms)
	direct := measured(route(-time.Minute, 0, local(1), link(selB)), 10*ms)
	fresh := route(time.Minute, 0, local(1), link(selE), link(selB))
	stale := route(-time.Hour, 0, local(2), link(selB))
	for _, tc := range []struct {
		name   string
		routes []scion.Candidate
		want   *scion.Candidate
	}{
		{"the cheapest offer avoiding the link", []scion.Candidate{across, transit, direct, fresh}, &direct},
		{"the freshest, none offering", []scion.Candidate{across, stale, fresh}, &fresh},
		{"none avoiding the link", []scion.Candidate{across}, nil},
	} {
		got := s.pairedRoute(tc.routes, 3)
		if (got == nil) != (tc.want == nil) || got != nil && got.ID != tc.want.ID {
			t.Errorf("%s: paired the link with %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestPairsKeepTheirSpan checks the pairs a passive link reads: those of
// the last passive span, the older ones dropped as a window adds its own,
// beside the charge of the route the last window paired.
func TestPairsKeepTheirSpan(t *testing.T) {
	now := time.Now()
	pr := &pairs{}
	old := []heard{{at: now, rtt: time.Millisecond}}
	pr.add(old, old, 0)
	later := now.Add(passiveSpan + time.Second)
	fresh := []heard{{at: later, rtt: 2 * time.Millisecond}}
	pr.add(fresh, fresh, time.Millisecond)
	if len(pr.link) != 1 || len(pr.route) != 1 || !pr.link[0].at.Equal(later) || pr.charge != time.Millisecond {
		t.Errorf("the pairs hold %d link and %d route pairs, the first at %v, charged %v; "+
			"want the last window's alone, charged 1ms", len(pr.link), len(pr.route), pr.link[0].at, pr.charge)
	}
}

// TestPairsStartTheHoldOver checks that a passive link's first pairs start
// its promotion's hold over: a candidate announced on its binding requests,
// to which the node then holds a passive link it dialed, whose first window
// of pairs decides at once, turns active only once the pairs' own verdict
// has held.
func TestPairsStartTheHoldOver(t *testing.T) {
	ms := time.Millisecond
	f := newSelFixture(t, selPeer, selA) // at the floor
	f.candidate(selB, 8*ms, 20*ms)
	pairsOf := f.sel.pairFn
	f.sel.pairFn = func(l *links.Link, sm sample) ([]heard, []heard, time.Duration) {
		link, route, charge := pairsOf(l, sm)
		return append(link, link...), append(route, route...), charge
	}
	f.pass(t)
	f.dialPassive(t, selB)
	for range PromoteWindows - 1 {
		f.pass(t)
	}
	if len(f.activated) != 0 {
		t.Fatalf("activated %v on the binding requests' hold", f.activated)
	}
	f.pass(t)
	if !slices.Equal(f.activated, []addr.IA{selB}) {
		t.Errorf("activated %v, want B once its pairs' hold stood", f.activated)
	}
}
