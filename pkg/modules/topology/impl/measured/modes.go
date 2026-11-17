package measured

import (
	"cmp"
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/scionproto/scion/pkg/addr"

	"github.com/fancl20/cion/pkg/libs/bus"
	"github.com/fancl20/cion/pkg/libs/loops"
	"github.com/fancl20/cion/pkg/libs/scion"
	"github.com/fancl20/cion/pkg/modules/links"
)

// passive maps the established passive entries by their neighbor ISD-AS.
func (s *selection) passive(entries []*links.Link) map[addr.IA]*links.Link {
	out := make(map[addr.IA]*links.Link)
	for _, l := range entries {
		if l.State == links.StateEstablished && !l.Active() {
			out[l.NeighborIA] = l
		}
	}
	return out
}

// activate turns the candidate's link active, linking it in the active mode
// at once where the table holds no established entry for it. At the cap it
// first takes the victim the eviction picks against what the candidate gains
// on its price — drained, or retired where its verdict is down, for a down
// link carries nothing to drain; none qualifying means no activation: the
// cap bounds the active links at every instant. An activation that lands
// clears the candidate's backoff, and is recorded beside its verdict, and
// reported.
func (s *selection) activate(
	ctx context.Context,
	entries []*links.Link,
	neighbors map[addr.IA]*links.Link,
	ts []tier,
	samples map[addr.IA]sample,
	v *coordView,
	e target,
	admitted verdict,
) bool {

	limit := s.cfg.MaxLinks
	if limit == 0 {
		limit = MaxNeighbors
	}
	if activeLinks(entries) >= limit {
		gain := tierOf(ts, e.IA).gain(e.IA, samples[e.IA].bounds)
		victim := s.evict(neighbors, ts, samples, v, gain)
		if victim == nil {
			return false
		}
		up := s.linkUp(victim.IfID)
		leave := s.retire
		if up {
			leave = s.drain
		}
		if !leave(ctx, victim, evictedVerdict(e, admitted, victim, ts)) {
			return false
		}
		s.upLeft = s.upLeft || up
	}
	l := s.passive(entries)[e.IA]
	switch {
	case l == nil:
		if l = s.establish(ctx, e, admitted.why, links.ModeActive); l == nil || l.State != links.StateEstablished ||
			!l.Active() {
			return false
		}
	case !s.turn(ctx, l, links.ModeActive):
		return false
	}
	delete(s.promotionHolds, e.IA)
	s.backoff.Forget(e.IA)
	s.record(LinkPromoted, e.IA.String(), "", linkName(l.IfID), admitted)
	return true
}

// propose links the candidate in the proposed mode, so both ends' beaconers
// send the link's initial beaconing and the link's paths serve before it
// takes a slot, where the cap holds a free slot or a link the eviction would
// pick against what the candidate gains on its price: a proposal the cap
// could never turn active is not made. The link's delay is declared at once,
// from the candidate's direct side, for the initial beaconing carries it.
// The link's passive span counts from the proposal. A proposal that lands is
// recorded beside its verdict.
func (s *selection) propose(
	ctx context.Context,
	entries []*links.Link,
	neighbors map[addr.IA]*links.Link,
	ts []tier,
	samples map[addr.IA]sample,
	v *coordView,
	e target,
	why verdict,
) bool {

	limit := s.cfg.MaxLinks
	if limit == 0 {
		limit = MaxNeighbors
	}
	if activeLinks(entries) >= limit {
		gain := tierOf(ts, e.IA).gain(e.IA, samples[e.IA].bounds)
		if s.evict(neighbors, ts, samples, v, gain) == nil {
			return false
		}
	}
	l := s.establish(ctx, e, why.why, links.ModeProposed)
	if l == nil || l.State != links.StateEstablished {
		return false
	}
	if s.cfg.Latencies != nil {
		delay := samples[e.IA].direct / 2
		s.cfg.Latencies.Update(func(d bus.LinkLatencies) bus.LinkLatencies { return d.With(l.IfID, delay) })
	}
	s.spans[e.IA] = span{ifID: l.IfID, since: s.clock()}
	s.record(LinkProposed, e.IA.String(), "", linkName(l.IfID), why)
	return true
}

// promoteProposed turns active each proposed link that proves itself,
// whichever end proposed it, the fastest first, where the clusters allow it:
// its pairs' verdict holds in either priced case, or data crossed it in each
// of PromoteWindows windows. Both ends weigh the link, so a link the peer
// turned active since the window read the table is left as it stands. A
// promotion moves no path but those its initial beaconing brought, so it is
// no change of the window's, but one whose eviction took an up link, which
// ends the promotions: it reports whether one did.
func (s *selection) promoteProposed(
	ctx context.Context,
	entries []*links.Link,
	neighbors map[addr.IA]*links.Link,
	reachable []target,
	samples map[addr.IA]sample,
	ts []tier,
	v *coordView,
) bool {

	for _, e := range reachable {
		pr, ok := s.proposals[e.IA]
		if !ok || !s.allowed(v, e.IA) {
			continue
		}
		p := s.promotions[e.IA]
		var why verdict
		switch {
		case p.secondHeld:
			why = secondRouteVerdict(p)
		case p.beatenHeld:
			why = beatenVerdict(p)
		case pr.carried >= PromoteWindows:
			why = trafficVerdict(pr)
		default:
			continue
		}
		l, err := s.cfg.Store.ByNeighbor(ctx, e.IA)
		if err != nil {
			slog.Error("Selection reading the link store", "err", err)
			continue
		}
		if l == nil || l.Mode != links.ModeProposed {
			continue
		}
		if s.activate(ctx, entries, neighbors, ts, samples, v, e, why) && s.upLeft {
			return true
		}
	}
	return false
}

// drain turns an active link draining at both ends: no beacon crosses it
// from then, so the segments across it go stale within scion.StaleAfter, the
// leases on them move to fresh paths, and the link closes once its passive
// span ends; only the floor or a stranded tier turns it active meanwhile.
func (s *selection) drain(ctx context.Context, l *links.Link, v verdict) bool {
	if !s.turn(ctx, l, links.ModeDraining) {
		return false
	}
	s.drained(l, v)
	return true
}

// drained records the link's drain beside its verdict, and starts the
// link's holds over.
func (s *selection) drained(l *links.Link, v verdict) {
	delete(s.promotionHolds, l.NeighborIA)
	delete(s.retirementHolds, l.NeighborIA)
	s.record(LinkDrained, l.NeighborIA.String(), linkName(l.IfID), "", v)
}

// turn requests the established link again over its own one-hop path, the
// request asking the peer to hold it in the mode, retrying within the
// establishment's bound, and holds the link in the mode the reply names. An
// unanswered passive mode holds all the same, for a node may always stop
// beaconing; an unanswered activation changes nothing. It reports whether
// the link now holds the mode asked for.
func (s *selection) turn(ctx context.Context, l *links.Link, mode links.Mode) bool {
	rpcCtx, cancel := context.WithTimeout(ctx, EstablishTimeout)
	defer cancel()
	peer := &scion.Addr{IA: l.NeighborIA, Service: addr.SvcCS}
	held, answered := mode, false
	for {
		reply, err := s.cfg.Link.Link(rpcCtx, peer, l, mode)
		if err == nil {
			held, answered = links.Mode(reply.Mode), true
			break
		}
		if rpcCtx.Err() != nil || !loops.Sleep(rpcCtx, ConfirmRetryPause) {
			slog.Debug("The link request did not answer", "neighbor", l.NeighborIA, "err", err)
			break
		}
	}
	if !answered && mode == links.ModeActive {
		return false
	}
	if mode == links.ModeActive && held != links.ModeActive {
		slog.Info("The peer holds the link passive", "neighbor", l.NeighborIA, "interface", l.IfID)
	}
	return s.hold(ctx, l, held) && held == mode
}

// hold records the link in the mode; false when the store refused it.
func (s *selection) hold(ctx context.Context, l *links.Link, mode links.Mode) bool {
	if l.Mode == mode {
		return true
	}
	prev := l.Mode
	l.Mode = mode
	if err := s.cfg.Store.Update(ctx, l); err != nil {
		l.Mode = prev
		slog.Error("Recording a link's mode", "neighbor", l.NeighborIA, "err", err)
		return false
	}
	slog.Info("Link mode changed", "neighbor", l.NeighborIA, "interface", l.IfID,
		"mode", mode, "asked", "node")
	return true
}

// restoreFloor links the node to a dialable node in each directory a punch
// runs in where no up link of its reaches one, the link dormant: the
// dialable node there with the least round trip the window measured, the
// next one on a failure. The link then serves as the directory's reflector
// until it breaks, whatever faster node appears: a drain leaves it passive,
// and its span's end leaves it dormant while it is the directory's last
// reflector.
func (s *selection) restoreFloor(
	ctx context.Context,
	candidates []target,
	samples map[addr.IA]sample,
	view bus.Directory,
) {

	entries, err := s.cfg.Store.All(ctx)
	if err != nil {
		slog.Error("Selection reading the link store", "err", err)
		return
	}
	for _, sc := range view.Scopes() {
		if !slices.ContainsFunc(sc.Entries(), func(e bus.DirectoryEntry) bool { return !answers(e) }) ||
			len(reflectors(entries, s.linkUp, view, sc.ID())) > 0 {
			continue
		}
		var ranked []target
		for _, t := range candidates {
			if t.Scope == sc.ID() && !t.Reach.RendezvousUnanswered && samples[t.IA].direct > 0 &&
				!liveNeighbor(entries, t.IA) {
				ranked = append(ranked, t)
			}
		}
		slices.SortStableFunc(ranked, func(a, b target) int {
			return cmp.Compare(samples[a.IA].direct, samples[b.IA].direct)
		})
		for _, t := range ranked {
			if l := s.establish(ctx, t, "the directory's floor", links.ModeDormant); l != nil {
				s.record(LinkOpened, t.IA.String(), "", linkName(l.IfID),
					reachedVerdict("the directory's floor", samples[t.IA]))
				break
			}
		}
	}
}

// close acts on each passive link the node dialed whose span ended —
// passiveSpan since its proposal or the window that first found it passive,
// every path across it gone stale and its leases moved — a proposed link
// that did not turn active, a draining link, and any other: it retires the
// link, but the directory's last reflector, which it keeps dormant, for no
// path crosses it any longer. A proposed link that closes so backs its
// candidate off. A passive link a peer dialed is the peer's to close, as a
// link a peer dialed is the peer's to judge: here its verdict takes it once
// the peer's close silences it, so the floor link a node behind a NAT keeps
// to a dialable node stands at both ends. A link the window turned active or
// retired already is left as it is.
func (s *selection) close(ctx context.Context, passive map[addr.IA]*links.Link) {
	now := s.clock()
	for ia, l := range passive {
		sp, ok := s.spans[ia]
		if !ok || l.Active() || l.State != links.StateEstablished || !dialed(l) ||
			now.Sub(sp.since) < passiveSpan {
			continue
		}
		switch {
		case s.reflectors[ia] && l.Mode != links.ModeDormant:
			s.turn(ctx, l, links.ModeDormant)
		case s.reflectors[ia]:
		default:
			if l.Mode == links.ModeProposed {
				s.backoff.Tried(ia, time.Now())
			}
			s.retire(ctx, l, verdict{why: "its passive span ended"})
		}
	}
}

// reconcile asks again each peer whose directory entry, signed a window
// after the node found its link active, names no link to the node: the two
// ends hold different modes, an answer having been lost. A refusal turns
// the node's side to the mode the peer holds, and no answer turns it
// draining. A link down at either end decides nothing here; its verdict
// does.
func (s *selection) reconcile(ctx context.Context, neighbors map[addr.IA]*links.Link, view bus.Directory) {
	if s.activeSince == nil {
		s.activeSince = make(map[addr.IA]time.Time)
	}
	for ia := range s.activeSince {
		if _, ok := neighbors[ia]; !ok {
			delete(s.activeSince, ia)
		}
	}
	now := time.Now()
	for ia, l := range neighbors {
		since, ok := s.activeSince[ia]
		if !ok {
			s.activeSince[ia] = now
			continue
		}
		r, published, ok := reportOf(view, ia, s.cfg.IA)
		if !ok || r.IfID != 0 || !published.After(since.Add(SelectionInterval)) || !s.linkUp(l.IfID) {
			continue
		}
		if !s.turn(ctx, l, links.ModeActive) && (!l.Active() || s.hold(ctx, l, links.ModeDraining)) {
			s.drained(l, verdict{why: "its peer holds it passive"})
		}
	}
}

// reportOf returns what the signer's latest entry reports of the peer,
// beside when the signer signed it; false when no entry of the signer
// reports the peer.
func reportOf(view bus.Directory, signer, peer addr.IA) (bus.PeerReport, time.Time, bool) {
	var out bus.PeerReport
	var at time.Time
	found := false
	for _, sc := range view.Scopes() {
		for _, e := range sc.Entries() {
			if !e.IA.Equal(signer) || found && !e.Published.After(at) {
				continue
			}
			if i := slices.IndexFunc(e.Peers, func(r bus.PeerReport) bool { return r.IA.Equal(peer) }); i >= 0 {
				out, at, found = e.Peers[i], e.Published, true
			}
		}
	}
	return out, at, found
}
