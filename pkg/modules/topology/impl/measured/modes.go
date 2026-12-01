package measured

import (
	"cmp"
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/scionproto/scion/pkg/addr"

	"github.com/fancl20/cion/pkg/libs/bus"
	"github.com/fancl20/cion/pkg/libs/evidence"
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

// propose links the candidate passive, where the cap holds a free slot or a
// link the eviction would pick against what the candidate gains on its
// price — a link the cap could never turn active is not opened — and turns
// the link active in the same window once its pairs confirm the promotion.
// The link's delay is declared at once, from the candidate's direct side as
// sample.declared reads it, for its beacons carry it once it turns active. The window sends the
// link's first pairs, twice PairsPerWindow, the least an 80th percentile's
// upper bound rests on at scion.BoundConfidence, and weighs the link on
// them: a verdict better in either priced case turns it active, for the
// binding requests that proposed it held their verdict already; pairs no
// route pairs confirm nothing. A link its pairs do not confirm stays
// passive: from the next window it is weighed as any passive link the node
// dialed, and its passive span counts from the proposal; the proposal of an
// announced promotion stands, the promotion announced while the span lasts.
// A proposal that lands is recorded beside its verdict, but one that lands
// on the link the peer's own request opened first, which the node did not
// dial, leaves the link to the peer.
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
	l := s.establish(ctx, e, why.why, links.ModePassive)
	if l == nil || l.State != links.StateEstablished {
		return false
	}
	if !dialed(l) {
		return true
	}
	if s.cfg.Latencies != nil {
		delay := samples[e.IA].declared()
		s.cfg.Latencies.Update(func(d bus.LinkLatencies) bus.LinkLatencies { return d.With(l.IfID, delay) })
	}
	s.spans[e.IA] = span{ifID: l.IfID, since: s.clock(), proposed: s.coord.promote == e.IA}
	s.pairs[e.IA] = new(pairs)
	delete(s.promotionHolds, e.IA)
	for range 2 {
		s.pair(ctx, l, samples[e.IA])
	}
	s.record(LinkProposed, e.IA.String(), "", linkName(l.IfID), why)
	if s.pairs[e.IA].unrouted {
		return true
	}
	s.weighPromotion(e.IA, samples, ts)
	p := s.promotions[e.IA]
	entries = append(slices.Clone(entries), l)
	switch {
	case p.second == evidence.Better:
		s.activate(ctx, entries, neighbors, ts, samples, v, e, secondRouteVerdict(p))
	case p.beaten == evidence.Better:
		s.activate(ctx, entries, neighbors, ts, samples, v, e, beatenVerdict(p))
	}
	return true
}

// drain turns an active link passive at both ends: no beacon crosses it
// from then, so the segments across it go stale within scion.StaleAfter, the
// leases on them move to fresh paths, and its dialer closes it once its
// passive span ends.
func (s *selection) drain(ctx context.Context, l *links.Link, v verdict) bool {
	if !s.turn(ctx, l, links.ModePassive) {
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
// beaconing; an unanswered activation changes nothing. An activation the
// peer refuses backs the peer off, so the priced cases ask it again only
// once the backoff allows. It reports whether the link now holds the mode
// asked for.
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
		s.backoff.Tried(l.NeighborIA, time.Now())
	}
	return s.hold(ctx, l, held) && held == mode
}

// hold stands the link in the mode as the table holds it, the entry read
// before the request aside; false when the store refused it or the link is
// retired, which holds no mode and stands as it is. The entry handed back
// holds the mode the table holds the link in, logged where that moved from
// the mode the caller held it for.
func (s *selection) hold(ctx context.Context, l *links.Link, mode links.Mode) bool {
	landed, err := s.table().hold(ctx, l.IfID, mode)
	if err != nil {
		slog.Error("Recording a link's mode", "neighbor", l.NeighborIA, "err", err)
		return false
	}
	stood := l.Mode
	l.Mode = landed.Mode
	if stood != l.Mode {
		slog.Info("Link mode changed", "neighbor", l.NeighborIA, "interface", l.IfID,
			"mode", l.Mode, "asked", "node")
	}
	return landed.Live() && landed.Mode == mode
}

// restoreFloor links the node to a dialable node in each directory a punch
// runs in where no up link of its reaches one, the link passive: the
// dialable node there with the least round trip the window measured, the
// next one on a failure. The link then serves as the directory's reflector
// until it breaks, whatever faster node appears: a drain leaves it passive,
// and its span's end leaves it standing while it is the directory's last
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
			if l := s.establish(ctx, t, "the directory's floor", links.ModePassive); l != nil {
				s.record(LinkOpened, t.IA.String(), "", linkName(l.IfID),
					reachedVerdict("the directory's floor", samples[t.IA]))
				break
			}
		}
	}
}

// close retires each passive link the node dialed whose span ended —
// passiveSpan since its proposal or the window that first found it passive,
// every path across it gone stale and its leases moved — but the
// directory's last reflector, which it keeps, for no path crosses it any
// longer; a link that closes so backs its peer off. A passive link a peer
// dialed is the peer's to close, as a link a peer dialed is the peer's to
// judge: here its verdict takes it once the peer's close silences it, so
// the floor link a node behind a NAT keeps to a dialable node stands at
// both ends. A link the window turned active or retired already is left as
// it is. A proposal's announcement ends with its span, whether its link
// closes or stays.
func (s *selection) close(ctx context.Context, passive map[addr.IA]*links.Link) {
	now := s.clock()
	for ia, l := range passive {
		sp, ok := s.spans[ia]
		if !ok || l.Active() || l.State != links.StateEstablished || now.Sub(sp.since) < passiveSpan {
			continue
		}
		if sp.proposed {
			sp.proposed = false
			s.spans[ia] = sp
			s.withdrawProposal(ia, "its passive span ended")
		}
		if s.reflectors[ia] {
			continue
		}
		s.backoff.Tried(ia, time.Now())
		s.retire(ctx, l, verdict{why: "its passive span ended"})
	}
}

// reconcile asks again each peer whose directory entry, signed a window
// after the node found its link active, names no link to the node: the two
// ends hold different modes, an answer having been lost. A refusal turns
// the node's side to the mode the peer holds, and no answer turns it
// passive. A link down at either end decides nothing here; its verdict
// does. Each link is read again before its peer is asked: a drain the peer
// asked for while the window probed holds it passive already, the two ends
// agreeing, and a link that replaced it meanwhile waits for a window of its
// own.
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
		current, err := s.cfg.Store.ByNeighbor(ctx, ia)
		if err != nil {
			slog.Error("Selection reading the link store", "err", err)
			return
		}
		if current == nil || current.IfID != l.IfID || !current.Active() {
			continue
		}
		if !s.turn(ctx, current, links.ModeActive) &&
			(!current.Active() || s.hold(ctx, current, links.ModePassive)) {
			s.drained(current, verdict{why: "its peer holds it passive"})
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
