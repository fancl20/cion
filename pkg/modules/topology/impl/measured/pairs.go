package measured

import (
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/scionproto/scion/pkg/addr"

	"github.com/fancl20/cion/pkg/libs/evidence"
	"github.com/fancl20/cion/pkg/libs/scion"
	"github.com/fancl20/cion/pkg/libs/segment"
	"github.com/fancl20/cion/pkg/libs/underlay"
	"github.com/fancl20/cion/pkg/modules/links"
)

// PairsPerWindow is the echo pairs a window sends over each passive link the
// node dialed: seven, so that the fourteenth answered pair, the least an
// 80th percentile's upper bound rests on at scion.BoundConfidence, comes in
// the link's second window. The window that proposes a link sends twice as
// many, so that it weighs the link itself.
const PairsPerWindow = 7

// pairsKind is the estimate a link's pairs read each side by: the 80th
// percentile of the pairs of the last passive span, bounded at
// scion.BoundConfidence.
var pairsKind = evidence.Kind{Quantile: 0.8, Confidence: scion.BoundConfidence, Span: passiveSpan}

// passiveSpan is how long a passive link the node dialed lasts, unless it
// turns active or serves the directory's floor: scion.StaleAfter, in which
// every segment across a link that turned passive goes stale, and one
// window, in which the leases on them move.
const passiveSpan = scion.StaleAfter + SelectionInterval

// The backoff of a peer whose passive link closed, or whose activation the
// peer refused: the first wait is one passive span, each later one
// doubling, up to an hour.
const (
	PromotionBackoff    = passiveSpan
	PromotionBackoffMax = time.Hour
)

// pairs is a passive link's own evidence: the outcomes of the echoes the
// windows of the last passive span sent over the link and over the route it
// is weighed against, in pairs, oldest first, beside the route's transit
// charge at the last pairs. Unrouted reports that the last window found no
// route to pair the link with: no clean route to the peer avoids the link.
type pairs struct {
	link, route []heard
	charge      time.Duration
	unrouted    bool
}

// add appends a window's pairs, dropping the pairs older than a passive
// span.
func (pr *pairs) add(link, route []heard, charge time.Duration) {
	pr.link, pr.route, pr.charge = append(pr.link, link...), append(pr.route, route...), charge
	if len(pr.link) == 0 {
		return
	}
	cut := pr.link[len(pr.link)-1].at.Add(-passiveSpan)
	old := 0
	for old < len(pr.link) && old < len(pr.route) && pr.link[old].at.Before(cut) {
		old++
	}
	pr.link, pr.route = pr.link[old:], pr.route[old:]
}

// span is a passive link's span: the link's interface, which tells it from
// a later link to the same peer, when the span began on the holds' clock,
// and whether the link is the proposal of a promotion the node announced,
// which stays announced while it stands.
type span struct {
	ifID     uint16
	since    time.Time
	proposed bool
}

// standing reports whether the node's announced promotion of the peer
// stands on the passive link it proposed.
func (s *selection) standing(ia addr.IA) bool {
	return s.spans[ia].proposed
}

// track keeps the records of each passive link the node dialed: its span,
// from the window that first found it passive, and its pairs. A record
// starts the first window a link reads so, and goes once the link no longer
// does, or another link to the peer replaces it. A link's first pairs start
// its promotion's hold over. A proposal whose record goes before its span
// ends, its link gone without turning active, withdraws its announcement. A
// passive link the peer dialed is the peer's to pair, promote, and close,
// and keeps no record here.
func (s *selection) track(neighbors, passive map[addr.IA]*links.Link) {
	if s.spans == nil {
		s.spans = make(map[addr.IA]span)
		s.pairs = make(map[addr.IA]*pairs)
	}
	for ia, sp := range s.spans {
		if l, ok := passive[ia]; ok && l.IfID == sp.ifID {
			continue
		}
		if n := neighbors[ia]; sp.proposed && (n == nil || n.IfID != sp.ifID) {
			s.withdrawProposal(ia, "its link closed")
		}
		delete(s.spans, ia)
		delete(s.pairs, ia)
	}
	for ia, l := range passive {
		if _, ok := s.spans[ia]; ok || !dialed(l) {
			continue
		}
		s.spans[ia] = span{ifID: l.IfID, since: s.clock()}
		s.pairs[ia] = new(pairs)
		delete(s.promotionHolds, ia)
	}
}

// withdrawProposal records the withdrawal of the promotion a proposal stood
// for, beside why, and stops pursuing it.
func (s *selection) withdrawProposal(ia addr.IA, why string) {
	if s.coord.promote == ia {
		s.coord.promote = 0
	}
	s.record(PromotionWithdrawn, ia.String(), "", "", verdict{why: why})
}

// pair sends the window's pairs over a passive link: PairsPerWindow times,
// an echo to the peer over the link and one over its paired route, back to
// back, so that a queue in the node's own line, and its losses, reach both
// alike. A peer no resolution names a host of pairs nothing this window,
// one no route reaches marks its pairs unrouted, and a link that keeps no
// pairs, one the peer dialed, sends none.
func (s *selection) pair(ctx context.Context, l *links.Link, sm sample) {
	pr := s.pairs[l.NeighborIA]
	if pr == nil {
		return
	}
	route := s.pairedRoute(sm.candidates, l.IfID)
	pr.unrouted = route == nil
	if s.pairFn != nil {
		pr.add(s.pairFn(l, sm))
		return
	}
	if route == nil || route.Path == nil || s.cfg.Conn == nil {
		return
	}
	host, ok := s.peerHost(ctx, l.NeighborIA)
	if !ok {
		return
	}
	at := netip.AddrPortFrom(host, underlay.EndhostPort)
	over := &scion.Addr{IA: l.NeighborIA, Addr: at}
	along := &scion.Addr{IA: l.NeighborIA, Addr: at, Path: route.Path}
	stop := context.AfterFunc(ctx, func() { _ = s.cfg.Conn.SetReadDeadline(time.Now()) })
	defer stop()
	var link, path []heard
	for seq := range uint16(PairsPerWindow) {
		byLink, ok := s.echoOnce(ctx, over, 2*seq)
		if !ok {
			break
		}
		byPath, ok := s.echoOnce(ctx, along, 2*seq+1)
		if !ok {
			break
		}
		link, path = append(link, byLink), append(path, byPath)
	}
	pr.add(link, path, route.Charge())
}

// echoOnce sends one echo to the destination and returns its outcome, lost
// when no answer came within ProbeWait; false when the context ended first,
// which records nothing.
func (s *selection) echoOnce(ctx context.Context, dst *scion.Addr, seq uint16) (heard, bool) {
	if err := s.cfg.Conn.SetReadDeadline(time.Now().Add(ProbeWait)); err != nil || ctx.Err() != nil {
		return heard{}, false
	}
	sent := time.Now()
	if err := s.cfg.Conn.WriteEchoRequestTo(dst, seq, nil); err != nil {
		return heard{at: sent, lost: true}, true
	}
	_, _, err := s.cfg.Conn.ReadEchoReply(seq)
	if ctx.Err() != nil {
		return heard{}, false
	}
	return heard{at: sent, rtt: time.Since(sent), lost: err != nil}, true
}

// pairedRoute returns the route the pairs over the link of the interface
// pair the link with: of the peer's clean routes that avoid the link, for
// a path across the link is no alternative to it, the cheapest by offer
// charged its transit penalty, else, none offering, the freshest, which
// the pairs measure themselves; nil when no clean route avoids the link.
func (s *selection) pairedRoute(routes []scion.Candidate, ifID uint16) *scion.Candidate {
	var cheapest, freshest *scion.Candidate
	var least time.Duration
	for i := range routes {
		c := &routes[i]
		if !s.clean(c) || slices.ContainsFunc(c.Links, func(link segment.LinkID) bool {
			return link.IA.Equal(s.cfg.IA) && link.IfID == ifID
		}) {
			continue
		}
		if freshest == nil || c.Fresh.After(freshest.Fresh) {
			freshest = c
		}
		if c.OfferEvidence.Answered == 0 {
			continue
		}
		if price := c.OfferEvidence.Value + c.Charge(); cheapest == nil || price < least {
			cheapest, least = c, price
		}
	}
	if cheapest != nil {
		return cheapest
	}
	return freshest
}

// estimates returns what the pairs give at now: the link's estimate, and
// the route's, charged its transit penalty, each over the pairs of the last
// passive span.
func (pr *pairs) estimates(now time.Time) (link, route evidence.Estimate) {
	return pairsKind.Of(samplesOf(pr.link), now), pairsKind.Of(samplesOf(pr.route), now).Add(pr.charge)
}

// samplesOf returns the outcomes as the estimates read them.
func samplesOf(hs []heard) []evidence.Sample {
	out := make([]evidence.Sample, len(hs))
	for i, h := range hs {
		out[i] = evidence.Sample{At: h.at, RTT: h.rtt, Lost: h.lost}
	}
	return out
}
