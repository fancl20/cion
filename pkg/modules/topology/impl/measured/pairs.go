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

// PairsPerWindow is the echo pairs a window sends over each passive link:
// seven, so that the fourteenth answered pair, the least an 80th
// percentile's upper bound rests on at scion.BoundConfidence, comes in the
// link's second window.
const PairsPerWindow = 7

// pairsKind is the estimate a link's pairs read each side by: the 80th
// percentile of the pairs of the last passive span, bounded at
// scion.BoundConfidence.
var pairsKind = evidence.Kind{Quantile: 0.8, Confidence: scion.BoundConfidence, Span: passiveSpan}

// passiveSpan is how long a passive link the node dialed lasts, unless it
// turns active or serves the directory's floor: scion.StaleAfter, in which
// every segment across a link that turned passive or carried initial
// beaconing goes stale, and one window, in which the leases on them move.
const passiveSpan = scion.StaleAfter + SelectionInterval

// The backoff of a candidate whose proposed link closed without turning
// active: the first wait is one passive span, each later one doubling, up
// to an hour.
const (
	ProposalBackoff    = passiveSpan
	ProposalBackoffMax = time.Hour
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

// proposal is a proposed link's traffic, whichever end proposed it: the
// windows in a row data crossed it, and when the last window looked.
type proposal struct {
	carried int
	checked time.Time
}

// span is a passive link's span: the link's interface, which tells it from
// a later link to the same peer, and when the span began on the holds'
// clock.
type span struct {
	ifID  uint16
	since time.Time
}

// track keeps each passive link's records: its span, from the window that
// first found it passive; its pairs, but a draining link's; and the traffic
// of a proposed link, whichever end proposed it. A record starts the first
// window a link reads so, and goes once the link no longer does, or another
// link to the peer replaces it. A link's first pairs start its promotion's
// hold over.
func (s *selection) track(passive map[addr.IA]*links.Link) {
	if s.spans == nil {
		s.spans = make(map[addr.IA]span)
		s.pairs = make(map[addr.IA]*pairs)
		s.proposals = make(map[addr.IA]*proposal)
	}
	for ia, sp := range s.spans {
		if l, ok := passive[ia]; !ok || l.IfID != sp.ifID {
			delete(s.spans, ia)
			delete(s.pairs, ia)
			delete(s.proposals, ia)
		}
	}
	for ia := range s.proposals {
		if passive[ia].Mode != links.ModeProposed {
			delete(s.proposals, ia)
		}
	}
	for ia, l := range passive {
		if _, ok := s.spans[ia]; !ok {
			s.spans[ia] = span{ifID: l.IfID, since: s.clock()}
		}
		if l.Mode == links.ModeDraining {
			continue
		}
		if _, ok := s.pairs[ia]; !ok {
			s.pairs[ia] = new(pairs)
			delete(s.promotionHolds, ia)
		}
		if _, ok := s.proposals[ia]; !ok && l.Mode == links.ModeProposed {
			s.proposals[ia] = &proposal{checked: time.Now()}
		}
	}
}

// carry reads each proposed link's traffic this window: data crossed it
// since the last window looked lengthens its run of windows, and none ends
// the run. Without the data plane's record, no traffic proves a link.
func (s *selection) carry(passive map[addr.IA]*links.Link) {
	if s.cfg.Crossed == nil {
		return
	}
	now := time.Now()
	for ia, p := range s.proposals {
		l, ok := passive[ia]
		if !ok {
			continue
		}
		if s.cfg.Crossed(l.IfID).After(p.checked) {
			p.carried++
		} else {
			p.carried = 0
		}
		p.checked = now
	}
}

// pair sends the window's pairs over a passive link: PairsPerWindow times,
// an echo to the peer over the link and one over its paired route, back to
// back, so that a queue in the node's own line, and its losses, reach both
// alike. A peer no resolution names a host of pairs nothing this window,
// one no route reaches marks its pairs unrouted, and a link that keeps no
// pairs, a draining one, sends none.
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
