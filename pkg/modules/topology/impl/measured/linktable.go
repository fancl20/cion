package measured

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/scionproto/scion/pkg/addr"

	"github.com/fancl20/cion/pkg/modules/links"
)

// attempts bounds how often a change reads the link again: another writer
// landing under it has the change read the link afresh, and three readings
// suffice for a table a handful of loops write.
const attempts = 3

// errGone reports an interface ID the table holds no link of.
var errGone = errors.New("the table holds no link with the interface ID")

// linkTable writes the neighbor table. Every change to a stored link goes
// through it, and each lands on the link as the table holds it at the time:
// a writer names the change it decided and never the link, so nothing it read
// earlier is written over what another writer made of the link since. One
// change stands beneath the transitions, a read and the store's one
// replacement, its compare-and-swap:
//
//   - change applies a change to the link as the table holds it, the change
//     deciding on that link whether it applies. A fact learned of the link —
//     an address, a mode, a confirmation — applies whatever else the link does,
//     and a writer landing between the read and the write only has the change
//     read the link again. A change decided on the link as a caller read it
//     refuses once the link no longer stands so, and what it refuses on it
//     decides in the same step as its write.
//   - changeIf is that change for a caller that decides on the whole link as it
//     read it: the change applies only while nothing of the link changed since
//     the read, answering links.ErrChanged otherwise.
//
// Two facts of a link's lifecycle are stated once, as changes the transitions
// and the landings compose: establishing, the peer standing behind the link,
// and retiring, the link withdrawn.
//
// A change that leaves the link as it stands writes nothing, and a change to
// an interface ID the table holds no link of is an error.
type linkTable struct {
	store links.DB
}

// Each component that writes the table reaches it through one table.
func (r *Rendezvous) table() linkTable  { return linkTable{r.cfg.Store} }
func (s *LinkService) table() linkTable { return linkTable{s.Store} }
func (s *selection) table() linkTable   { return linkTable{s.cfg.Store} }
func (z *Provider) table() linkTable    { return linkTable{z.env.Store} }

// insert stores a new link, as the store admits it.
func (t linkTable) insert(ctx context.Context, l *links.Link) error {
	return t.store.Insert(ctx, l)
}

// entry returns the stored link of the interface ID, a retired one included,
// and nil for none.
func (t linkTable) entry(ctx context.Context, ifID uint16) (*links.Link, error) {
	entries, err := t.store.All(ctx)
	if err != nil {
		return nil, err
	}
	for _, l := range entries {
		if l.IfID == ifID {
			return l, nil
		}
	}
	return nil, nil
}

// change applies change to the link of the interface ID as the table holds
// it, and returns the link as it stands after: the changed link, or the
// standing one where the change left it as it was. change refuses on the link
// as it holds it by answering an error, which change returns with the link
// left as it stands. The table's rules refuse a change as they refuse an
// insert.
func (t linkTable) change(ctx context.Context, ifID uint16, change func(*links.Link) error) (*links.Link, error) {
	for range attempts {
		current, err := t.entry(ctx, ifID)
		if err != nil {
			return nil, err
		}
		if current == nil {
			return nil, fmt.Errorf("interface %d: %w", ifID, errGone)
		}
		next := *current
		if err := change(&next); err != nil {
			return nil, err
		}
		if next.Unchanged(current) {
			return current, nil
		}
		err = t.store.CompareAndSwap(ctx, current, &next)
		if err == nil {
			return &next, nil
		}
		if !errors.Is(err, links.ErrChanged) {
			return nil, err
		}
	}
	return nil, fmt.Errorf("interface %d: %w", ifID, links.ErrChanged)
}

// changeIf applies change to the link only while it is still read, and
// returns the link as it stands after: links.ErrChanged answers a link
// another writer changed since the caller read it. The table's rules refuse a
// change as they refuse an insert.
func (t linkTable) changeIf(
	ctx context.Context, read *links.Link, change func(*links.Link) error,
) (*links.Link, error) {
	return t.change(ctx, read.IfID, func(cur *links.Link) error {
		if !cur.Unchanged(read) {
			return links.ErrChanged
		}
		return change(cur)
	})
}

// establishing records the peer standing behind the link, which it does by an
// exchange the channel authenticated alone: its confirmation's reply, or its
// own request. The link turns established, a retirement it held ended — the
// peer's link being established and serving.
func establishing(cur *links.Link) error {
	cur.State = links.StateEstablished
	cur.Retired = time.Time{}
	return nil
}

// retiring withdraws the link: it turns retired, stamped now. A retired link
// withdrawn again stands as it is, a timestamp being all that would change.
func retiring(cur *links.Link) error {
	cur.State = links.StateRetired
	cur.Retired = time.Now()
	return nil
}

// peerSide is the peer's side of a link as its establishment taught it: the
// link's address at the peer, the peer's interface ID of the link, and the
// mode the link holds at the peer. A zero address leaves the address the
// link records.
type peerSide struct {
	remote     netip.AddrPort
	remoteIfID uint16
	mode       links.Mode
}

// establish records the peer's confirmation that it stands behind the link:
// the link turns established, with the peer's side — its interface, its mode,
// and its address where the reply names a valid one.
func (t linkTable) establish(ctx context.Context, ifID uint16, side peerSide) (*links.Link, error) {
	return t.change(ctx, ifID, func(cur *links.Link) error {
		cur.RemoteIfID = side.remoteIfID
		cur.Mode = side.mode
		if side.remote.IsValid() {
			cur.Remote = side.remote
		}
		return establishing(cur)
	})
}

// seed records where the peer's link is, and the peer's interface ID of it,
// as the link's punch taught them ahead of the confirm. The link's state
// stands.
func (t linkTable) seed(ctx context.Context, ifID uint16, remote netip.AddrPort, remoteIfID uint16) (*links.Link, error) {
	return t.change(ctx, ifID, func(cur *links.Link) error {
		cur.Remote = remote
		cur.RemoteIfID = remoteIfID
		return nil
	})
}

// rendezvous records what a rendezvous reply taught of the link — the neighbor
// it answered for, where its link is, and its interface ID of the link — which
// no one authenticates. The reply aims a link that stands unproven: a
// candidate, or one retired meanwhile, which takes the facts and stays
// retired. A link the table holds established refuses it, answering
// links.ErrChanged, for no message no one authenticates re-aims an established
// link: its locator moves by its confirm and its punch alone.
func (t linkTable) rendezvous(
	ctx context.Context, ifID uint16, neighbor addr.IA, remote netip.AddrPort, remoteIfID uint16,
) (*links.Link, error) {
	return t.change(ctx, ifID, func(cur *links.Link) error {
		if cur.State == links.StateEstablished {
			return links.ErrChanged
		}
		cur.NeighborIA, cur.Remote, cur.RemoteIfID = neighbor, remote, remoteIfID
		return nil
	})
}

// follow stands a candidate's locator on the source its own link observes the
// peer at. Arriving packets aim a link that stands unproven alone, so a link
// the table holds established or retired refuses it, answering
// links.ErrChanged: an established link's locator moves by its confirm and
// its punch alone.
func (t linkTable) follow(ctx context.Context, ifID uint16, observed netip.AddrPort) (*links.Link, error) {
	return t.change(ctx, ifID, func(cur *links.Link) error {
		if cur.State != links.StateCandidate {
			return links.ErrChanged
		}
		cur.Remote = observed
		return nil
	})
}

// hold stands the link in the mode. A retired link stands as it is, and the
// link returned names the mode it holds.
func (t linkTable) hold(ctx context.Context, ifID uint16, mode links.Mode) (*links.Link, error) {
	return t.change(ctx, ifID, func(cur *links.Link) error {
		if cur.Live() {
			cur.Mode = mode
		}
		return nil
	})
}

// retire withdraws the link as the table holds it and returns the link as it
// stands after: a live link turns retired, and a retired one stands as it is,
// its retirement being a timestamp the table never writes.
func (t linkTable) retire(ctx context.Context, ifID uint16) (*links.Link, error) {
	return t.change(ctx, ifID, retiring)
}
