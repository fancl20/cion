package gateway

import (
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/scionproto/scion/pkg/addr"
)

// flow is what tells one flow's packets from another's: the protocol, the
// device's address and the internet destination's, and the ports where the
// protocol has them — an echo exchange holds its identifier in the device's
// port and no peer port.
type flow struct {
	protocol uint8
	device   netip.Addr
	peer     netip.Addr
	// devicePort and peerPort are the device's port and the destination's;
	// an echo's identifier stands in the device's.
	devicePort, peerPort uint16
}

// row is what the gateway remembers of a flow: the exit its first packet
// was given, and when a packet of the flow last crossed. Later packets take
// that exit, for another would show the peer a new source address, and only
// an answer from its range reaches the device.
type row struct {
	exit addr.IA
	last atomic.Int64
}

// pin returns the exit the flow's packets take — the one its first packet
// was given, opening the row then — and reports false at the row bound,
// where no flow opens.
func (a *App) pin(f flow, exit addr.IA) (addr.IA, bool) {
	a.mtx.Lock()
	defer a.mtx.Unlock()
	if r, ok := a.rows[f]; ok {
		r.last.Store(time.Now().UnixNano())
		return r.exit, true
	}
	if len(a.rows) >= a.bound {
		return 0, false
	}
	a.rows[f] = &row{exit: exit}
	a.rows[f].last.Store(time.Now().UnixNano())
	return exit, true
}

// answer returns the exit whose range an answer to the flow must come from,
// and reports false for a flow no device of the site opened or the gateway
// forgot. It leaves the row untouched: a packet its range refuses is no word
// of the flow's, and must not keep the row alive.
func (a *App) answer(f flow) (addr.IA, bool) {
	a.mtx.Lock()
	defer a.mtx.Unlock()
	r, ok := a.rows[f]
	if !ok {
		return 0, false
	}
	return r.exit, true
}

// touch marks the row as spoken to, as a device's packet does: an answer
// its exit's range admits is the flow speaking.
func (a *App) touch(f flow) {
	a.mtx.Lock()
	defer a.mtx.Unlock()
	if r, ok := a.rows[f]; ok {
		r.last.Store(time.Now().UnixNano())
	}
}

// expire forgets the rows silent past the idle bound.
func (a *App) expire(now time.Time) {
	a.mtx.Lock()
	defer a.mtx.Unlock()
	for f, r := range a.rows {
		if now.Sub(time.Unix(0, r.last.Load())) > a.idle {
			delete(a.rows, f)
		}
	}
}

// rowCount returns the flows whose rows stand.
func (a *App) rowCount() int {
	a.mtx.Lock()
	defer a.mtx.Unlock()
	return len(a.rows)
}
