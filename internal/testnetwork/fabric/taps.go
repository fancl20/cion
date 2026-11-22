package fabric

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// tap is one drawn impairment: the host pair it covers, the one-way time
// each direction's packets are held for, the mean of the extra time each
// packet is held beside it, and the fraction of the pair's packets
// dropped.
type tap struct {
	a, b     netip.Addr
	oneWay   time.Duration
	jitter   time.Duration
	fraction float64
}

// covers reports whether the packet's pair is the tap's, either direction.
func (t *tap) covers(src, dst netip.Addr) bool {
	return (src == t.a && dst == t.b) || (src == t.b && dst == t.a)
}

// hold returns how long the tap holds one packet of the pair: its one-way
// time, beside a draw from an exponential distribution of its jitter's
// mean — the time a queue adds, never less than none, mostly short and at
// times long.
func (t *tap) hold() time.Duration {
	if t.jitter == 0 {
		return t.oneWay
	}
	return t.oneWay + time.Duration(rand.ExpFloat64()*float64(t.jitter))
}

// drops reports whether one packet of the pair falls.
func (t *tap) drops() bool {
	if t.fraction >= 1 {
		return true
	}
	return t.fraction > 0 && rand.Float64() < t.fraction
}

// Delay draws a one-way delay for the pair, each direction's packets held
// the drawn time on the fabric's clock — the netem bands the stranded lab
// steered by pair. The returned lift removes the tap.
func (f *Fabric) Delay(a, b netip.Addr, oneWay time.Duration) func() {
	return f.draw(&tap{a: a, b: b, oneWay: oneWay})
}

// Jitter draws a varying delay for the pair: each packet, either direction,
// is held an extra time drawn from an exponential distribution of the
// given mean, as a queue holds it, and each direction's packets arrive in
// the order they were sent. The returned lift removes the tap.
func (f *Fabric) Jitter(a, b netip.Addr, mean time.Duration) func() {
	return f.draw(&tap{a: a, b: b, jitter: mean})
}

// Loss draws a loss for the pair, the fraction of its packets dropped in
// both directions — wholly at one, the blackhole and the cut. The returned
// lift removes the tap.
func (f *Fabric) Loss(a, b netip.Addr, fraction float64) func() {
	return f.draw(&tap{a: a, b: b, fraction: fraction})
}

// Blackhole drops both directions of the pair while it stands; the returned
// lift restores them.
func (f *Fabric) Blackhole(a, b netip.Addr) func() {
	return f.Loss(a, b, 1)
}

// Cut drops the pair's packets; the returned lift restores them.
func (f *Fabric) Cut(a, b netip.Addr) func() {
	return f.Loss(a, b, 1)
}

// filter is one drawn drop of a kind of packet: the direction it covers, and
// whether it drops a UDP datagram, by the datagram's payload.
type filter struct {
	src, dst netip.Addr
	match    func(payload []byte) bool
}

// DropWhere drops the UDP datagrams from src to dst whose payload match
// reports, the other datagrams of the direction and every one of the other
// direction carried as before: a loss that takes one kind of packet, as a
// line loses one flow's packets where another's cross. The returned lift
// removes the filter.
func (f *Fabric) DropWhere(src, dst netip.Addr, match func(payload []byte) bool) func() {
	flt := &filter{src: src, dst: dst, match: match}
	f.mtx.Lock()
	defer f.mtx.Unlock()
	f.filters = append(f.filters, flt)
	return func() {
		f.mtx.Lock()
		defer f.mtx.Unlock()
		f.filters = slices.DeleteFunc(f.filters, func(x *filter) bool { return x == flt })
	}
}

// filtered reports whether a filter drops the packet from src to dst.
func (f *Fabric) filtered(src, dst netip.Addr, pkt []byte) bool {
	ip := header.IPv4(pkt)
	if ip.TransportProtocol() != header.UDPProtocolNumber ||
		len(pkt) < int(ip.HeaderLength())+header.UDPMinimumSize {
		return false
	}
	payload := udpOf(pkt).Payload()
	f.mtx.Lock()
	defer f.mtx.Unlock()
	return slices.ContainsFunc(f.filters, func(flt *filter) bool {
		return flt.src == src && flt.dst == dst && flt.match(payload)
	})
}

// draw enters a tap into the fabric's set.
func (f *Fabric) draw(t *tap) func() {
	f.mtx.Lock()
	defer f.mtx.Unlock()
	f.taps = append(f.taps, t)
	return func() {
		f.mtx.Lock()
		defer f.mtx.Unlock()
		f.taps = slices.DeleteFunc(f.taps, func(x *tap) bool { return x == t })
	}
}

// shape takes a packet of size bytes onto its source's uplink, when one
// carries the source and not the destination, then onto its direction's path
// line, when one is drawn, and reads the taps covering its pair, reporting
// whether the packet falls and how long the lines and the pair's taps hold
// it in sum: the path line takes it as it leaves the uplink, and the taps
// hold it from its departure from both. A jittered direction keeps its
// packets in order: each is held at least until just after the one before
// it.
func (f *Fabric) shape(src, dst netip.Addr, size int) (drop bool, delay time.Duration) {
	f.mtx.Lock()
	defer f.mtx.Unlock()
	now := f.clock.NowMonotonic()
	if u := f.uplinks[src]; u != nil && !u.hosts[dst] {
		held, ok := u.depart(now, size)
		if !ok {
			return true, 0
		}
		delay = held
	}
	if p := f.pathLines[[2]netip.Addr{src, dst}]; p != nil {
		held, ok := p.depart(now.Add(delay), size)
		if !ok {
			return true, 0
		}
		delay += held
	}
	jittered := false
	for _, t := range f.taps {
		if !t.covers(src, dst) {
			continue
		}
		if t.drops() {
			drop = true
		}
		delay += t.hold()
		jittered = jittered || t.jitter > 0
	}
	if drop || !jittered {
		return drop, delay
	}
	due := now.Add(delay)
	dir := [2]netip.Addr{src, dst}
	if last, ok := f.due[dir]; ok && !due.After(last) {
		due = last.Add(time.Nanosecond)
	}
	f.due[dir] = due
	return false, due.Sub(now)
}
