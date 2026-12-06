package wireguard

import (
	"fmt"
	"net/netip"
	"sync"

	"github.com/scionproto/scion/pkg/addr"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// route is one destination entry: packets for destinations matched by the
// prefix go to the device on its pipe.
type route struct {
	prefix netip.Prefix
	dst    *pipe
}

// claim is one prefix of the node's own range a gateway claims: the packets
// for the addresses it covers go to its intake, whichever way they arrived.
type claim struct {
	prefix  netip.Prefix
	deliver func(pkt []byte)
}

// Router is the overlay routing surface the application lends a resident
// service application: Route carries a plaintext packet the service produced
// toward its overlay destination, Deliver installs one address the service
// serves on — the router handing packets addressed to it to the delivery —
// and DeliverDefault installs the delivery of the packets for the internet,
// each for as long as the returned function stands uncalled. The egress and
// the gateway applications borrow it, the way the coordination application
// borrows the store.
type Router interface {
	// Route sends one plaintext packet the service produced — a reply or a
	// relay — on by its destination. A directory host's tailnet address
	// enters the host device, whose peer table picks the session; a host of
	// this node's enters it at its address of the network too, while any
	// other address of the network rides to the node whose range holds it,
	// the way a forwarded packet goes short of the internet. A packet is
	// dropped when it exceeds the overlay MTU or nothing claims its
	// destination. It never takes the default.
	Route(pkt []byte)
	// Deliver hands packets addressed to addr to deliver; the returned
	// function uninstalls the delivery, the address counting unroutable
	// again once it runs. The delivery is address-exact, never a covering
	// prefix.
	Deliver(addr netip.Addr, deliver func(pkt []byte)) func()
	// DeliverDefault hands the egress the packets for the internet: those the
	// host device decrypted for an IPv4 destination outside the tailnet or
	// an IPv6 destination outside the network, and those any device
	// decrypted for the node's own range of the network — a client naming
	// the node its exit. The returned function uninstalls the delivery,
	// those destinations counting unroutable again once it runs. A mesh
	// device's packets take it for the node's own range alone, and an
	// address a claim covers never.
	DeliverDefault(deliver func(pkt []byte)) func()
	// Claim installs the delivery of a site's addresses: the packets for an
	// address of the node's own range of the network that prefix covers go
	// to deliver — the gateway's intake — whichever way they arrived, a
	// device's decryption and the node's own egress's answer alike, in
	// place of the default delivery. The returned function uninstalls the
	// claim. A prefix of another network than the node's own range refuses,
	// and nothing is installed.
	Claim(prefix netip.Prefix, deliver func(pkt []byte)) (undo func(), err error)
	// Carry sends one packet a gateway translated for a site's device, the
	// way a packet a device decrypted goes: to the node whose range of the
	// network its destination names, over its mesh tunnel, or to the default
	// delivery when the range is the node's own — the egress beside the
	// gateway. It reports whether something took the packet — a tunnel, the
	// default delivery, or a claim. One that exceeds the overlay MTU is
	// dropped, counting dropped; one that names an address of the node's own
	// range with no default delivery standing, or a range no device holds,
	// is dropped too, counting unroutable.
	Carry(pkt []byte) bool
}

// router moves plaintext packets between the devices' pipes by destination
// and by arrival: each owned host's address to the host device, each
// installed service's address to its delivery, the node's own range of the
// network to the gateway that claims the address and, unclaimed, to the
// default delivery, and each directory peer's slice and range to its mesh
// device — longest prefix first. The overlay speaks IPv4 over the
// tailnet range and IPv6 over the network, every host present in both. A
// destination outside both that the host device decrypted goes to the
// default delivery as well; one a mesh device decrypted, or an overlay
// destination nothing claims, counts unroutable. A packet the node's own
// services produce enters the host device for any directory host's tailnet
// address — the exit sessions that end at the node answer through it — and
// for this node's own hosts alone at their addresses of the network: a
// client that named the node its exit holds no session here, so its
// address rides back to its entry by range. Such a packet never takes the
// default; a site's address the gateway claims it reaches as a decrypted
// packet's does. The router also enforces the overlay MTU, since no kernel
// TUN exists to do it.
type router struct {
	mtu int
	// own is the node's range of the network: a packet addressed into it
	// is the node's to exit.
	own netip.Prefix
	cnt *counters

	mtx sync.RWMutex
	// hostPipe is the host device's pipe.
	hostPipe *pipe
	// hosts maps every directory host's addresses — its tailnet address and
	// its address of the network — to whether the node owns it.
	hosts map[netip.Addr]bool
	// local maps each served address to its delivery — a resident service
	// application's inbound path, installed and uninstalled with the
	// application.
	local map[netip.Addr]func(pkt []byte)
	// claims holds the site's addresses the gateway claims inside the node's
	// own range.
	claims []*claim
	// fallback is the default delivery; nil while none stands.
	fallback func(pkt []byte)
	// nets holds two routes per mesh device: the peer's slice and its range.
	nets []route
}

func newRouter(mtu int, ia addr.IA, cnt *counters) *router {
	return &router{
		mtu:   mtu,
		own:   Range(ia),
		cnt:   cnt,
		hosts: make(map[netip.Addr]bool),
		local: make(map[netip.Addr]func(pkt []byte)),
	}
}

// rebuild recomposes the table from the devices it is handed: the host
// device with every directory host, and the mesh devices with their slices.
// Routes appear and disappear in process state, with nothing in the
// operating system to keep matched. The installed deliveries stand apart:
// they belong to the applications that borrowed the router, not to the
// directory's devices.
func (r *router) rebuild(hostPipe *pipe, hosts []hostRoute, nets []route) {
	served := make(map[netip.Addr]bool, len(hosts))
	for _, h := range hosts {
		served[h.addr] = h.owned
	}
	r.mtx.Lock()
	defer r.mtx.Unlock()
	r.hostPipe = hostPipe
	r.hosts = served
	r.nets = nets
}

// hostRoute is one address of a directory host the host device holds: the
// address, and whether the node owns the host.
type hostRoute struct {
	addr  netip.Addr
	owned bool
}

// Route routes a packet a resident service produced — a reply or a relay —
// toward its destination: a directory host's tailnet address enters the host
// device, whose peer table picks the session, and every other destination
// routes short of the default — an address of the network to the node whose
// range holds it, this node's own hosts alone entering the host device, and
// a site's address the gateway claims reaching it. Replies name overlay
// destinations or are dropped.
func (r *router) Route(pkt []byte) {
	dst, ok := r.admit(pkt)
	if !ok {
		return
	}
	r.mtx.RLock()
	defer r.mtx.RUnlock()
	if dst.Is4() {
		if _, ok := r.hosts[dst]; ok {
			r.hostPipe.deliver(pkt)
			return
		}
	}
	if !r.tableLocked(pkt, dst, false) {
		r.cnt.unroutablePackets.Add(1)
	}
}

// Deliver installs one served address's delivery, the shape Router names.
func (r *router) Deliver(addr netip.Addr, deliver func(pkt []byte)) func() {
	r.mtx.Lock()
	defer r.mtx.Unlock()
	r.local[addr] = deliver
	return func() {
		r.mtx.Lock()
		defer r.mtx.Unlock()
		delete(r.local, addr)
	}
}

// DeliverDefault installs the default delivery, the shape Router names.
func (r *router) DeliverDefault(deliver func(pkt []byte)) func() {
	r.mtx.Lock()
	defer r.mtx.Unlock()
	r.fallback = deliver
	return func() {
		r.mtx.Lock()
		defer r.mtx.Unlock()
		r.fallback = nil
	}
}

// routeFromHost routes one plaintext packet the host device decrypted: a
// destination outside the tailnet and the network goes to the default
// delivery — counting unroutable while none stands — and every other
// destination routes the way a forwarded packet's does, the node's own range
// included.
func (r *router) routeFromHost(pkt []byte) {
	dst, ok := r.admit(pkt)
	if !ok {
		return
	}
	r.mtx.RLock()
	defer r.mtx.RUnlock()
	if !inside(dst) {
		if r.fallback == nil {
			r.cnt.unroutablePackets.Add(1)
			return
		}
		r.fallback(pkt)
		return
	}
	if !r.tableLocked(pkt, dst, true) {
		r.cnt.unroutablePackets.Add(1)
	}
}

// Claim installs the delivery of a site's addresses, the shape Router names:
// the prefix normalized, and refused unless every address it covers lies in
// the node's own range.
func (r *router) Claim(prefix netip.Prefix, deliver func(pkt []byte)) (func(), error) {
	prefix = prefix.Masked()
	if !prefix.IsValid() || !prefix.Addr().Is6() ||
		prefix.Bits() < r.own.Bits() || !r.own.Contains(prefix.Addr()) {
		return nil, fmt.Errorf("claiming %s: not a prefix of the node's range %s of the network",
			prefix, r.own)
	}
	c := &claim{prefix: prefix, deliver: deliver}
	r.mtx.Lock()
	defer r.mtx.Unlock()
	r.claims = append(r.claims, c)
	return func() {
		r.mtx.Lock()
		defer r.mtx.Unlock()
		for i, standing := range r.claims {
			if standing == c {
				r.claims = append(r.claims[:i], r.claims[i+1:]...)
				break
			}
		}
	}, nil
}

// Carry carries a gateway's packet the way a device's decrypted packet goes,
// the shape Router names.
func (r *router) Carry(pkt []byte) bool { return r.forward(pkt) }

// route is the sink a mesh device's drain takes: one plaintext packet the
// device decrypted, sent the way a device's decrypted packet goes, whether
// or not anything takes it.
func (r *router) route(pkt []byte) { r.forward(pkt) }

// forward sends one packet the way a device's decrypted packet goes and
// reports whether something took it.
func (r *router) forward(pkt []byte) bool {
	dst, ok := r.admit(pkt)
	if !ok {
		return false
	}
	r.mtx.RLock()
	defer r.mtx.RUnlock()
	if !r.tableLocked(pkt, dst, true) {
		r.cnt.unroutablePackets.Add(1)
		return false
	}
	return true
}

// admit reports whether the packet fits the overlay MTU and carries the IPv4
// or the IPv6 header the router reads, returning the destination it names; a
// packet that does not counts dropped.
func (r *router) admit(pkt []byte) (dst netip.Addr, ok bool) {
	switch {
	case len(pkt) > r.mtu:
	case len(pkt) >= header.IPv4MinimumSize && pkt[0]>>4 == header.IPv4Version:
		return addressToNetip(header.IPv4(pkt).DestinationAddress()), true
	case len(pkt) >= header.IPv6MinimumSize && pkt[0]>>4 == header.IPv6Version:
		return addressToNetip(header.IPv6(pkt).DestinationAddress()), true
	}
	r.cnt.droppedPackets.Add(1)
	return netip.Addr{}, false
}

// inside reports whether a destination lies in the overlay: the tailnet
// range for IPv4, the network for IPv6.
func inside(dst netip.Addr) bool {
	if dst.Is4() {
		return Tailnet.Contains(dst)
	}
	return Network.Contains(dst)
}

// tableLocked sends a packet on by its destination: an owned host's address
// to the host device, a served address to its delivery, and a claimed
// address of the node's own range of the network to the gateway claiming
// it, whichever way the packet arrived; for a packet a device decrypted,
// the rest of that range to the default delivery; and a mesh slice or range
// to its device, longest prefix first. It reports whether something took
// the packet. The caller holds the read lock.
func (r *router) tableLocked(pkt []byte, dst netip.Addr, decrypted bool) bool {
	if r.hosts[dst] {
		r.hostPipe.deliver(pkt)
		return true
	}
	if deliver, ok := r.local[dst]; ok {
		deliver(pkt)
		return true
	}
	for _, c := range r.claims {
		if c.prefix.Contains(dst) {
			c.deliver(pkt)
			return true
		}
	}
	if decrypted && r.own.Contains(dst) {
		if r.fallback == nil {
			return false
		}
		r.fallback(pkt)
		return true
	}
	var best *route
	for i := range r.nets {
		rt := &r.nets[i]
		if !rt.prefix.Contains(dst) {
			continue
		}
		if best == nil || rt.prefix.Bits() > best.prefix.Bits() {
			best = rt
		}
	}
	if best != nil {
		best.dst.deliver(pkt)
		return true
	}
	return false
}

// addressToNetip converts a netstack address.
func addressToNetip(a tcpip.Address) netip.Addr {
	ip, ok := netip.AddrFromSlice(a.AsSlice())
	if !ok {
		panic("netstack address is no IP address")
	}
	return ip.Unmap()
}
