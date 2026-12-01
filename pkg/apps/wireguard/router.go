package wireguard

import (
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

// Router is the overlay routing surface the application lends a resident
// service application: Route carries a plaintext packet the service produced
// toward its overlay destination, Deliver installs one address the service
// serves on — the router handing packets addressed to it to the delivery —
// and DeliverDefault installs the delivery of the packets for the internet,
// each for as long as the returned function stands uncalled. The egress
// application borrows it, the way the coordination application borrows the
// store.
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
	// device's packets take it for the node's own range alone.
	DeliverDefault(deliver func(pkt []byte)) func()
}

// router moves plaintext packets between the devices' pipes by destination
// and by arrival: each owned host's address to the host device, each
// installed service's address to its delivery, the node's own range of the
// network to the default delivery, and each directory peer's slice and range
// to its mesh device — longest prefix first. The overlay speaks IPv4 over the
// tailnet range and IPv6 over the network, every host present in both. A
// destination outside both that the host device decrypted goes to the
// default delivery as well; one a mesh device decrypted, or an overlay
// destination nothing claims, counts unroutable. A packet the node's own
// services produce enters the host device for any directory host's tailnet
// address — the exit sessions that end at the node answer through it — and
// for this node's own hosts alone at their addresses of the network: a
// client that named the node its exit holds no session here, so its
// address rides back to its entry by range. Such a packet never takes the
// default. The router also enforces the overlay MTU, since no kernel TUN
// exists to do it.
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
// range holds it, this node's own hosts alone entering the host device.
// Replies name overlay destinations or are dropped.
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

// route sends one plaintext packet a mesh device decrypted on by its
// destination, dropping it when it exceeds the overlay MTU or nothing claims
// it.
func (r *router) route(pkt []byte) {
	dst, ok := r.admit(pkt)
	if !ok {
		return
	}
	r.mtx.RLock()
	defer r.mtx.RUnlock()
	if !r.tableLocked(pkt, dst, true) {
		r.cnt.unroutablePackets.Add(1)
	}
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
// to the host device and a served address to its delivery, whichever way it
// arrived; for a packet a device decrypted, the node's own range of the
// network to the default delivery; and a mesh slice or range to its device,
// longest prefix first. It reports whether something took the packet. The
// caller holds the read lock.
func (r *router) tableLocked(pkt []byte, dst netip.Addr, decrypted bool) bool {
	if r.hosts[dst] {
		r.hostPipe.deliver(pkt)
		return true
	}
	if deliver, ok := r.local[dst]; ok {
		deliver(pkt)
		return true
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
