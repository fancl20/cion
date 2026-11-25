package underlay

import (
	"net"
	"net/netip"
	"slices"
)

// limitedBroadcast is the IPv4 limited broadcast address (255.255.255.255),
// used when no active broadcast-capable IPv4 subnet yields a directed
// broadcast address.
var limitedBroadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// Broadcasts returns the IPv4 broadcast addresses a local-network discovery
// probe sends to: the subnet directed broadcast of each up, non-loopback,
// broadcast-capable IPv4 interface prefix shorter than /31, falling back to
// 255.255.255.255 when none is present.
func (s Sockets) Broadcasts() ([]netip.Addr, error) {
	if s.BroadcastAddrs != nil {
		return s.BroadcastAddrs()
	}
	return kernelBroadcasts()
}

func kernelBroadcasts() ([]netip.Addr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var addrs []netip.Addr
	for _, iface := range ifaces {
		if !broadcastInterface(iface.Flags) {
			continue
		}
		ifAddrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, raw := range ifAddrs {
			ipNet, ok := raw.(*net.IPNet)
			if !ok {
				continue
			}
			bcast, ok := subnetBroadcast(ipNet)
			if ok && !slices.Contains(addrs, bcast) {
				addrs = append(addrs, bcast)
			}
		}
	}
	if len(addrs) == 0 {
		return []netip.Addr{limitedBroadcast}, nil
	}
	return addrs, nil
}

func broadcastInterface(flags net.Flags) bool {
	const required = net.FlagUp | net.FlagBroadcast
	return flags&required == required && flags&net.FlagLoopback == 0
}

// subnetBroadcast computes the IPv4 directed broadcast address (ip | ^mask)
// for a prefix strictly between /1 and /30 inclusive. Point-to-point (/31),
// host (/32), default (/0), loopback, and IPv6 prefixes have no subnet
// directed broadcast.
func subnetBroadcast(ipNet *net.IPNet) (netip.Addr, bool) {
	if ipNet == nil {
		return netip.Addr{}, false
	}
	ip4 := ipNet.IP.To4()
	if ip4 == nil || len(ipNet.Mask) != net.IPv4len {
		return netip.Addr{}, false
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 || ones <= 0 || ones >= 31 {
		return netip.Addr{}, false
	}
	var raw [4]byte
	for i := range 4 {
		raw[i] = ip4[i] | ^ipNet.Mask[i]
	}
	addr := netip.AddrFrom4(raw)
	if addr.IsLoopback() || addr.IsMulticast() || addr.IsUnspecified() {
		return netip.Addr{}, false
	}
	return addr, true
}
