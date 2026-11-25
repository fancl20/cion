package underlay

import (
	"net"
	"net/netip"
	"slices"
	"testing"
)

func TestSubnetBroadcast(t *testing.T) {
	mustCIDR := func(s string) *net.IPNet {
		t.Helper()
		ip, ipNet, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		ipNet.IP = ip
		return ipNet
	}
	cases := []struct {
		cidr string
		want string
		ok   bool
	}{
		{"192.168.1.42/24", "192.168.1.255", true},
		{"10.7.3.9/16", "10.7.255.255", true},
		{"172.16.0.1/30", "172.16.0.3", true},
		{"169.254.10.5/16", "169.254.255.255", true},
		{"192.168.1.0/31", "", false},
		{"192.168.1.1/32", "", false},
		{"0.0.0.0/0", "", false},
		{"127.0.0.1/8", "", false},
		{"224.0.0.1/4", "", false},
		{"2001:db8::1/64", "", false},
	}
	for _, tc := range cases {
		got, ok := subnetBroadcast(mustCIDR(tc.cidr))
		if ok != tc.ok {
			t.Errorf("subnetBroadcast(%q) ok = %v, want %v (got %v)", tc.cidr, ok, tc.ok, got)
			continue
		}
		if ok && got != netip.MustParseAddr(tc.want) {
			t.Errorf("subnetBroadcast(%q) = %v, want %s", tc.cidr, got, tc.want)
		}
	}
	if _, ok := subnetBroadcast(nil); ok {
		t.Error("subnetBroadcast(nil) succeeded")
	}
}

func TestBroadcastInterface(t *testing.T) {
	if !broadcastInterface(net.FlagUp | net.FlagBroadcast) {
		t.Error("up broadcast interface was rejected")
	}
	if broadcastInterface(net.FlagBroadcast) {
		t.Error("down interface was accepted")
	}
	if broadcastInterface(net.FlagUp) {
		t.Error("non-broadcast interface was accepted")
	}
	if broadcastInterface(net.FlagUp | net.FlagBroadcast | net.FlagLoopback) {
		t.Error("loopback interface was accepted")
	}
}

func TestSocketsBroadcastsSeamAndKernel(t *testing.T) {
	want := []netip.Addr{netip.MustParseAddr("192.0.2.255")}
	custom := Sockets{
		BroadcastAddrs: func() ([]netip.Addr, error) {
			return want, nil
		},
	}
	got, err := custom.Broadcasts()
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("custom Broadcasts() = %v (%v), want %v", got, err, want)
	}
	kernelGot, err := Kernel.Broadcasts()
	if err != nil || len(kernelGot) == 0 {
		t.Fatalf("Kernel.Broadcasts() = %v (%v), want at least one IPv4 broadcast address",
			kernelGot, err)
	}
	for _, a := range kernelGot {
		if !a.Is4() || a.IsLoopback() {
			t.Errorf("Kernel.Broadcasts() included non-broadcast IPv4 address %v", a)
		}
	}
}
