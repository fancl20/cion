//go:build linux

package intake

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// kernelsLinkInformation is the link information the kernel wrote for a TUN
// that prefixes its packets, as Linux 6.18 wrote it — the value of its
// IFLA_LINKINFO attribute: the kind, and inside it five attributes of a byte
// each, the first three the type, the packet-information flag, and the
// virtio-header flag.
var kernelsLinkInformation = []byte{
	0x08, 0x00, 0x01, 0x00, 't', 'u', 'n', 0x00,
	0x2c, 0x00, 0x02, 0x00,
	0x05, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00,
	0x05, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00,
	0x05, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x05, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00,
	0x05, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00,
}

// attribute is an attribute as the kernel pads it: its length and its type,
// its value, and empty bytes to a multiple of four.
func attribute(typ uint16, value []byte) []byte {
	out := make([]byte, attrHeader+len(value))
	binary.NativeEndian.PutUint16(out, uint16(len(out)))
	binary.NativeEndian.PutUint16(out[2:], typ)
	copy(out[attrHeader:], value)
	for len(out)%attrHeader != 0 {
		out = append(out, 0)
	}
	return out
}

// linkInformation is a TUN interface's link information as the kernel writes
// it, the value of its IFLA_LINKINFO attribute: its kind, and inside it the
// interface's type, its packet-information flag, and its virtio-header flag.
// The two nested attributes carry the type flags given, which stand for the
// kernel's flagging an attribute as nested.
func linkInformation(kind string, typ, prefix, virtio byte, flags uint16) []byte {
	return slices.Concat(
		attribute(flags|iflaInfoKind, []byte(kind+"\x00")),
		attribute(flags|iflaInfoData, slices.Concat(
			attribute(iflaTUNType, []byte{typ}),
			attribute(iflaTUNPI, []byte{prefix}),
			attribute(iflaTUNVnetHdr, []byte{virtio}),
		)),
	)
}

// links is the route netlink's report of the links given, each behind its
// message header and its record: a name, and the link information where the
// link has one.
func links(information ...[2][]byte) []byte {
	var report []byte
	for _, link := range information {
		attrs := attribute(iflaIfname, link[0])
		if link[1] != nil {
			attrs = append(attrs, attribute(iflaLinkinfo, link[1])...)
		}
		message := make([]byte, syscall.NLMSG_HDRLEN+syscall.SizeofIfInfomsg)
		binary.NativeEndian.PutUint32(message, uint32(len(message)+len(attrs)))
		binary.NativeEndian.PutUint16(message[4:], syscall.RTM_NEWLINK)
		report = append(report, message...)
		report = append(report, attrs...)
	}
	end := make([]byte, syscall.NLMSG_HDRLEN)
	binary.NativeEndian.PutUint32(end, uint32(len(end)))
	binary.NativeEndian.PutUint16(end[4:], syscall.NLMSG_DONE)
	return append(report, end...)
}

// link is one link's name and link information, as links takes them.
func link(name string, information []byte) [2][]byte {
	return [2][]byte{[]byte(name + "\x00"), information}
}

// TestTunFlagsReadTheKernelsWords holds the reading to what the kernel
// wrote: the link information Linux 6.18 wrote for a TUN that prefixes its
// packets reads as a TUN's alone, without the no-prefix flag.
func TestTunFlagsReadTheKernelsWords(t *testing.T) {
	if flags, err := tunFlags(kernelsLinkInformation); err != nil || flags != syscall.IFF_TUN {
		t.Errorf("the kernel's link information for a TUN that prefixes its packets read as %#04x, %v; want a TUN's alone, %#04x",
			flags, err, syscall.IFF_TUN)
	}
}

// TestLinkFlagsReadTheLinks checks the reading of a TUN interface's flags
// from the links the route netlink reported: each of the shapes a TUN device
// makes reads as the flags it is, the named link among others included and
// its nested attributes flagged as nested or not. A link of another kind by
// the name, a fact left out, bytes ending inside an attribute, and no link
// by the name each refuse, and so does a report that runs past its bytes.
// Each shape's flags then judge as ServedShape judges them.
func TestLinkFlagsReadTheLinks(t *testing.T) {
	bare := linkInformation(kindTUN, syscall.IFF_TUN, 0, 0, 0)
	// The kernel's facts, the virtio-header one left out.
	unfinished := slices.Concat(
		attribute(iflaInfoKind, []byte(kindTUN+"\x00")),
		attribute(iflaInfoData, slices.Concat(
			attribute(iflaTUNType, []byte{syscall.IFF_TUN}),
			attribute(iflaTUNPI, []byte{0}),
		)),
	)
	for _, tc := range []struct {
		name   string
		report []byte
		want   uint16
		refuse string
		shape  string
	}{
		{"a TUN of bare datagrams", links(link("cion0", bare)),
			syscall.IFF_TUN | syscall.IFF_NO_PI, "", ""},
		{"a TUN that prefixes its packets",
			links(link("cion0", linkInformation(kindTUN, syscall.IFF_TUN, 1, 0, 0))),
			syscall.IFF_TUN, "", "packet-information prefix"},
		{"a TUN with a virtio header",
			links(link("cion0", linkInformation(kindTUN, syscall.IFF_TUN, 0, 1, 0))),
			syscall.IFF_TUN | syscall.IFF_NO_PI | syscall.IFF_VNET_HDR, "", "virtio header"},
		{"a TAP", links(link("cion0", linkInformation(kindTUN, syscall.IFF_TAP, 0, 0, 0))),
			syscall.IFF_TAP | syscall.IFF_NO_PI, "", "no TUN interface"},
		{"behind the other links",
			links(link("lo", nil), link("eth0", linkInformation("veth", 1, 1, 1, 0)), link("cion0", bare)),
			syscall.IFF_TUN | syscall.IFF_NO_PI, "", ""},
		{"nested attributes flagged nested",
			links(link("cion0", linkInformation(kindTUN, syscall.IFF_TUN, 0, 0, 0x8000))),
			syscall.IFF_TUN | syscall.IFF_NO_PI, "", ""},
		{"a link of another kind by the name",
			links(link("cion0", linkInformation("veth", syscall.IFF_TUN, 0, 0, 0))),
			0, "no interface of the TUN device's", ""},
		{"information ending inside an attribute", links(link("cion0", bare[:20])),
			0, "names no TUN's type", ""},
		{"a virtio-header fact left out", links(link("cion0", unfinished)),
			0, "names no TUN's type", ""},
		{"a message running past its bytes", bytes.Repeat([]byte{0xff}, syscall.NLMSG_HDRLEN),
			0, "reading the links", ""},
		{"no link by the name", links(link("lo", nil)),
			0, "no such device", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			flags, err := flagsInLinks(tc.report, "cion0")
			if tc.refuse != "" {
				if err == nil || !strings.Contains(err.Error(), tc.refuse) {
					t.Errorf("the links' report returned %#04x, %v; want a refusal carrying %q",
						flags, err, tc.refuse)
				}
				return
			}
			if err != nil || flags != tc.want {
				t.Errorf("the links' report read as %#04x, %v; want %#04x", flags, err, tc.want)
			}
			if err := ServedShape(flags); (err == nil) != (tc.shape == "") ||
				(err != nil && !strings.Contains(err.Error(), tc.shape)) {
				t.Errorf("ServedShape of %#04x = %v; want the refusal %q or none", flags, err, tc.shape)
			}
		})
	}
}

// TestLinkFlagsReadTheHostsLinks checks the reading against the host's own
// links, which take no privilege to read: the loopback, which stands in
// every network namespace, refuses as a link the TUN device made none of,
// and no link stands by a name drawn for the test.
func TestLinkFlagsReadTheHostsLinks(t *testing.T) {
	if _, err := linkFlags("lo"); err == nil ||
		!strings.Contains(err.Error(), "no interface of the TUN device's") {
		t.Errorf("the loopback's flags: %v; want the refusal of a link the TUN device made none of", err)
	}
	if _, err := linkFlags("no-such-link-for-the-test"); !errors.Is(err, syscall.ENODEV) {
		t.Errorf("a link that stands nowhere: %v; want %v", err, syscall.ENODEV)
	}
}
