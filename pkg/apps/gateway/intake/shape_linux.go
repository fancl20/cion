//go:build linux

package intake

import (
	"bytes"
	"fmt"
	"syscall"
	"unsafe"
)

// Served reports whether the descriptor is an intake the node serves, as
// ServedShape judges the flags the kernel keeps for its interface; a
// descriptor of no TUN interface refuses too.
//
// The descriptor's own request names the interface alone. The kernel sets
// IFF_NOFILTER on the reply it gives every descriptor without a socket
// filter, and that flag is IFF_NO_PI's bit, so the reply shows a TUN of bare
// datagrams and one that prefixes its packets alike; the interface's link
// information tells them apart.
func Served(fd int) error {
	name, err := nameOf(fd)
	if err != nil {
		return fmt.Errorf("no TUN interface: %w", err)
	}
	flags, err := linkFlags(name)
	if err != nil {
		return fmt.Errorf("the interface %q: %w", name, err)
	}
	return ServedShape(flags)
}

// ServedShape reports whether a TUN interface's flags are those of an intake
// the node serves: a TUN whose packets are bare IP datagrams. A
// packet-information prefix would read into every datagram's header and drop
// it, and a virtio header would fail every write; either refuses, naming what
// the helper made.
func ServedShape(flags uint16) error {
	switch {
	case flags&syscall.IFF_TUN == 0:
		return fmt.Errorf("no TUN interface, its flags %04x", flags)
	case flags&syscall.IFF_NO_PI == 0:
		return fmt.Errorf("a TUN interface whose packets carry a packet-information prefix")
	case flags&syscall.IFF_VNET_HDR != 0:
		return fmt.Errorf("a TUN interface whose packets carry a virtio header")
	}
	return nil
}

// nameOf reads a TUN descriptor's interface's name by the kernel's own
// request for it; a descriptor of no TUN interface refuses.
func nameOf(fd int) (string, error) {
	// The interface request: the interface's name, then its flags.
	var request [40]byte
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd),
		uintptr(syscall.TUNGETIFF), uintptr(unsafe.Pointer(&request[0]))); errno != 0 {
		return "", errno
	}
	return string(request[:bytes.IndexByte(request[:syscall.IFNAMSIZ], 0)]), nil
}
