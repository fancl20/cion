//go:build linux

package intake

import (
	"encoding/binary"
	"fmt"
	"syscall"
	"unsafe"
)

// Served reports whether the descriptor is an intake the node serves, as
// ServedShape judges the flags the kernel keeps for its interface; a
// descriptor of no TUN interface refuses too.
func Served(fd int) error {
	flags, err := flagsOf(fd)
	if err != nil {
		return fmt.Errorf("no TUN interface: %w", err)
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

// flagsOf reads a TUN descriptor's interface flags as the kernel keeps them.
func flagsOf(fd int) (uint16, error) {
	// The interface request: the interface's name, then its flags.
	var request [40]byte
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TUNGETIFF),
		uintptr(unsafe.Pointer(&request[0])))
	if errno != 0 {
		return 0, errno
	}
	return binary.NativeEndian.Uint16(request[16:18]), nil
}
