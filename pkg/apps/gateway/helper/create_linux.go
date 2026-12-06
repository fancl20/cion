//go:build linux

package helper

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// Create opens the intake: a TUN interface by the name given, its packets
// bare IP datagrams — the shape the node serves — and returns the interface's
// descriptor, open for as long as the helper holds the file. The interface
// stands while any descriptor of it does, the node's after the helper's own.
// It takes the privilege the node does not hold.
func Create(name string) (*os.File, string, error) {
	// An interface's name is fifteen letters at most; empty, the kernel
	// draws one.
	if len(name) > 15 {
		return nil, "", fmt.Errorf("the interface name %q is longer than fifteen letters", name)
	}
	fd, err := syscall.Open("/dev/net/tun", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, "", fmt.Errorf("opening the TUN device: %w", err)
	}
	file := os.NewFile(uintptr(fd), "/dev/net/tun")
	// The interface request: the name, then the flags. No packet
	// information and no virtio header: the node reads bare datagrams, one
	// to a buffer.
	var request [40]byte
	copy(request[:], name)
	binary.NativeEndian.PutUint16(request[16:18], syscall.IFF_TUN|syscall.IFF_NO_PI)
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TUNSETIFF),
		uintptr(unsafe.Pointer(&request[0]))); errno != 0 {
		_ = file.Close()
		return nil, "", fmt.Errorf("creating the interface %s: %w", name, errno)
	}
	// The kernel answers with the interface's name, the one it drew when
	// none was given.
	name = string(request[:bytes.IndexByte(request[:16], 0)])
	return file, name, nil
}
