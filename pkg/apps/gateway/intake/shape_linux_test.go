//go:build linux

package intake

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// pipeHands returns the two ends of a pipe, closed when the test ends.
func pipeHands(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = reader.Close()
		_ = writer.Close()
	})
	return reader, writer
}

// socketHands returns the descriptor of a socket on this host, which is no
// TUN interface; it closes when the test ends.
func socketHands(t *testing.T) int {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	raw, err := conn.(*net.UDPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	descriptor := -1
	if err := raw.Control(func(fd uintptr) { descriptor = int(fd) }); err != nil {
		t.Fatal(err)
	}
	return descriptor
}

// TestServedRefusesWhatIsNoIntake checks the shape's check on what this
// system offers without privilege: no descriptor here is a TUN interface —
// a pipe's end, a file's, a socket's, and the wrong descriptor number each refuse. A
// TUN interface of either shape is a privileged host's to make.
func TestServedRefusesWhatIsNoIntake(t *testing.T) {
	reader, _ := pipeHands(t)
	file, err := os.Create(filepath.Join(t.TempDir(), "a file"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	descriptor := socketHands(t)
	for _, tc := range []struct {
		name string
		fd   int
	}{
		{"a pipe's end", int(reader.Fd())},
		{"a file's", int(file.Fd())},
		{"a socket's", descriptor},
		{"no descriptor", -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := Served(tc.fd); err == nil || !strings.Contains(err.Error(), "no TUN interface") {
				t.Errorf("Served returned %v on %s, want the refusal of no TUN interface", err, tc.name)
			}
		})
	}
}

// TestServedShape checks the shape the node serves, on the flags a TUN
// interface may carry: a TUN of bare datagrams serves, whatever else it
// carries; a TAP, a TUN with a packet-information prefix, and one with a
// virtio header each refuse, naming what the helper made. A privileged
// host's interfaces alone could show the same through Served.
func TestServedShape(t *testing.T) {
	tun := uint16(syscall.IFF_TUN)
	for _, tc := range []struct {
		name   string
		flags  uint16
		refuse string
	}{
		{"a TUN of bare datagrams", tun | syscall.IFF_NO_PI, ""},
		{"a TUN that is up", tun | syscall.IFF_NO_PI | syscall.IFF_UP, ""},
		{"a TAP", syscall.IFF_TAP | syscall.IFF_NO_PI, "no TUN interface"},
		{"a TUN with a packet-information prefix", tun, "packet-information prefix"},
		{"a TUN with a virtio header", tun | syscall.IFF_NO_PI | syscall.IFF_VNET_HDR, "virtio header"},
		{"no interface's flags", 0, "no TUN interface"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ServedShape(tc.flags)
			if tc.refuse == "" {
				if err != nil {
					t.Errorf("ServedShape(%04x) refused a TUN of bare datagrams: %v", tc.flags, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.refuse) {
				t.Errorf("ServedShape(%04x) = %v, want a refusal carrying %q", tc.flags, err, tc.refuse)
			}
		})
	}
}
