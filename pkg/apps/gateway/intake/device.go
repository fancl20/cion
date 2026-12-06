// Package intake is the seam between a site's node and the helper that holds
// the site's privileges: the virtual interface a site's packets bound for
// the network enter — the intake — and the shape the node serves it in. The
// helper makes the interface and starts the node with the interface's
// descriptor inherited; the descriptor is the whole seam between the two for
// the site's packets, and nothing passes through it but packets. The node
// makes no interface: the making stands apart from it, in the helper beside
// it. This package imports nothing else of the node, so neither side of the
// seam can reach a key through it.
package intake

// The descriptor's place in the node: the helper starts the node with the
// interface's descriptor inherited as its first descriptor after the
// standard streams, and the node's own argument names it there.
const (
	// Descriptor is the number the intake's descriptor takes in the node.
	Descriptor = 3
	// DescriptorFlag is the node's argument that names it, which the helper
	// appends to the node's command line.
	DescriptorFlag = "--gateway.intake-fd"
)

// Device is the intake as the node's gateway uses it: the descriptor the
// helper hands over, narrowed to what passes packets. A read returns the
// packets the site's kernel directed into the interface — an IPv4 datagram
// each, bare, with no packet-information prefix and no virtio header, one to
// a buffer — and a write returns one packet to the kernel, which forwards it
// on to the device it addresses. It is the shape of a TUN device so made.
type Device interface {
	// Read returns into bufs the packets the site's kernel directed into the
	// interface, each from offset in its buffer, with its length in sizes.
	Read(bufs [][]byte, sizes []int, offset int) (n int, err error)
	// Write returns to the kernel each packet bufs holds from offset.
	Write(bufs [][]byte, offset int) (int, error)
	// MTU returns the interface's MTU, as its maker set it.
	MTU() (int, error)
	// Close stops the device; a read or a write thereafter reports the
	// intake closed.
	Close() error
}
