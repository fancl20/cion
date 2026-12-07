//go:build linux

package intake

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
)

// The route netlink's attributes by which the kernel accounts for an
// interface in its link information — uapi/linux/if_link.h's IFLA_IFNAME and
// IFLA_LINKINFO, and the kind and the kind's own facts inside the link
// information, IFLA_INFO_KIND and IFLA_INFO_DATA.
const (
	iflaIfname   = 3
	iflaLinkinfo = 18
	iflaInfoKind = 1
	iflaInfoData = 2
)

// The facts the kernel files inside a TUN interface's link information,
// uapi/linux/if_link.h's IFLA_TUN_TYPE, IFLA_TUN_PI, and
// IFLA_TUN_VNET_HDR: a byte each, standing for the interface's type, IFF_TUN
// or IFF_TAP, for whether its packets carry a packet-information prefix, and
// for whether they carry a virtio header.
const (
	iflaTUNType    = 3
	iflaTUNPI      = 4
	iflaTUNVnetHdr = 5
)

// kindTUN is the kind the kernel files the interfaces made through the TUN
// device under: a TUN's and a TAP's alike, a TAP standing apart by its type.
const kindTUN = "tun"

// An attribute stands behind a header of its length and its type, two bytes
// each, its length rounded to four bytes; the type's two high bits are
// flags.
const (
	attrHeader = 4
	attrType   = 0x3fff
)

// linkFlags reads the flags of the interface by the name given as the kernel
// accounts for them in its link information: IFF_TUN or IFF_TAP, IFF_NO_PI
// where the interface's packets carry no packet-information prefix, and
// IFF_VNET_HDR where they carry a virtio header. The links of the node's
// network namespace read as `ip link` lists them, and reading them takes no
// privilege.
func linkFlags(name string) (uint16, error) {
	links, err := syscall.NetlinkRIB(syscall.RTM_GETLINK, syscall.AF_UNSPEC)
	if err != nil {
		return 0, fmt.Errorf("reading the links: %w", err)
	}
	return flagsInLinks(links, name)
}

// flagsInLinks reads the flags of the interface by the name given from the
// links the route netlink reported. No link standing by the name refuses, as
// does a link whose information names no TUN interface's shape: an intake's
// shape is not to be guessed at.
func flagsInLinks(links []byte, name string) (uint16, error) {
	messages, err := syscall.ParseNetlinkMessage(links)
	if err != nil {
		return 0, fmt.Errorf("reading the links: %w", err)
	}
	for i := range messages {
		// Each link is one message: its record behind the header, its
		// attributes behind the record.
		message := &messages[i]
		if message.Header.Type != syscall.RTM_NEWLINK ||
			len(message.Data) < syscall.SizeofIfInfomsg {
			continue
		}
		attributes, err := syscall.ParseNetlinkRouteAttr(message)
		if err != nil {
			return 0, fmt.Errorf("reading the links: %w", err)
		}
		if string(bytes.TrimRight(attributeOf(attributes, iflaIfname), "\x00")) != name {
			continue
		}
		return tunFlags(attributeOf(attributes, iflaLinkinfo))
	}
	return 0, syscall.ENODEV
}

// tunFlags reads a TUN interface's flags from its link information as the
// kernel wrote it: the kind names an interface of the TUN device's, and
// inside it stand the type, the packet-information flag, and the
// virtio-header flag. Anything else standing there refuses, a type that is
// neither a TUN's nor a TAP's naming no TUN.
func tunFlags(info []byte) (uint16, error) {
	kind := bytes.TrimRight(within(info, iflaInfoKind), "\x00")
	if !bytes.Equal(kind, []byte(kindTUN)) {
		return 0, errors.New("its link information names no interface of the TUN device's")
	}
	data := within(info, iflaInfoData)
	typ, prefix, virtio := within(data, iflaTUNType),
		within(data, iflaTUNPI), within(data, iflaTUNVnetHdr)
	if len(typ) != 1 || len(prefix) != 1 || len(virtio) != 1 {
		return 0, errors.New("its link information names no TUN's type, " +
			"packet-information flag, and virtio-header flag")
	}
	var flags uint16
	switch typ[0] {
	case syscall.IFF_TUN:
		flags = syscall.IFF_TUN
	case syscall.IFF_TAP:
		flags = syscall.IFF_TAP
	}
	if prefix[0] == 0 {
		flags |= syscall.IFF_NO_PI
	}
	if virtio[0] != 0 {
		flags |= syscall.IFF_VNET_HDR
	}
	return flags, nil
}

// attributeOf is the value of the attribute of the type given among a link's,
// or nil where none stands.
func attributeOf(attributes []syscall.NetlinkRouteAttr, typ uint16) []byte {
	for _, a := range attributes {
		if a.Attr.Type&attrType == typ {
			return a.Value
		}
	}
	return nil
}

// within is the value of the attribute of the type given among the
// attributes an attribute carries, or nil where none stands or where the
// bytes end inside one.
func within(value []byte, typ uint16) []byte {
	for len(value) >= attrHeader {
		length := int(binary.NativeEndian.Uint16(value))
		if length < attrHeader || length > len(value) {
			return nil
		}
		if binary.NativeEndian.Uint16(value[2:])&attrType == typ {
			return value[attrHeader:length]
		}
		value = value[(length+attrHeader-1)&^(attrHeader-1):]
	}
	return nil
}
