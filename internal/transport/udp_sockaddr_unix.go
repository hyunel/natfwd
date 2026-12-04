//go:build unix

package transport

import (
	"encoding/binary"
	"net/netip"
	"strconv"

	"golang.org/x/sys/unix"
)

const (
	offPort  = 2
	offAddr4 = 4
	offAddr6 = 8
	offScope = 24

	sockaddrLen4 = 16
	sockaddrLen6 = 28
	sockaddrLen  = sockaddrLen6
)

func putSockaddr(b []byte, dst netip.AddrPort, is6 bool) uint32 {
	addr := dst.Addr().Unmap()
	if is6 || addr.Is6() {
		clear(b[:sockaddrLen6])
		putSockaddrHeader(b, unix.AF_INET6, sockaddrLen6)
		binary.BigEndian.PutUint16(b[offPort:], dst.Port())
		a := addr.As16()
		copy(b[offAddr6:], a[:])
		binary.NativeEndian.PutUint32(b[offScope:], zoneIndex(addr))
		return sockaddrLen6
	}
	clear(b[:sockaddrLen4])
	putSockaddrHeader(b, unix.AF_INET, sockaddrLen4)
	binary.BigEndian.PutUint16(b[offPort:], dst.Port())
	a := addr.As4()
	copy(b[offAddr4:], a[:])
	return sockaddrLen4
}

func takeSockaddr(b []byte, n uint32) netip.AddrPort {
	switch {
	case n >= sockaddrLen4 && len(b) >= sockaddrLen4 && sockaddrFamily(b) == unix.AF_INET:
		return netip.AddrPortFrom(
			netip.AddrFrom4([4]byte(b[offAddr4:offAddr4+4])),
			binary.BigEndian.Uint16(b[offPort:]))
	case n >= sockaddrLen6 && len(b) >= sockaddrLen6 && sockaddrFamily(b) == unix.AF_INET6:
		addr := netip.AddrFrom16([16]byte(b[offAddr6 : offAddr6+16]))
		if scope := binary.NativeEndian.Uint32(b[offScope:]); scope != 0 && addr.Is6() {
			addr = addr.WithZone(strconv.FormatUint(uint64(scope), 10))
		}
		return netip.AddrPortFrom(addr.Unmap(), binary.BigEndian.Uint16(b[offPort:]))
	default:
		return netip.AddrPort{}
	}
}

func zoneIndex(addr netip.Addr) uint32 {
	zone := addr.Zone()
	if zone == "" {
		return 0
	}
	if idx, err := interfaceIndex(zone); err == nil {
		return uint32(idx)
	}
	return 0
}
