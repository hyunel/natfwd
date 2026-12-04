//go:build unix && !linux

package transport

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

func effectiveRcvBuf(reported int) int { return reported }
func enableGSO(int) bool               { return false }

func setDontFragment(fd int) {
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG, 1)
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_DONTFRAG, 1)
}

func enablePacketInfo(fd int) {
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_RECVDSTADDR, 1)
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
}

var packetInfoControlSpace = max(unix.CmsgSpace(4), unix.CmsgSpace(20))

func packetInfo(oob []byte) netip.Addr {
	const align = int(unsafe.Sizeof(uintptr(0)))
	for len(oob) >= unix.SizeofCmsghdr {
		h := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
		length := int(h.Len)
		if length < unix.SizeofCmsghdr || length > len(oob) {
			return netip.Addr{}
		}
		data := oob[unix.CmsgLen(0):length]
		switch {
		case h.Level == unix.IPPROTO_IP && h.Type == unix.IP_RECVDSTADDR && len(data) >= 4:
			return netip.AddrFrom4(*(*[4]byte)(unsafe.Pointer(&data[0])))
		case h.Level == unix.IPPROTO_IPV6 && h.Type == unix.IPV6_PKTINFO && len(data) >= 16:
			return netip.AddrFrom16(*(*[16]byte)(unsafe.Pointer(&data[0]))).Unmap()
		}
		next := (length + align - 1) &^ (align - 1)
		if next >= len(oob) {
			break
		}
		oob = oob[next:]
	}
	return netip.Addr{}
}

func putPacketInfo(dst []byte, src netip.Addr, is6 bool) []byte {
	u := src.Unmap()
	switch {
	case u.Is6() && is6:
		space := unix.CmsgSpace(20)
		if len(dst) < space {
			return nil
		}
		clear(dst[:space])
		h := (*unix.Cmsghdr)(unsafe.Pointer(&dst[0]))
		h.Level = unix.IPPROTO_IPV6
		h.Type = unix.IPV6_PKTINFO
		h.SetLen(unix.CmsgLen(20))
		a := u.As16()
		copy(dst[unix.CmsgLen(0):], a[:])
		return dst[:space]
	case u.Is4() && !is6:
		space := unix.CmsgSpace(4)
		if len(dst) < space {
			return nil
		}
		clear(dst[:space])
		h := (*unix.Cmsghdr)(unsafe.Pointer(&dst[0]))
		h.Level = unix.IPPROTO_IP
		h.Type = unix.IP_RECVDSTADDR
		h.SetLen(unix.CmsgLen(4))
		a := u.As4()
		copy(dst[unix.CmsgLen(0):], a[:])
		return dst[:space]
	default:
		return nil
	}
}
