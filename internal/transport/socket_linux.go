//go:build linux

package transport

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

func effectiveRcvBuf(reported int) int { return reported / 2 } // Linux doubles SO_RCVBUF for sk_buff overhead.

func bindToDevice(fd int, iface string, _ int) error {
	ifi, err := lookupInterface(iface)
	if err != nil {
		return err
	}
	if err := unix.BindToDevice(fd, ifi.Name); err != nil {
		return fmt.Errorf("SO_BINDTODEVICE %q: %w", ifi.Name, err)
	}
	return nil
}

func enableGSO(fd int) bool {
	return unix.SetsockoptInt(fd, unix.SOL_UDP, unix.UDP_SEGMENT, 0) == nil
}

func setDontFragment(fd int) {
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_DO)
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO)
}

func enablePacketInfo(fd int) {
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
}

func enableGRO(c syscall.RawConn) bool {
	ok := false
	if err := c.Control(func(fd uintptr) {
		ok = unix.SetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_GRO, 1) == nil
	}); err != nil {
		return false
	}
	return ok
}

var (
	gsoControlSpace        = unix.CmsgSpace(2)
	groControlSpace        = unix.CmsgSpace(4)
	packetInfoControlSpace = max(unix.CmsgSpace(12), unix.CmsgSpace(20))
)

func packetInfo(oob []byte) netip.Addr {
	for len(oob) >= unix.SizeofCmsghdr {
		h := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
		length := int(h.Len)
		if length < unix.SizeofCmsghdr || length > len(oob) {
			return netip.Addr{}
		}
		data := oob[unix.CmsgLen(0):length]
		switch {
		case h.Level == unix.IPPROTO_IP && h.Type == unix.IP_PKTINFO && len(data) >= 12:
			return netip.AddrFrom4(*(*[4]byte)(unsafe.Pointer(&data[8])))
		case h.Level == unix.IPPROTO_IPV6 && h.Type == unix.IPV6_PKTINFO && len(data) >= 16:
			return netip.AddrFrom16(*(*[16]byte)(unsafe.Pointer(&data[0]))).Unmap()
		}
		next := cmsgAlign(length)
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
	case u.Is4():
		space := unix.CmsgSpace(12)
		if len(dst) < space {
			return nil
		}
		clear(dst[:space])
		h := (*unix.Cmsghdr)(unsafe.Pointer(&dst[0]))
		h.Level = unix.IPPROTO_IP
		h.Type = unix.IP_PKTINFO
		h.SetLen(unix.CmsgLen(12))
		a := u.As4()
		copy(dst[unix.CmsgLen(0)+4:], a[:])
		return dst[:space]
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
	default:
		return nil
	}
}

func putGSOControl(b []byte, seg int) []byte {
	h := (*unix.Cmsghdr)(unsafe.Pointer(&b[0]))
	h.Level = unix.SOL_UDP
	h.Type = unix.UDP_SEGMENT
	h.SetLen(unix.CmsgLen(2))
	binary.NativeEndian.PutUint16(b[unix.CmsgLen(0):], uint16(seg))
	return b[:unix.CmsgLen(2)]
}

func groSegment(oob []byte) int {
	for len(oob) >= unix.SizeofCmsghdr {
		h := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
		length := int(h.Len)
		if length < unix.SizeofCmsghdr || length > len(oob) {
			return 0
		}
		if h.Level == unix.SOL_UDP && h.Type == unix.UDP_GRO {
			switch data := oob[unix.CmsgLen(0):length]; len(data) {
			case 2:
				return int(binary.NativeEndian.Uint16(data))
			case 4:
				return int(binary.NativeEndian.Uint32(data))
			}
			return 0
		}
		next := cmsgAlign(length)
		if next >= len(oob) {
			return 0
		}
		oob = oob[next:]
	}
	return 0
}

const cmsgAlignTo = int(unsafe.Sizeof(uintptr(0)))

func cmsgAlign(n int) int { return (n + cmsgAlignTo - 1) &^ (cmsgAlignTo - 1) }

func segmentationRefused(err error) bool {
	return errors.Is(err, unix.EIO) ||
		errors.Is(err, unix.EINVAL) ||
		errors.Is(err, unix.ENOTSUP) ||
		errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.ENOPROTOOPT)
}
