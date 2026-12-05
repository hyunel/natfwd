//go:build windows

package transport

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	reusePortSupported     = false
	packetInfoControlSpace = 64

	// Winsock IP/IPv6 options and UDP ICMP-reset ioctls.
	ipDontFragment   = 14
	ipv6DontFrag     = 14
	ipPktInfo        = 19
	ipv6PktInfo      = 19
	ipUnicastIf      = 31
	ipv6UnicastIf    = 31
	sioUDPConnReset  = 0x9800000C
	sioUDPNetReset   = 0x9800000F
)

func bindToDevice(h windows.Handle, iface string, family int) error {
	ifi, err := lookupInterface(iface)
	if err != nil {
		return err
	}
	var netIdx [4]byte
	binary.BigEndian.PutUint32(netIdx[:], uint32(ifi.Index))
	switch family {
	case 4:
		if err := windows.Setsockopt(h, windows.IPPROTO_IP, ipUnicastIf, &netIdx[0], 4); err != nil {
			return fmt.Errorf("set IP_UNICAST_IF %q: %w", ifi.Name, err)
		}
	case 6:
		if err := windows.SetsockoptInt(h, windows.IPPROTO_IPV6, ipv6UnicastIf, ifi.Index); err != nil {
			return fmt.Errorf("set IPV6_UNICAST_IF %q: %w", ifi.Name, err)
		}
	default:
		err6 := windows.SetsockoptInt(h, windows.IPPROTO_IPV6, ipv6UnicastIf, ifi.Index)
		err4 := windows.Setsockopt(h, windows.IPPROTO_IP, ipUnicastIf, &netIdx[0], 4)
		if err6 != nil && err4 != nil {
			return fmt.Errorf("set UNICAST_IF %q: %w", ifi.Name, err6)
		}
	}
	return nil
}

func applySockOpts(c syscall.RawConn, cfg sockConfig) (Result, error) {
	var res Result
	var opErr error

	err := c.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		if cfg.iface != "" {
			if err := bindToDevice(h, cfg.iface, cfg.family); err != nil {
				opErr = err
				return
			}
		}
		if cfg.reuseAddr {
			if err := windows.SetsockoptInt(h, windows.SOL_SOCKET, windows.SO_REUSEADDR, 1); err != nil {
				opErr = fmt.Errorf("set SO_REUSEADDR: %w", err)
				return
			}
		}
		if cfg.rcvBuf > 0 {
			if err := windows.SetsockoptInt(h, windows.SOL_SOCKET, windows.SO_RCVBUF, cfg.rcvBuf); err != nil {
				opErr = fmt.Errorf("set SO_RCVBUF: %w", err)
				return
			}
		}
		if cfg.sndBuf > 0 {
			if err := windows.SetsockoptInt(h, windows.SOL_SOCKET, windows.SO_SNDBUF, cfg.sndBuf); err != nil {
				opErr = fmt.Errorf("set SO_SNDBUF: %w", err)
				return
			}
		}
		if got, err := windows.GetsockoptInt(h, windows.SOL_SOCKET, windows.SO_RCVBUF); err == nil {
			res.RcvBuf = got
		}
		if cfg.udp {
			var disable uint32
			var ret uint32
			_ = windows.WSAIoctl(h, sioUDPConnReset, (*byte)(unsafe.Pointer(&disable)), 4, nil, 0, &ret, nil, 0)
			_ = windows.WSAIoctl(h, sioUDPNetReset, (*byte)(unsafe.Pointer(&disable)), 4, nil, 0, &ret, nil, 0)
			if cfg.dontFragment {
				_ = windows.SetsockoptInt(h, windows.IPPROTO_IP, ipDontFragment, 1)
				_ = windows.SetsockoptInt(h, windows.IPPROTO_IPV6, ipv6DontFrag, 1)
			}
			if cfg.packetInfo {
				_ = windows.SetsockoptInt(h, windows.IPPROTO_IP, ipPktInfo, 1)
				_ = windows.SetsockoptInt(h, windows.IPPROTO_IPV6, ipv6PktInfo, 1)
			}
		}
	})
	if err != nil {
		return res, err
	}
	return res, opErr
}

// wsaCmsghdr mirrors Windows WSACMSGHDR.
type wsaCmsghdr struct {
	Len   uintptr
	Level int32
	Type  int32
}

const (
	wsaCmsghdrSize  = int(unsafe.Sizeof(wsaCmsghdr{}))
	wsaCmsghdrAlign = int(unsafe.Sizeof(uintptr(0)))
)

func wsaCmsgAlign(n int) int {
	return (n + wsaCmsghdrAlign - 1) &^ (wsaCmsghdrAlign - 1)
}

func packetInfo(oob []byte) netip.Addr {
	hdrLen := wsaCmsgAlign(wsaCmsghdrSize)
	for len(oob) >= hdrLen {
		h := (*wsaCmsghdr)(unsafe.Pointer(&oob[0]))
		length := int(h.Len)
		if length < hdrLen || length > len(oob) {
			return netip.Addr{}
		}
		data := oob[hdrLen:length]
		switch {
		case h.Level == windows.IPPROTO_IP && h.Type == ipPktInfo && len(data) >= 4:
			return netip.AddrFrom4(*(*[4]byte)(unsafe.Pointer(&data[0])))
		case h.Level == windows.IPPROTO_IPV6 && h.Type == ipv6PktInfo && len(data) >= 16:
			return netip.AddrFrom16(*(*[16]byte)(unsafe.Pointer(&data[0]))).Unmap()
		}
		next := wsaCmsgAlign(length)
		if next >= len(oob) {
			break
		}
		oob = oob[next:]
	}
	return netip.Addr{}
}

func putPacketInfo(dst []byte, src netip.Addr, is6 bool) []byte {
	hdrLen := wsaCmsgAlign(wsaCmsghdrSize)
	if !is6 && src.Unmap().Is4() {
		total := wsaCmsgAlign(hdrLen + 8)
		if len(dst) < total {
			return nil
		}
		clear(dst[:total])
		h := (*wsaCmsghdr)(unsafe.Pointer(&dst[0]))
		h.Len = uintptr(hdrLen + 8)
		h.Level = windows.IPPROTO_IP
		h.Type = ipPktInfo
		a := src.Unmap().As4()
		copy(dst[hdrLen:], a[:])
		return dst[:total]
	}
	if is6 {
		total := wsaCmsgAlign(hdrLen + 20)
		if len(dst) < total {
			return nil
		}
		clear(dst[:total])
		h := (*wsaCmsghdr)(unsafe.Pointer(&dst[0]))
		h.Len = uintptr(hdrLen + 20)
		h.Level = windows.IPPROTO_IPV6
		h.Type = ipv6PktInfo
		a := src.As16()
		copy(dst[hdrLen:], a[:])
		return dst[:total]
	}
	return nil
}

func tooLarge(err error) bool {
	return errors.Is(err, windows.WSAEMSGSIZE) || errors.Is(err, syscall.EMSGSIZE)
}

func transientRecvErr(err error) bool {
	return errors.Is(err, windows.WSAECONNRESET) ||
		errors.Is(err, windows.WSAENETRESET) ||
		errors.Is(err, windows.WSAENOBUFS)
}
