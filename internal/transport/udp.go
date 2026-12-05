package transport

import (
	"context"
	"fmt"
	"net"
	"net/netip"
)

const maxUDPPayload = 65507

func resolveUDPOptions(opt Options) Options {
	opt = opt.resolve()
	if opt.MaxDatagram > maxUDPPayload {
		opt.MaxDatagram = maxUDPPayload
	}
	return opt
}

func ListenUDP(bind netip.AddrPort, opt Options) (Conn, Result, error) {
	opt = resolveUDPOptions(opt)
	uc, res, err := listenUDP(bind, opt, false)
	if err != nil {
		return nil, res, err
	}
	conn := newUDPConn(uc, opt, res, false)
	res.GRO = receiveOffloadEnabled(conn)
	return conn, res, nil
}

func ListenUDPShared(bind netip.AddrPort, opt Options) ([]Conn, Result, error) {
	opt = resolveUDPOptions(opt)
	if opt.Readers > 1 && !reusePortSupported {
		opt.Readers = 1
	}
	share := opt.Readers > 1

	uc, res, err := listenUDP(bind, opt, share)
	if err != nil && share {
		share = false
		uc, res, err = listenUDP(bind, opt, false)
	}
	if err != nil {
		return nil, res, err
	}
	first := newUDPConn(uc, opt, res, false)
	res.GRO = receiveOffloadEnabled(first)
	conns := []Conn{first}
	if share {
		addr := netip.AddrPortFrom(bind.Addr(), first.LocalAddr().Port())
		for len(conns) < opt.Readers {
			next, _, nextErr := listenUDP(addr, opt, true)
			if nextErr != nil {
				break
			}
			conns = append(conns, newUDPConn(next, opt, res, false))
		}
	}
	return conns, res, nil
}

func DialUDP(target netip.AddrPort, opt Options) (Conn, error) {
	if !target.IsValid() || target.Port() == 0 {
		return nil, fmt.Errorf("transport: invalid UDP target")
	}
	opt = resolveUDPOptions(opt)
	var res Result
	netw := udpNetworkFor(target.Addr(), false)
	dialer := net.Dialer{
		Control: socketControl(sockConfig{
			udp:          true,
			family:       sockFamilyFor(netw),
			iface:        opt.Interface,
			rcvBuf:       opt.RcvBuf,
			sndBuf:       opt.SndBuf,
			dontFragment: opt.DontFragment,
			packetInfo:   opt.PacketInfo,
		}, &res),
	}
	raw, err := dialer.DialContext(
		context.Background(),
		netw,
		target.String(),
	)
	if err != nil {
		return nil, fmt.Errorf("transport: dial UDP %s: %w", target, err)
	}
	uc, ok := raw.(*net.UDPConn)
	if !ok {
		_ = raw.Close()
		return nil, fmt.Errorf("transport: dial UDP %s returned %T", target, raw)
	}
	return newUDPConn(uc, opt, res, true), nil
}

func listenUDP(bind netip.AddrPort, opt Options, reuse bool) (*net.UDPConn, Result, error) {
	if !bind.IsValid() {
		return nil, Result{}, fmt.Errorf("transport: invalid UDP bind address")
	}
	var res Result
	netw := udpNetworkFor(bind.Addr(), opt.V6Only)
	config := net.ListenConfig{
		Control: socketControl(sockConfig{
			udp:          true,
			family:       sockFamilyFor(netw),
			iface:        opt.Interface,
			rcvBuf:       opt.RcvBuf,
			sndBuf:       opt.SndBuf,
			reusePort:    reuse,
			dontFragment: opt.DontFragment,
			packetInfo:   opt.PacketInfo,
		}, &res),
	}
	packetConn, err := config.ListenPacket(
		context.Background(),
		netw,
		bind.String(),
	)
	if err != nil {
		return nil, res, fmt.Errorf("transport: listen UDP %s: %w", bind, err)
	}
	uc, ok := packetConn.(*net.UDPConn)
	if !ok {
		_ = packetConn.Close()
		return nil, res, fmt.Errorf("transport: listen UDP %s returned %T", bind, packetConn)
	}
	return uc, res, nil
}

func udpNetworkFor(addr netip.Addr, v6Only bool) string {
	return networkFor("udp", addr, !v6Only)
}

func Reaches(local, dst netip.Addr) bool {
	switch {
	case local.Is4() || local.Is4In6():
		return dst.Unmap().Is4()
	case local.IsUnspecified():
		return true
	default:
		return !dst.Unmap().Is4()
	}
}

func udpLocalAddr(conn *net.UDPConn) netip.AddrPort {
	if addr, ok := addrPort(conn.LocalAddr()); ok {
		return addr
	}
	return netip.AddrPort{}
}

func udpRemoteAddr(conn *net.UDPConn) netip.AddrPort {
	if addr, ok := addrPort(conn.RemoteAddr()); ok {
		return addr
	}
	return netip.AddrPort{}
}

func isV6UDPSocket(conn *net.UDPConn) bool {
	addr, ok := conn.LocalAddr().(*net.UDPAddr)
	return ok && addr.IP != nil && addr.IP.To4() == nil
}
