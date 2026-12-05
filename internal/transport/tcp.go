package transport

import (
	"context"
	"fmt"
	"net"
	"net/netip"
)

const maxTCPPacketSize = 65535

func resolveTCPOptions(opt Options) Options {
	opt = opt.resolve()
	if opt.MaxDatagram > maxTCPPacketSize {
		opt.MaxDatagram = maxTCPPacketSize
	}
	return opt
}

type tcpListener struct {
	raw   net.Listener
	local netip.AddrPort
	opt   Options
}

func (l *tcpListener) Accept() (Conn, error) {
	raw, err := l.raw.Accept()
	if err != nil {
		return nil, err
	}
	return newTCPConn(raw, l.opt, l.opt.StreamServer)
}

func (l *tcpListener) LocalAddr() netip.AddrPort { return l.local }
func (l *tcpListener) Close() error              { return l.raw.Close() }

func ListenTCP(bind netip.AddrPort, opt Options) ([]Listener, Result, error) {
	if !bind.IsValid() {
		return nil, Result{}, fmt.Errorf("transport: invalid TCP bind address")
	}
	opt = resolveTCPOptions(opt)
	first, res, err := listenTCP(bind, opt)
	if err != nil {
		return nil, res, err
	}
	listeners := []Listener{first}

	if !opt.V6Only && bind.Addr().Is6() && bind.Addr().IsUnspecified() {
		v4 := netip.AddrPortFrom(netip.IPv4Unspecified(), first.local.Port())
		second, _, err := listenTCP(v4, opt)
		if err != nil {
			_ = first.Close()
			return nil, res, err
		}
		listeners = append(listeners, second)
	}
	return listeners, res, nil
}

func listenTCP(bind netip.AddrPort, opt Options) (*tcpListener, Result, error) {
	var res Result
	netw := networkFor("tcp", bind.Addr(), false)
	config := net.ListenConfig{
		Control: socketControl(sockConfig{
			family:    sockFamilyFor(netw),
			iface:     opt.Interface,
			rcvBuf:    opt.RcvBuf,
			sndBuf:    opt.SndBuf,
			reuseAddr: true,
			reusePort: true,
		}, &res),
	}
	raw, err := config.Listen(
		context.Background(),
		netw,
		bind.String(),
	)
	if err != nil {
		return nil, res, fmt.Errorf("transport: listen TCP %s: %w", bind, err)
	}
	local, ok := addrPort(raw.Addr())
	if !ok {
		_ = raw.Close()
		return nil, res, fmt.Errorf("transport: TCP listener returned invalid address %v", raw.Addr())
	}
	return &tcpListener{raw: raw, local: local, opt: opt}, res, nil
}

func DialTCP(
	ctx context.Context,
	local netip.AddrPort,
	remote netip.AddrPort,
	opt Options,
) (Conn, error) {
	if !local.IsValid() || local.Port() == 0 {
		return nil, fmt.Errorf("transport: invalid TCP local address")
	}
	if !remote.IsValid() || remote.Port() == 0 {
		return nil, fmt.Errorf("transport: invalid TCP remote address")
	}
	opt = resolveTCPOptions(opt)
	localAddr := local.Addr().Unmap()
	remoteAddr := remote.Addr().Unmap()
	if localAddr.IsUnspecified() || localAddr.BitLen() != remoteAddr.BitLen() {
		if remoteAddr.Is4() {
			localAddr = netip.IPv4Unspecified()
		} else {
			localAddr = netip.IPv6Unspecified()
		}
	}
	source := netip.AddrPortFrom(localAddr, local.Port())
	netw := networkFor("tcp", remoteAddr, false)
	dialer := net.Dialer{
		LocalAddr: net.TCPAddrFromAddrPort(source),
		Control: socketControl(sockConfig{
			family:    sockFamilyFor(netw),
			iface:     opt.Interface,
			rcvBuf:    opt.RcvBuf,
			sndBuf:    opt.SndBuf,
			reuseAddr: true,
			reusePort: true,
		}, nil),
	}
	raw, err := dialer.DialContext(
		ctx,
		netw,
		netip.AddrPortFrom(remoteAddr, remote.Port()).String(),
	)
	if err != nil {
		return nil, err
	}
	return newTCPConn(raw, opt, opt.StreamClient)
}
