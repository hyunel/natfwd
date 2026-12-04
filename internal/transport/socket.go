package transport

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
)

type sockConfig struct {
	udp          bool
	rcvBuf       int
	sndBuf       int
	reuseAddr    bool
	reusePort    bool
	dontFragment bool
	packetInfo   bool
}

func socketControl(cfg sockConfig, result *Result) func(string, string, syscall.RawConn) error {
	return func(_, _ string, raw syscall.RawConn) error {
		res, err := applySockOpts(raw, cfg)
		if result != nil {
			*result = res
		}
		return err
	}
}

func networkFor(protocol string, addr netip.Addr, dualStackWildcard bool) string {
	switch {
	case addr.Is4() || addr.Is4In6():
		return protocol + "4"
	case dualStackWildcard && addr.IsUnspecified():
		return protocol
	default:
		return protocol + "6"
	}
}

func addrPort(addr net.Addr) (netip.AddrPort, bool) {
	var ap netip.AddrPort
	switch addr := addr.(type) {
	case *net.TCPAddr:
		ap = addr.AddrPort()
	case *net.UDPAddr:
		ap = addr.AddrPort()
	default:
		return netip.AddrPort{}, false
	}
	if !ap.IsValid() || ap.Port() == 0 {
		return netip.AddrPort{}, false
	}
	return unmap(ap), true
}

func unmap(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// ResolveAddrPort parses an IP:port or resolves a host:port string into an unmapped AddrPort.
func ResolveAddrPort(s string) (netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return unmap(ap), nil
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("%q is not host:port: %w", s, err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("%q: bad port: %w", s, err)
	}
	if host == "" {
		return netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(port)), nil
	}
	addrs, err := net.LookupHost(host)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("resolve %q: %w", host, err)
	}
	for _, a := range addrs {
		if addr, err := netip.ParseAddr(a); err == nil {
			return netip.AddrPortFrom(addr.Unmap(), uint16(port)), nil
		}
	}
	return netip.AddrPort{}, fmt.Errorf("resolve %q: no usable address", host)
}

// SplitList splits a comma-separated string into trimmed non-empty elements.
func SplitList(s string) []string {
	parts := strings.Split(s, ",")
	out := parts[:0]
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
