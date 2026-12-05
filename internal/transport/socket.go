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
	family       int // 0 = dual-stack/any, 4 = IPv4, 6 = IPv6
	iface        string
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

func sockFamilyFor(netw string) int {
	switch {
	case strings.HasSuffix(netw, "4"):
		return 4
	case strings.HasSuffix(netw, "6"):
		return 6
	default:
		return 0
	}
}

// ResolveBind parses a local WAN/path bind specification:
//   - IP or IP:port (e.g. "192.168.1.10", "192.168.1.10:45000", "[::]:0", ":45000")
//   - IP family keyword: "ipv4" or "ipv6" (optionally with ":port")
//   - Local interface name: "eth0", "Wi-Fi", optionally "/ipv4" or "/ipv6", optionally ":port"
func ResolveBind(s string) (BindSpec, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return BindSpec{}, fmt.Errorf("empty bind specification")
	}

	if ap, err := netip.ParseAddrPort(s); err == nil {
		return BindAddr(ap), nil
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		return BindAddr(netip.AddrPortFrom(ip, 0)), nil
	}
	if strings.HasPrefix(s, ":") {
		port, err := strconv.ParseUint(s[1:], 10, 16)
		if err != nil {
			return BindSpec{}, fmt.Errorf("%q: bad port: %w", s, err)
		}
		return BindSpec{Addr: netip.AddrPortFrom(netip.IPv6Unspecified(), uint16(port))}, nil
	}

	name, port, err := splitOptionalPort(s)
	if err != nil {
		return BindSpec{}, fmt.Errorf("%q: %w", s, err)
	}
	var fam uint8
	if left, right, hasSlash := strings.Cut(name, "/"); hasSlash {
		fam = parseBindFamily(right)
		if fam == 0 {
			return BindSpec{}, fmt.Errorf("%q: unknown address family %q (expected ipv4 or ipv6)", s, right)
		}
		name = strings.TrimSpace(left)
	} else if kwFam := parseBindFamily(name); kwFam != 0 {
		return BindSpec{Addr: netip.AddrPortFrom(unspecForFamily(kwFam), port), Family: kwFam}, nil
	}

	ifi, err := lookupInterface(name)
	if err != nil {
		return BindSpec{}, fmt.Errorf("bind %q is neither a valid IP[:port] nor a local network interface", s)
	}
	return BindSpec{
		Addr:   netip.AddrPortFrom(unspecForFamily(fam), port),
		Iface:  ifi.Name,
		Family: fam,
	}, nil
}

func unspecForFamily(fam uint8) netip.Addr {
	if fam == 4 {
		return netip.IPv4Unspecified()
	}
	return netip.IPv6Unspecified()
}

func parseBindFamily(s string) uint8 {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "ipv4", "v4":
		return 4
	case "ipv6", "v6":
		return 6
	default:
		return 0
	}
}

func splitOptionalPort(s string) (string, uint16, error) {
	idx := strings.LastIndexByte(s, ':')
	if idx <= 0 || idx+1 >= len(s) {
		return s, 0, nil
	}
	portStr := s[idx+1:]
	for i := range len(portStr) {
		if portStr[i] < '0' || portStr[i] > '9' {
			return s, 0, nil
		}
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return "", 0, fmt.Errorf("bad port %q: %w", portStr, err)
	}
	return strings.TrimSpace(s[:idx]), uint16(port), nil
}

func lookupInterface(name string) (*net.Interface, error) {
	if name == "" {
		return nil, fmt.Errorf("empty interface name")
	}
	if ifi, err := net.InterfaceByName(name); err == nil {
		return ifi, nil
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", name, err)
	}
	for i := range ifaces {
		if strings.EqualFold(ifaces[i].Name, name) {
			return &ifaces[i], nil
		}
	}
	return nil, fmt.Errorf("interface %q not found", name)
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
