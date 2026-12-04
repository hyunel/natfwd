package tunnel

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/hyunel/natfwd/internal/wire"
)

type Allow struct {
	Proto  wire.Transport // 0 = any, TransportUDP, or TransportTCP
	Prefix netip.Prefix
	Ports  []PortRange
}

type PortRange struct{ Lo, Hi uint16 }

// ACL is an immutable set of CIDR/port/protocol forwarding allowances.
type ACL []Allow

func (acl ACL) Permits(addr netip.AddrPort) bool {
	return acl.PermitsProto(0, addr)
}

func (acl ACL) PermitsProto(proto wire.Transport, addr netip.AddrPort) bool {
	for _, allow := range acl {
		if allow.Proto != 0 && proto != 0 && allow.Proto != proto {
			continue
		}
		if allow.matches(addr) {
			return true
		}
	}
	return false
}

func (a Allow) matches(addr netip.AddrPort) bool {
	if !a.Prefix.Contains(addr.Addr().Unmap()) {
		return false
	}
	if len(a.Ports) == 0 {
		return true
	}
	for _, ports := range a.Ports {
		if addr.Port() >= ports.Lo && addr.Port() <= ports.Hi {
			return true
		}
	}
	return false
}

func AllowAny() ACL {
	return ACL{
		{Prefix: netip.PrefixFrom(netip.IPv4Unspecified(), 0)},
		{Prefix: netip.PrefixFrom(netip.IPv6Unspecified(), 0)},
	}
}

func DenyAll() ACL {
	return ACL{}
}

func ParseACL(entries []string) (ACL, error) {
	if len(entries) == 0 {
		return AllowAny(), nil
	}
	if len(entries) == 1 && strings.EqualFold(strings.TrimSpace(entries[0]), "none") {
		return DenyAll(), nil
	}
	var out ACL
	for _, entry := range entries {
		if strings.EqualFold(strings.TrimSpace(entry), "none") {
			return nil, errors.New(`"none" cannot be combined with other allow entries`)
		}
		allow, err := parseAllow(entry)
		if err != nil {
			return nil, err
		}
		out = append(out, allow...)
	}
	return out, nil
}

func parseAllow(s string) ([]Allow, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty")
	}
	if s == "*" {
		return AllowAny(), nil
	}

	var proto wire.Transport
	lower := strings.ToLower(s)
	switch {
	case strings.HasSuffix(lower, "/tcp"):
		proto = wire.TransportTCP
		s = strings.TrimSpace(s[:len(s)-4])
	case strings.HasSuffix(lower, "/udp"):
		proto = wire.TransportUDP
		s = strings.TrimSpace(s[:len(s)-4])
	}
	if s == "" {
		return nil, errors.New("empty")
	}
	if s == "*" {
		return []Allow{
			{Proto: proto, Prefix: netip.PrefixFrom(netip.IPv4Unspecified(), 0)},
			{Proto: proto, Prefix: netip.PrefixFrom(netip.IPv6Unspecified(), 0)},
		}, nil
	}

	host, ports, hasPorts := s, "", false
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end < 0 {
			return nil, fmt.Errorf("%q has unmatched '['", s)
		}
		inner := s[1:end]
		rest := s[end+1:]
		if strings.HasPrefix(rest, "/") {
			if idx := strings.IndexByte(rest, ':'); idx >= 0 {
				host, ports, hasPorts = inner+rest[:idx], rest[idx+1:], true
			} else {
				host = inner + rest
			}
		} else if strings.HasPrefix(rest, ":") {
			host, ports, hasPorts = inner, rest[1:], true
		} else if rest == "" {
			host = inner
		} else {
			return nil, fmt.Errorf("%q is malformed", s)
		}
	} else {
		if strings.ContainsAny(s, "[]") {
			return nil, fmt.Errorf("%q has misplaced brackets", s)
		}
		if i := strings.LastIndexByte(s, ':'); i >= 0 && strings.Count(s, ":") == 1 {
			host, ports, hasPorts = s[:i], s[i+1:], true
		}
	}
	if hasPorts && strings.TrimSpace(ports) == "" {
		return nil, fmt.Errorf("%q has empty port specification", s)
	}

	var prefixes []netip.Prefix
	switch {
	case host == "*":
		prefixes = []netip.Prefix{
			netip.PrefixFrom(netip.IPv4Unspecified(), 0),
			netip.PrefixFrom(netip.IPv6Unspecified(), 0),
		}
	case strings.Contains(host, "/"):
		prefix, err := netip.ParsePrefix(host)
		if err != nil {
			return nil, fmt.Errorf("%q is not an address prefix", host)
		}
		if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		prefixes = []netip.Prefix{prefix.Masked()}
	default:
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return nil, fmt.Errorf("%q is not an address, prefix or *", host)
		}
		addr = addr.Unmap()
		prefixes = []netip.Prefix{netip.PrefixFrom(addr, addr.BitLen())}
	}

	ranges, err := parsePortRanges(ports)
	if err != nil {
		return nil, err
	}
	out := make([]Allow, 0, len(prefixes))
	for _, prefix := range prefixes {
		out = append(out, Allow{Proto: proto, Prefix: prefix, Ports: ranges})
	}
	return out, nil
}

func parsePortRanges(s string) ([]PortRange, error) {
	if s == "" || s == "*" {
		return nil, nil
	}
	var out []PortRange
	for part := range strings.SplitSeq(s, ",") {
		lo, hi, found := strings.Cut(strings.TrimSpace(part), "-")
		if !found {
			hi = lo
		}
		low, err := parsePort(lo)
		if err != nil {
			return nil, err
		}
		high, err := parsePort(hi)
		if err != nil {
			return nil, err
		}
		if low > high {
			return nil, fmt.Errorf("port range %s starts above its end", part)
		}
		out = append(out, PortRange{Lo: low, Hi: high})
	}
	return out, nil
}

func parsePort(s string) (uint16, error) {
	n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 16)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("%q is not a port between 1 and 65535", s)
	}
	return uint16(n), nil
}
