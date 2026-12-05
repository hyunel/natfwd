package wire

import (
	"bytes"
	"net/netip"
	"strings"
)

type Transport uint8

const (
	TransportUDP Transport = iota + 1
	TransportTCP
	TransportRelay
)

func (t Transport) String() string {
	switch t {
	case TransportUDP:
		return "udp"
	case TransportTCP:
		return "tcp"
	case TransportRelay:
		return "relay"
	default:
		return "unknown"
	}
}

func (t Transport) Valid() bool {
	return t == TransportUDP || t == TransportTCP || t == TransportRelay
}

func (t Transport) IsDirect() bool {
	return t == TransportUDP || t == TransportTCP
}

const (
	MaxRelayHops       = 4
	RelayHeaderMaxSize = 2 + (MaxRelayHops+1)*IDSize
)

// RelayChain is a fixed-size, comparable value representing 1..MaxRelayHops transit KeyIDs.
type RelayChain struct {
	Len  uint8
	Hops [MaxRelayHops]KeyID
}

func NewRelayChain(hops ...KeyID) (RelayChain, bool) {
	if len(hops) == 0 || len(hops) > MaxRelayHops {
		return RelayChain{}, false
	}
	var c RelayChain
	c.Len = uint8(len(hops))
	for i, h := range hops {
		if h == (KeyID{}) {
			return RelayChain{}, false
		}
		for j := range i {
			if c.Hops[j] == h {
				return RelayChain{}, false
			}
		}
		c.Hops[i] = h
	}
	return c, true
}

func (c RelayChain) Normalize() RelayChain {
	if c.Len == 0 || int(c.Len) > MaxRelayHops {
		return RelayChain{}
	}
	for i := int(c.Len); i < MaxRelayHops; i++ {
		c.Hops[i] = KeyID{}
	}
	return c
}

func (c RelayChain) Valid() bool {
	if c.Len == 0 || int(c.Len) > MaxRelayHops {
		return false
	}
	for i := range int(c.Len) {
		if c.Hops[i] == (KeyID{}) {
			return false
		}
		for j := range i {
			if c.Hops[j] == c.Hops[i] {
				return false
			}
		}
	}
	for i := int(c.Len); i < MaxRelayHops; i++ {
		if c.Hops[i] != (KeyID{}) {
			return false
		}
	}
	return true
}

func (c RelayChain) Slice() []KeyID {
	if c.Len == 0 || int(c.Len) > MaxRelayHops {
		return nil
	}
	return c.Hops[:c.Len]
}

func (c RelayChain) First() KeyID {
	if c.Len == 0 {
		return KeyID{}
	}
	return c.Hops[0]
}

func (c RelayChain) Contains(id KeyID) bool {
	for i := range min(int(c.Len), MaxRelayHops) {
		if c.Hops[i] == id {
			return true
		}
	}
	return false
}

func (c RelayChain) HasPrefix(prefix RelayChain) bool {
	if prefix.Len == 0 || prefix.Len > c.Len || int(c.Len) > MaxRelayHops {
		return false
	}
	for i := range int(prefix.Len) {
		if c.Hops[i] != prefix.Hops[i] {
			return false
		}
	}
	return true
}

func (c RelayChain) Compare(other RelayChain) int {
	if c.Len != other.Len {
		if c.Len < other.Len {
			return -1
		}
		return 1
	}
	for i := range min(int(c.Len), MaxRelayHops) {
		if cmp := bytes.Compare(c.Hops[i][:], other.Hops[i][:]); cmp != 0 {
			return cmp
		}
	}
	return 0
}

func (c RelayChain) String() string {
	if c.Len == 0 || int(c.Len) > MaxRelayHops {
		return ""
	}
	if c.Len == 1 {
		return c.Hops[0].Short()
	}
	var b strings.Builder
	for i := range int(c.Len) {
		if i > 0 {
			b.WriteString("->")
		}
		b.WriteString(c.Hops[i].Short())
	}
	return b.String()
}

type Origin uint8

const (
	OriginHost Origin = iota + 1
	OriginReflected
	OriginPredicted
	OriginPeerReflexive // ICE prflx: discovered dynamically from an authenticated peer packet.
)

type ScheduleMode uint8

const (
	ScheduleFailover ScheduleMode = iota
	ScheduleLowestLatency
	SchedulePerFlow
	ScheduleWeighted
	ScheduleRedundant
)

func (m ScheduleMode) String() string {
	switch m {
	case ScheduleFailover:
		return "failover"
	case ScheduleLowestLatency:
		return "lowest-latency"
	case SchedulePerFlow:
		return "per-flow"
	case ScheduleWeighted:
		return "weighted"
	case ScheduleRedundant:
		return "redundant"
	default:
		return "unknown"
	}
}

func (m ScheduleMode) Valid() bool { return m <= ScheduleRedundant }

func ParseScheduleMode(s string) (ScheduleMode, bool) {
	switch s {
	case "", "failover":
		return ScheduleFailover, true
	case "lowest-latency":
		return ScheduleLowestLatency, true
	case "per-flow":
		return SchedulePerFlow, true
	case "weighted":
		return ScheduleWeighted, true
	case "redundant":
		return ScheduleRedundant, true
	default:
		return ScheduleFailover, false
	}
}

type PathKey struct {
	Transport Transport
	Local     netip.AddrPort
	Remote    netip.AddrPort
	Relay     RelayChain
	Iface     string
}

func (p PathKey) Valid() bool {
	if p.Transport == TransportRelay {
		return p.Relay.Valid() && !p.Local.IsValid() && !p.Remote.IsValid() && p.Iface == ""
	}
	return p.Transport.IsDirect() && p.Relay.Len == 0 && p.Relay == (RelayChain{}) &&
		p.Remote.IsValid() && p.Remote.Port() != 0 &&
		(!p.Local.IsValid() || p.Local.Port() != 0)
}

func (p PathKey) Normalize() PathKey {
	if p.Transport == TransportRelay {
		return PathKey{
			Transport: TransportRelay,
			Relay:     p.Relay.Normalize(),
		}
	}
	p.Relay = RelayChain{}
	if p.Local.IsValid() {
		p.Local = netip.AddrPortFrom(p.Local.Addr().Unmap(), p.Local.Port())
	}
	if p.Remote.IsValid() {
		p.Remote = netip.AddrPortFrom(p.Remote.Addr().Unmap(), p.Remote.Port())
	}
	return p
}

func UDPWithLocal(local, remote netip.AddrPort) PathKey {
	return PathKey{Transport: TransportUDP, Local: local, Remote: remote}.Normalize()
}

func RelayPath(chain RelayChain) PathKey {
	return PathKey{Transport: TransportRelay, Relay: chain.Normalize()}
}

func (p PathKey) String() string {
	if p.Transport == TransportRelay {
		return "relay:" + p.Relay.String()
	}
	if p.Local.IsValid() {
		local := p.Local.String()
		if p.Iface != "" {
			local += "@" + p.Iface
		}
		return p.Transport.String() + ":" + local + "->" + p.Remote.String()
	}
	if p.Iface != "" {
		return p.Transport.String() + ":@" + p.Iface + "->" + p.Remote.String()
	}
	return p.Transport.String() + ":" + p.Remote.String()
}

type Candidate struct {
	Transport Transport
	Endpoint  netip.AddrPort
	Origin    Origin
}

func (c Candidate) Valid() bool {
	return c.Transport.IsDirect() && c.Endpoint.IsValid() && c.Endpoint.Port() != 0
}

func (c Candidate) Normalize() Candidate {
	if c.Endpoint.IsValid() {
		c.Endpoint = netip.AddrPortFrom(c.Endpoint.Addr().Unmap(), c.Endpoint.Port())
	}
	return c
}
