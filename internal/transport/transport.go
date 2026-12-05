package transport

import (
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

const (
	DefaultBatch           = 64
	DefaultMaxDatagram     = 2048
	DefaultWriteTimeout    = 5 * time.Second
	DefaultKeepAlivePeriod = 30 * time.Second
)

func ReusePortSupported() bool { return reusePortSupported }

type Packet struct {
	Payload []byte
	Addr    netip.AddrPort
	Local   netip.Addr
	buf     []byte // Payload preceded by reserved headroom.
}

func (p *Packet) Prepend(n int) []byte {
	if n < 0 {
		panic("transport: negative Prepend size")
	}
	off := len(p.buf) - len(p.Payload) - n
	if off < 0 {
		panic("transport: Prepend beyond the reserved headroom")
	}
	return p.buf[off:]
}

type Writer interface {
	Push(payload []byte, dst netip.AddrPort) error
	Flush() error
	WriteBatch(payloads [][]byte, dst netip.AddrPort) error
	WriteTo(payload []byte, dst netip.AddrPort) error
}

type Conn interface {
	ReadBatch(packets []Packet) (int, error)
	NewWriter() Writer
	WriteTo(payload []byte, dst netip.AddrPort) error
	WriteFrom(payload []byte, src netip.Addr, dst netip.AddrPort) error
	LocalAddr() netip.AddrPort
	RemoteAddr() netip.AddrPort
	NetConn() net.Conn
	Stats() Stats
	SetReadDeadline(deadline time.Time) error
	Close() error
}

type StreamWrapper func(net.Conn, netip.AddrPort) net.Conn

type Listener interface {
	Accept() (Conn, error)
	LocalAddr() netip.AddrPort
	Close() error
}

type BindSpec struct {
	Addr   netip.AddrPort
	Iface  string
	Family uint8 // 0 = any/dual-stack, 4 = IPv4, 6 = IPv6
}

// BindAddr wraps an IP[:port] as a normalized BindSpec.
func BindAddr(ap netip.AddrPort) BindSpec {
	if !ap.IsValid() {
		return BindSpec{}
	}
	u := unmap(ap)
	var fam uint8
	switch {
	case u.Addr().Is4():
		fam = 4
	case !ap.Addr().IsUnspecified():
		fam = 6
	}
	return BindSpec{Addr: u, Family: fam}
}

// BindAddrs wraps a slice of IP:port addresses as BindSpecs.
func BindAddrs(addrs ...netip.AddrPort) []BindSpec {
	out := make([]BindSpec, len(addrs))
	for i, ap := range addrs {
		out[i] = BindAddr(ap)
	}
	return out
}

func (b BindSpec) Reaches(dst netip.Addr) bool {
	u := dst.Unmap()
	if !u.IsValid() {
		return false
	}
	switch b.Family {
	case 4:
		return u.Is4()
	case 6:
		return !u.Is4()
	default:
		return Reaches(b.Addr.Addr(), u)
	}
}

// MatchesSocket reports whether a path belongs to this local socket bind.
func (b BindSpec) MatchesSocket(local, remote netip.AddrPort, iface string) bool {
	if iface != b.Iface {
		return false
	}
	if b.Family != 0 && (!remote.IsValid() || remote.Addr().Unmap().Is4() != (b.Family == 4)) {
		return false
	}
	if !b.Addr.IsValid() {
		return true
	}
	if b.Addr.Addr().IsUnspecified() {
		return b.Addr.Port() == 0 || local.Port() == b.Addr.Port()
	}
	return local.Addr().Unmap() == b.Addr.Addr().Unmap() && (b.Addr.Port() == 0 || local.Port() == b.Addr.Port())
}

// MatchRule reports whether a path satisfies this path rule filter and returns its specificity (0..7).
func (b BindSpec) MatchRule(local, remote netip.AddrPort, iface string) (spec int, ok bool) {
	if b.Family != 0 {
		if !remote.IsValid() || remote.Addr().Unmap().Is4() != (b.Family == 4) {
			return 0, false
		}
		spec |= 1
	}
	if b.Iface != "" {
		if iface != b.Iface {
			return 0, false
		}
		spec |= 2
	}
	if b.Addr.IsValid() && (!b.Addr.Addr().IsUnspecified() || b.Addr.Port() != 0) {
		if !local.IsValid() {
			return 0, false
		}
		if b.Addr.Addr().IsUnspecified() {
			if local.Port() != b.Addr.Port() {
				return 0, false
			}
		} else if b.Addr.Port() == 0 {
			if local.Addr().Unmap() != b.Addr.Addr().Unmap() {
				return 0, false
			}
		} else if unmap(local) != unmap(b.Addr) {
			return 0, false
		}
		spec |= 4
	}
	return spec, true
}

func (b BindSpec) String() string {
	s := ""
	if b.Addr.IsValid() {
		s = b.Addr.String()
	}
	if b.Iface != "" {
		if s == "" {
			s = b.Iface
		} else {
			s += "@" + b.Iface
		}
	}
	if b.Family == 6 && (!b.Addr.IsValid() || b.Addr.Addr().IsUnspecified()) {
		s += "/ipv6"
	} else if b.Family == 4 && !b.Addr.IsValid() {
		s += "/ipv4"
	}
	return s
}

type Options struct {
	RcvBuf    int
	SndBuf    int
	Interface string
	V6Only    bool

	Batch       int
	MaxDatagram int
	Headroom    int

	PacketInfo   bool
	Readers      int
	Offload      bool
	DontFragment bool

	WriteTimeout    time.Duration
	KeepAlivePeriod time.Duration
	StreamClient    StreamWrapper
	StreamServer    StreamWrapper
}

func (o Options) resolve() Options {
	if o.Batch <= 0 {
		o.Batch = DefaultBatch
	}
	if o.MaxDatagram <= 0 {
		o.MaxDatagram = DefaultMaxDatagram
	}
	if o.Headroom < 0 {
		o.Headroom = 0
	}
	if o.Readers <= 0 {
		o.Readers = 1
	}
	if o.WriteTimeout <= 0 {
		o.WriteTimeout = DefaultWriteTimeout
	}
	if o.KeepAlivePeriod <= 0 {
		o.KeepAlivePeriod = DefaultKeepAlivePeriod
	}
	return o
}

type Result struct {
	RcvBuf int
	GSO    bool
	GRO    bool
}

type Stats struct {
	Oversize     uint64
	Rejected     uint64
	RejectedSize int
}

type counters struct {
	oversize     atomic.Uint64
	rejected     atomic.Uint64
	rejectedSize atomic.Uint64
}

func (c *counters) Stats() Stats {
	return Stats{
		Oversize:     c.oversize.Load(),
		Rejected:     c.rejected.Load(),
		RejectedSize: int(c.rejectedSize.Load()),
	}
}

func (c *counters) noteRejected(wire int) {
	c.noteRejectedN(wire, 1)
}

func (c *counters) noteRejectedN(wire, n int) {
	c.rejected.Add(uint64(n))
	c.rejectedSize.CompareAndSwap(0, uint64(wire))
}
