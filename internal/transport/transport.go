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

type Options struct {
	RcvBuf int
	SndBuf int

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
