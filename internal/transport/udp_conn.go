package transport

import (
	"net"
	"net/netip"
	"syscall"
	"time"
)

type udpBaseConn struct {
	counters
	rxRing

	uc  *net.UDPConn
	raw syscall.RawConn
	opt Options

	local     netip.AddrPort
	remote    netip.AddrPort
	connected bool
	is6       bool
	oneOOB    []byte
}

func (c *udpBaseConn) init(uc *net.UDPConn, opt Options, connected bool) {
	c.uc = uc
	c.opt = opt
	c.local = udpLocalAddr(uc)
	c.connected = connected
	c.is6 = isV6UDPSocket(uc)
	if opt.PacketInfo && packetInfoControlSpace > 0 {
		c.oneOOB = make([]byte, packetInfoControlSpace)
	}
	if connected {
		c.remote = udpRemoteAddr(uc)
	}
	if raw, err := uc.SyscallConn(); err == nil {
		c.raw = raw
	}
}

func (c *udpBaseConn) initRing(messages, payload int) {
	c.rxRing = newRxRing(messages, payload, c.opt, &c.counters)
}

func (c *udpBaseConn) requireRaw() {
	if c.raw == nil {
		panic("transport: udp socket without a syscall handle")
	}
}

func (c *udpBaseConn) WriteTo(b []byte, dst netip.AddrPort) error {
	return c.WriteFrom(b, netip.Addr{}, dst)
}

func (c *udpBaseConn) WriteFrom(b []byte, src netip.Addr, dst netip.AddrPort) error {
	if len(b) > c.opt.MaxDatagram {
		c.oversize.Add(1)
		return nil
	}
	var err error
	switch {
	case c.connected:
		_, err = c.uc.Write(b)
	case c.local.Addr().IsUnspecified() && src.IsValid() && !src.IsUnspecified():
		var oobBuf [64]byte
		if oob := putPacketInfo(oobBuf[:], src, c.is6); len(oob) > 0 {
			_, _, err = c.uc.WriteMsgUDPAddrPort(b, oob, dst)
			if err != nil && !tooLarge(err) {
				_, err = c.uc.WriteToUDPAddrPort(b, dst)
			}
		} else {
			_, err = c.uc.WriteToUDPAddrPort(b, dst)
		}
	default:
		_, err = c.uc.WriteToUDPAddrPort(b, dst)
	}
	if err != nil && tooLarge(err) {
		c.noteRejected(len(b))
		return nil
	}
	return err
}

func (c *udpBaseConn) LocalAddr() netip.AddrPort         { return c.local }
func (c *udpBaseConn) RemoteAddr() netip.AddrPort        { return c.remote }
func (c *udpBaseConn) NetConn() net.Conn                 { return c.uc }
func (c *udpBaseConn) Close() error                      { return c.uc.Close() }
func (c *udpBaseConn) SetReadDeadline(t time.Time) error { return c.uc.SetReadDeadline(t) }

func (c *udpBaseConn) readBatch(p []Packet, fill func() error) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if n := c.drain(p); n > 0 {
			return n, nil
		}
		if err := fill(); err != nil {
			return 0, err
		}
	}
}

func (c *udpBaseConn) fillOne() error {
	for {
		c.locals[0] = netip.Addr{}
		var n int
		var addr netip.AddrPort
		var err error
		if len(c.oneOOB) > 0 {
			var oobn int
			n, oobn, _, addr, err = c.uc.ReadMsgUDPAddrPort(c.slice(0), c.oneOOB)
			if local := packetInfo(c.oneOOB[:oobn]); local.IsValid() {
				c.locals[0] = local
			}
		} else {
			n, addr, err = c.uc.ReadFromUDPAddrPort(c.slice(0))
		}
		if err != nil {
			if tooLarge(err) {
				// Windows returns WSAEMSGSIZE on truncated datagrams; count and drop.
				c.oversize.Add(1)
				continue
			}
			if transientRecvErr(err) {
				continue
			}
			return err
		}
		c.lens[0] = int32(n)
		c.segs[0] = 0
		if !c.locals[0].IsValid() {
			c.locals[0] = c.local.Addr()
		}
		if c.connected {
			c.addrs[0] = c.remote
		} else {
			c.addrs[0] = unmap(addr)
		}
		c.arm(1)
		return nil
	}
}

type udpBaseWriter struct {
	c     *udpBaseConn
	q     txQueue
	flush func() error
}

func (w *udpBaseWriter) Push(b []byte, dst netip.AddrPort) error {
	if len(b) > w.c.opt.MaxDatagram {
		w.c.oversize.Add(1)
		return nil
	}
	if !w.c.connected && !dst.IsValid() {
		return net.InvalidAddrError("invalid UDP destination")
	}
	if w.q.push(b, dst) {
		return nil
	}
	if err := w.flush(); err != nil {
		return err
	}
	w.q.push(b, dst)
	return nil
}

func (w *udpBaseWriter) Flush() error { return w.flush() }

func (w *udpBaseWriter) WriteTo(b []byte, dst netip.AddrPort) error {
	return w.c.WriteTo(b, dst)
}

func (w *udpBaseWriter) WriteBatch(payloads [][]byte, dst netip.AddrPort) error {
	for _, payload := range payloads {
		if err := w.Push(payload, dst); err != nil {
			return err
		}
	}
	return w.Flush()
}

func (w *udpBaseWriter) sendEach() error {
	for !w.q.empty() {
		r := &w.q.pending()[0]
		for i := range r.n {
			if err := w.c.WriteTo(r.segment(i), r.dst); err != nil {
				w.q.reset()
				return err
			}
		}
		w.q.advance(1)
	}
	return nil
}
