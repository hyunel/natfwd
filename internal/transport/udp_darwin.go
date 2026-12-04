//go:build darwin

package transport

import (
	"errors"
	"io"
	"net"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
)

type msghdrX struct {
	hdr     unix.Msghdr
	datalen uint64
}

const (
	sysRecvmsgX = 480
	sysSendmsgX = 481
)

type darwinUDPConn struct {
	udpBaseConn

	batched atomic.Bool
	hdrs    []msghdrX
	iovs    []unix.Iovec
	names   []byte
	oobs    []byte
	lastGot int

	rx batchCall
}

func newUDPConn(uc *net.UDPConn, opt Options, _ Result, connected bool) Conn {
	c := &darwinUDPConn{}
	c.init(uc, opt, connected)
	c.requireRaw()
	c.batched.Store(true)
	c.initRing(opt.Batch, opt.MaxDatagram+1)

	c.hdrs = make([]msghdrX, opt.Batch)
	c.iovs = make([]unix.Iovec, opt.Batch)
	c.names = make([]byte, opt.Batch*sockaddrLen)
	if opt.PacketInfo {
		c.oobs = make([]byte, opt.Batch*packetInfoControlSpace)
	}
	c.lastGot = opt.Batch
	c.rx = batchCall{name: "recvmsg_x", run: c.raw.Read}
	c.rx.fn = func(fd uintptr) bool {
		r, _, e := unix.Syscall6(sysRecvmsgX, fd,
			uintptr(unsafe.Pointer(&c.hdrs[0])), uintptr(c.rx.want), 0, 0, 0)
		return c.rx.note(r, e)
	}
	return c
}

func receiveOffloadEnabled(Conn) bool { return false }

func (c *darwinUDPConn) ReadBatch(p []Packet) (int, error) { return c.readBatch(p, c.fill) }

func (c *darwinUDPConn) fill() error {
	if !c.batched.Load() {
		return c.fillOne()
	}
	for i := range c.lastGot {
		h := &c.hdrs[i]
		*h = msghdrX{}
		buf := c.slice(i)
		c.iovs[i].Base = &buf[0]
		c.iovs[i].SetLen(len(buf))
		h.hdr.Iov = &c.iovs[i]
		h.hdr.SetIovlen(1)
		h.datalen = uint64(len(buf))
		if !c.connected {
			h.hdr.Name = &c.names[i*sockaddrLen]
			h.hdr.Namelen = sockaddrLen
		}
		if len(c.oobs) > 0 {
			h.hdr.Control = &c.oobs[i*packetInfoControlSpace]
			h.hdr.SetControllen(packetInfoControlSpace)
		}
	}

	got, err := c.rx.do(len(c.hdrs))
	if err != nil {
		c.lastGot = 0
		if batchUnsupported(err) {
			c.batched.Store(false)
			return c.fillOne()
		}
		return err
	}
	c.lastGot = got
	for i := range got {
		h := &c.hdrs[i]
		c.lens[i] = int32(h.datalen)
		c.segs[i] = 0
		c.locals[i] = c.local.Addr()
		if c.connected {
			c.addrs[i] = c.remote
		} else {
			c.addrs[i] = takeSockaddr(c.names[i*sockaddrLen:], h.hdr.Namelen)
		}
		if h.hdr.Controllen > 0 {
			off := i * packetInfoControlSpace
			if local := packetInfo(c.oobs[off : off+int(h.hdr.Controllen)]); local.IsValid() {
				c.locals[i] = local
			}
		}
	}
	c.arm(got)
	return nil
}

type darwinUDPWriter struct {
	udpBaseWriter

	conn  *darwinUDPConn
	hdrs  []msghdrX
	iovs  []unix.Iovec
	names []byte
	zero  [1]byte

	tx batchCall
}

func (c *darwinUDPConn) NewWriter() Writer {
	limit := min(c.opt.Batch, maxStaged)
	w := &darwinUDPWriter{
		udpBaseWriter: udpBaseWriter{c: &c.udpBaseConn, q: newTxQueue(c.opt, false)},
		conn:          c,
		hdrs:          make([]msghdrX, limit),
		iovs:          make([]unix.Iovec, limit),
		names:         make([]byte, limit*sockaddrLen),
	}
	w.flush = w.sendBatches
	w.tx = batchCall{name: "sendmsg_x", run: c.raw.Write}
	w.tx.fn = func(fd uintptr) bool {
		r, _, e := unix.Syscall6(sysSendmsgX, fd,
			uintptr(unsafe.Pointer(&w.hdrs[0])), uintptr(w.tx.want), 0, 0, 0)
		return w.tx.note(r, e)
	}
	return w
}

func (w *darwinUDPWriter) sendBatches() error {
	for !w.q.empty() {
		if !w.conn.batched.Load() {
			return w.sendEach()
		}
		sent, err := w.tx.do(w.pack())
		if sent > 0 {
			w.q.advance(sent)
		}
		if err == nil {
			if sent == 0 {
				w.q.reset()
				return io.ErrNoProgress
			}
			continue
		}
		if tooLarge(err) {
			w.c.noteRejected(w.q.headSize())
			w.q.advance(1)
			continue
		}
		if batchUnsupported(err) {
			w.conn.batched.Store(false)
			continue
		}
		w.q.reset()
		return err
	}
	return nil
}

func (w *darwinUDPWriter) pack() int {
	pending := w.q.pending()
	n := min(len(pending), len(w.hdrs))
	for i := range n {
		r := &pending[i]
		h := &w.hdrs[i]
		*h = msghdrX{}
		if len(r.buf) > 0 {
			w.iovs[i].Base = &r.buf[0]
		} else {
			w.iovs[i].Base = &w.zero[0]
		}
		w.iovs[i].SetLen(len(r.buf))
		h.hdr.Iov = &w.iovs[i]
		h.hdr.SetIovlen(1)
		h.datalen = uint64(len(r.buf))
		if !w.c.connected {
			name := w.names[i*sockaddrLen:]
			h.hdr.Name = &name[0]
			h.hdr.Namelen = putSockaddr(name, r.dst, w.c.is6)
		}
	}
	return n
}

func batchUnsupported(err error) bool {
	return errors.Is(err, unix.ENOSYS) ||
		errors.Is(err, unix.EINVAL) ||
		errors.Is(err, unix.EPROTONOSUPPORT) ||
		errors.Is(err, unix.EOPNOTSUPP)
}
