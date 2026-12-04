//go:build linux

package transport

import (
	"io"
	"net"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
)

type mmsghdr struct {
	hdr unix.Msghdr
	n   uint32
}

const (
	groMessages   = 8
	groBufferSize = 1 << 16
)

type linuxUDPConn struct {
	udpBaseConn

	gso atomic.Bool
	gro bool

	hdrs    []mmsghdr
	iovs    []unix.Iovec
	names   []byte
	oobs    []byte
	lastGot int

	rx batchCall
}

func newUDPConn(uc *net.UDPConn, opt Options, res Result, connected bool) Conn {
	c := &linuxUDPConn{}
	c.gso.Store(res.GSO)
	c.init(uc, opt, connected)
	c.requireRaw()

	messages, payload := opt.Batch, opt.MaxDatagram+1
	// GRO coalesces packets back-to-back, so only slot 0 has headroom.
	if opt.Offload && opt.Headroom == 0 && enableGRO(c.raw) {
		c.gro = true
		messages, payload = groMessages, groBufferSize
	}
	c.initRing(messages, payload)

	c.hdrs = make([]mmsghdr, messages)
	c.iovs = make([]unix.Iovec, messages)
	c.names = make([]byte, messages*sockaddrLen)
	controlSpace := 0
	if opt.PacketInfo {
		controlSpace += packetInfoControlSpace
	}
	if c.gro {
		controlSpace += groControlSpace
	}
	if controlSpace > 0 {
		c.oobs = make([]byte, messages*controlSpace)
	}
	c.lastGot = messages
	c.rx = batchCall{name: "recvmmsg", run: c.raw.Read}
	c.rx.fn = func(fd uintptr) bool {
		r, _, e := unix.Syscall6(unix.SYS_RECVMMSG, fd,
			uintptr(unsafe.Pointer(&c.hdrs[0])), uintptr(c.rx.want), 0, 0, 0)
		return c.rx.note(r, e)
	}
	return c
}

func receiveOffloadEnabled(conn Conn) bool {
	c, ok := conn.(*linuxUDPConn)
	return ok && c.gro
}

func (c *linuxUDPConn) ReadBatch(p []Packet) (int, error) { return c.readBatch(p, c.fill) }

func (c *linuxUDPConn) fill() error {
	controlSpace := 0
	if len(c.oobs) > 0 {
		controlSpace = len(c.oobs) / len(c.hdrs)
	}
	for i := range c.lastGot {
		h := &c.hdrs[i]
		*h = mmsghdr{}
		buf := c.slice(i)
		c.iovs[i].Base = &buf[0]
		c.iovs[i].SetLen(len(buf))
		h.hdr.Iov = &c.iovs[i]
		h.hdr.SetIovlen(1)
		if !c.connected {
			h.hdr.Name = &c.names[i*sockaddrLen]
			h.hdr.Namelen = sockaddrLen
		}
		if controlSpace > 0 {
			h.hdr.Control = &c.oobs[i*controlSpace]
			h.hdr.SetControllen(controlSpace)
		}
	}

	got, err := c.rx.do(len(c.hdrs))
	if err != nil {
		c.lastGot = 0
		return err
	}
	c.lastGot = got
	for i := range got {
		h := &c.hdrs[i]
		c.lens[i] = int32(h.n)
		c.segs[i] = 0
		c.locals[i] = c.local.Addr()
		if c.connected {
			c.addrs[i] = c.remote
		} else {
			c.addrs[i] = takeSockaddr(c.names[i*sockaddrLen:], h.hdr.Namelen)
		}
		if h.hdr.Controllen > 0 {
			off := i * controlSpace
			oob := c.oobs[off : off+int(h.hdr.Controllen)]
			if c.opt.PacketInfo {
				if local := packetInfo(oob); local.IsValid() {
					c.locals[i] = local
				}
			}
			if c.gro {
				c.segs[i] = int32(groSegment(oob))
			}
		}
	}
	c.arm(got)
	return nil
}

type linuxUDPWriter struct {
	udpBaseWriter

	conn  *linuxUDPConn
	gso   bool
	hdrs  []mmsghdr
	iovs  []unix.Iovec
	names []byte
	oobs  []byte
	zero  [1]byte

	tx batchCall
}

func (c *linuxUDPConn) NewWriter() Writer {
	limit := min(c.opt.Batch, maxStaged)
	gso := c.gso.Load()
	w := &linuxUDPWriter{
		udpBaseWriter: udpBaseWriter{c: &c.udpBaseConn, q: newTxQueue(c.opt, gso)},
		conn:          c,
		gso:           gso,
		hdrs:          make([]mmsghdr, limit),
		iovs:          make([]unix.Iovec, limit),
		names:         make([]byte, limit*sockaddrLen),
	}
	if gso {
		w.oobs = make([]byte, limit*gsoControlSpace)
	}
	w.flush = w.sendBatches
	w.tx = batchCall{name: "sendmmsg", run: c.raw.Write}
	w.tx.fn = func(fd uintptr) bool {
		r, _, e := unix.Syscall6(unix.SYS_SENDMMSG, fd,
			uintptr(unsafe.Pointer(&w.hdrs[0])), uintptr(w.tx.want), 0, 0, 0)
		return w.tx.note(r, e)
	}
	return w
}

func (w *linuxUDPWriter) sendBatches() error {
	for !w.q.empty() {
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
			w.c.noteRejectedN(w.q.headSize(), w.q.headCount())
			w.q.advance(1)
			continue
		}
		if w.gso && segmentationRefused(err) {
			w.gso = false
			w.conn.gso.Store(false)
			w.q.split()
			continue
		}
		w.q.reset()
		return err
	}
	return nil
}

func (w *linuxUDPWriter) pack() int {
	pending := w.q.pending()
	n := min(len(pending), len(w.hdrs))
	for i := range n {
		r := &pending[i]
		h := &w.hdrs[i]
		*h = mmsghdr{}
		if len(r.buf) > 0 {
			w.iovs[i].Base = &r.buf[0]
		} else {
			w.iovs[i].Base = &w.zero[0]
		}
		w.iovs[i].SetLen(len(r.buf))
		h.hdr.Iov = &w.iovs[i]
		h.hdr.SetIovlen(1)
		if !w.c.connected {
			name := w.names[i*sockaddrLen:]
			h.hdr.Name = &name[0]
			h.hdr.Namelen = putSockaddr(name, r.dst, w.c.is6)
		}
		if w.gso && r.n > 1 {
			ctl := putGSOControl(w.oobs[i*gsoControlSpace:], r.seg)
			h.hdr.Control = &ctl[0]
			h.hdr.SetControllen(len(ctl))
		}
	}
	return n
}
