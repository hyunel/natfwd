package transport

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	tcpPacketHeaderSize = 2
	tcpReadBufSize      = 64 << 10
)

var (
	errMalformedStream = errors.New("transport: malformed packet stream")
	errPacketTooLarge  = errors.New("transport: packet too large")
)

type tcpConn struct {
	counters

	raw    net.Conn
	local  netip.AddrPort
	remote netip.AddrPort
	opt    Options

	reader  *bufio.Reader
	readBuf []byte

	writeMu       sync.Mutex
	writeBuf      []byte
	writeDeadline time.Time
}

func newTCPConn(raw net.Conn, opt Options, wrap StreamWrapper) (*tcpConn, error) {
	if raw == nil {
		return nil, net.ErrClosed
	}
	local, localOK := addrPort(raw.LocalAddr())
	remote, remoteOK := addrPort(raw.RemoteAddr())
	if !localOK || !remoteOK {
		_ = raw.Close()
		return nil, errMalformedStream
	}
	if conn, ok := raw.(*net.TCPConn); ok {
		_ = conn.SetNoDelay(true)
		_ = conn.SetKeepAlive(true)
		_ = conn.SetKeepAlivePeriod(opt.KeepAlivePeriod)
	}
	if wrap != nil {
		raw = wrap(raw, remote)
		if raw == nil {
			return nil, errMalformedStream
		}
	}
	slot := opt.Headroom + opt.MaxDatagram
	arenaSize := max(slot, min(opt.Batch*slot, tcpReadBufSize))
	return &tcpConn{
		raw:     raw,
		local:   local,
		remote:  remote,
		opt:     opt,
		reader:  bufio.NewReaderSize(raw, max(tcpReadBufSize, opt.MaxDatagram+tcpPacketHeaderSize)),
		readBuf: make([]byte, arenaSize),
	}, nil
}

func (c *tcpConn) LocalAddr() netip.AddrPort  { return c.local }
func (c *tcpConn) RemoteAddr() netip.AddrPort { return c.remote }
func (c *tcpConn) NetConn() net.Conn          { return c.raw }

func (c *tcpConn) Close() error                       { return c.raw.Close() }
func (c *tcpConn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }

func (c *tcpConn) ReadBatch(packets []Packet) (int, error) {
	if len(packets) == 0 {
		return 0, nil
	}
	var hdr [tcpPacketHeaderSize]byte
	if _, err := io.ReadFull(c.reader, hdr[:]); err != nil {
		return 0, err
	}
	size := int(binary.BigEndian.Uint16(hdr[:]))
	if size > c.opt.MaxDatagram {
		c.oversize.Add(1)
		return 0, errPacketTooLarge
	}
	head := c.opt.Headroom
	payload := c.readBuf[head : head+size]
	if _, err := io.ReadFull(c.reader, payload); err != nil {
		return 0, err
	}
	packets[0] = Packet{
		Payload: payload,
		Addr:    c.remote,
		Local:   c.local.Addr(),
		buf:     c.readBuf[:head+size],
	}
	n := 1
	off := head + size

	// Drain additional complete frames already buffered without blocking.
	for n < len(packets) && c.reader.Buffered() >= tcpPacketHeaderSize {
		peek, err := c.reader.Peek(tcpPacketHeaderSize)
		if err != nil {
			break
		}
		sz := int(binary.BigEndian.Uint16(peek))
		if sz > c.opt.MaxDatagram || c.reader.Buffered() < tcpPacketHeaderSize+sz || off+head+sz > len(c.readBuf) {
			break
		}
		_, _ = c.reader.Discard(tcpPacketHeaderSize)
		p := c.readBuf[off+head : off+head+sz]
		if _, err := io.ReadFull(c.reader, p); err != nil {
			break
		}
		packets[n] = Packet{
			Payload: p,
			Addr:    c.remote,
			Local:   c.local.Addr(),
			buf:     c.readBuf[off : off+head+sz],
		}
		off += head + sz
		n++
	}
	return n, nil
}

func (c *tcpConn) NewWriter() Writer {
	return &tcpWriter{
		conn: c,
		buf:  make([]byte, 0, min(c.opt.Batch, maxStaged)*(tcpPacketHeaderSize+min(c.opt.MaxDatagram, 1500))),
	}
}

func (c *tcpConn) WriteTo(payload []byte, _ netip.AddrPort) error {
	if len(payload) > c.opt.MaxDatagram {
		c.oversize.Add(1)
		return nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.writeBuf = appendTCPFrame(c.writeBuf[:0], payload)
	return c.writeLocked(c.writeBuf)
}

func (c *tcpConn) WriteFrom(payload []byte, _ netip.Addr, dst netip.AddrPort) error {
	return c.WriteTo(payload, dst)
}

func (c *tcpConn) writeLocked(data []byte) error {
	now := time.Now()
	// Refresh write deadline when fewer than half the budget remains.
	if c.opt.WriteTimeout < 200*time.Millisecond || c.writeDeadline.Sub(now) < c.opt.WriteTimeout/2 {
		deadline := now.Add(c.opt.WriteTimeout)
		if err := c.raw.SetWriteDeadline(deadline); err != nil {
			return err
		}
		c.writeDeadline = deadline
	}
	_, err := c.raw.Write(data)
	if err != nil {
		c.writeDeadline = time.Time{}
	}
	return err
}

type tcpWriter struct {
	conn   *tcpConn
	buf    []byte
	staged int
}

func (w *tcpWriter) Push(payload []byte, _ netip.AddrPort) error {
	if len(payload) > w.conn.opt.MaxDatagram {
		w.conn.oversize.Add(1)
		return nil
	}
	if w.staged >= w.conn.opt.Batch {
		if err := w.Flush(); err != nil {
			return err
		}
	}
	w.buf = appendTCPFrame(w.buf, payload)
	w.staged++
	return nil
}

func (w *tcpWriter) Flush() error {
	if w.staged == 0 {
		return nil
	}
	w.conn.writeMu.Lock()
	err := w.conn.writeLocked(w.buf)
	w.conn.writeMu.Unlock()
	w.buf = w.buf[:0]
	w.staged = 0
	return err
}

func (w *tcpWriter) WriteBatch(payloads [][]byte, dst netip.AddrPort) error {
	for _, payload := range payloads {
		if err := w.Push(payload, dst); err != nil {
			return err
		}
	}
	return w.Flush()
}

func (w *tcpWriter) WriteTo(payload []byte, dst netip.AddrPort) error {
	return w.conn.WriteTo(payload, dst)
}

func appendTCPFrame(dst, payload []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(payload)))
	return append(dst, payload...)
}
