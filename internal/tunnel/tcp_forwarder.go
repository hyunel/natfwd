package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hyunel/natfwd/internal/wire"
)

const (
	tcpOpOpen   byte = 1
	tcpOpData   byte = 2
	tcpOpWindow byte = 3
	tcpOpFin    byte = 4
	tcpOpRst    byte = 5

	tcpStreamHeaderSize = 5                // op(1) + streamID(4)
	tcpWindowBodySize   = 9                // op(1) + streamID(4) + delta(4)
	tcpMaxFrameHeader   = 1 + RedundantSeqSize + tcpStreamHeaderSize
	tcpMaxChunk         = MaxDatagram - 16 // 2032B: fits comfortably within MaxDatagram (2048B)
	tcpStreamWindow     = 256 << 10        // 256 KiB per-stream flow-control credit
	tcpDialTimeout      = 5 * time.Second
	MaxTCPStreams       = 1024
)

type asyncTCPCtrl struct {
	path  wire.PathKey
	op    byte
	id    uint32
	delta uint32
}

// TCPForwarder bridges a local TCP listener (consume) or TCP target service (provide)
// over validated TransportTCP peer paths with per-stream flow control and half-close support.
type TCPForwarder struct {
	pipe    *Pipe
	log     *slog.Logger
	addr    netip.AddrPort
	channel byte

	ctx       context.Context
	cancel    context.CancelFunc
	listeners []net.Listener
	localAddr netip.AddrPort

	nextID  atomic.Uint32
	mu      sync.Mutex
	streams map[uint32]*tcpStream

	ctrlCh chan asyncTCPCtrl
	closed atomic.Bool
	wg     sync.WaitGroup
}

func NewTCPForwarder(pipe *Pipe, log *slog.Logger, name string, addr netip.AddrPort, channel byte) *TCPForwarder {
	role := "consume"
	if channel&ChanPeerOwned != 0 {
		role = "provide"
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &TCPForwarder{
		pipe:    pipe,
		log:     log.With("rule", name, "proto", "tcp", "role", role),
		addr:    addr,
		channel: channel,
		ctx:     ctx,
		cancel:  cancel,
		streams: make(map[uint32]*tcpStream),
		ctrlCh:  make(chan asyncTCPCtrl, 256),
	}
}

func (f *TCPForwarder) Channel() byte             { return f.channel }
func (f *TCPForwarder) LocalAddr() netip.AddrPort { return f.localAddr }
func (f *TCPForwarder) Sweep(_ time.Time)         {}
func (f *TCPForwarder) provide() bool             { return f.channel&ChanPeerOwned != 0 }

func (f *TCPForwarder) Start() error {
	f.wg.Add(1)
	go f.ctrlLoop()
	if f.provide() {
		return nil
	}
	ls, local, err := listenLocalTCP(f.addr)
	if err != nil {
		f.cancel()
		f.wg.Wait()
		return err
	}
	f.listeners = ls
	f.localAddr = local
	f.log.Info("listening for local tcp traffic", "addr", local)
	for _, l := range ls {
		f.wg.Add(1)
		go f.acceptLoop(l)
	}
	return nil
}

func (f *TCPForwarder) ctrlLoop() {
	defer f.wg.Done()
	for {
		select {
		case c := <-f.ctrlCh:
			_ = f.sendCtrl(c.path, c.op, c.id, c.delta)
		case <-f.ctx.Done():
			return
		}
	}
}

func (f *TCPForwarder) queueCtrl(path wire.PathKey, op byte, id, delta uint32) {
	select {
	case f.ctrlCh <- asyncTCPCtrl{path: path, op: op, id: id, delta: delta}:
	default:
	}
}

func (f *TCPForwarder) sendCtrl(path wire.PathKey, op byte, id, delta uint32) error {
	var buf [tcpMaxFrameHeader + 4]byte
	n := f.pipe.FormatTCPHeader(buf[:], f.channel, op, id)
	if op == tcpOpWindow {
		binary.BigEndian.PutUint32(buf[n:n+4], delta)
		n += 4
	}
	return f.pipe.SendTCPPayloads(path, [][]byte{buf[:n]})
}

func (f *TCPForwarder) acceptLoop(l net.Listener) {
	defer f.wg.Done()
	for {
		conn, err := l.Accept()
		if err != nil {
			if f.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			f.log.Debug("local tcp accept failed", "err", err)
			continue
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		id := f.allocID()
		path, ok := f.pipe.PickTCPPath(id)
		if !ok {
			_ = conn.Close()
			continue
		}
		st := newTCPStream(id, path)
		st.setConn(conn)

		f.mu.Lock()
		if f.closed.Load() || len(f.streams) >= MaxTCPStreams {
			f.mu.Unlock()
			_ = conn.Close()
			continue
		}
		f.streams[id] = st
		f.mu.Unlock()

		f.wg.Add(1)
		go f.serveConsumer(st, conn)
	}
}

func (f *TCPForwarder) allocID() uint32 {
	for {
		id := f.nextID.Add(1)
		if id != 0 {
			return id
		}
	}
}

func (f *TCPForwarder) serveConsumer(st *tcpStream, conn net.Conn) {
	defer func() {
		f.removeStream(st.id, st)
		st.closeAll()
		f.wg.Done()
	}()
	if err := f.sendCtrl(st.path, tcpOpOpen, st.id, 0); err != nil {
		st.abort()
		return
	}
	f.pumpStream(st, conn)
}

func (f *TCPForwarder) serveProvider(st *tcpStream) {
	defer func() {
		f.removeStream(st.id, st)
		st.closeAll()
		f.wg.Done()
	}()
	dialer := net.Dialer{Timeout: tcpDialTimeout}
	conn, err := dialer.DialContext(f.ctx, tcpNetworkFor(f.addr.Addr()), f.addr.String())
	if err != nil {
		_ = f.sendCtrl(st.path, tcpOpRst, st.id, 0)
		st.abort()
		return
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	if !st.setConn(conn) {
		return
	}
	f.pumpStream(st, conn)
}

func (f *TCPForwarder) pumpStream(st *tcpStream, conn net.Conn) {
	var ioWG sync.WaitGroup
	ioWG.Add(1)
	go func() {
		defer ioWG.Done()
		f.writeLocalLoop(st, conn)
	}()
	f.readLocalLoop(st, conn)
	ioWG.Wait()
}

func (f *TCPForwarder) readLocalLoop(st *tcpStream, conn net.Conn) {
	const batchCap = 16
	readBuf := make([]byte, batchCap*tcpMaxChunk)
	slab := make([]byte, batchCap*(tcpMaxFrameHeader+tcpMaxChunk))
	payloads := make([][]byte, 0, batchCap)

	for {
		avail := st.waitSendWindow()
		if avail <= 0 {
			return
		}
		n, err := conn.Read(readBuf[:min(len(readBuf), avail)])
		if n > 0 {
			st.consumeSendWindow(n)
			payloads = payloads[:0]
			slabOff := 0
			for off := 0; off < n; {
				chunkLen := min(n-off, tcpMaxChunk)
				frame := slab[slabOff : slabOff+tcpMaxFrameHeader+chunkLen]
				hdrLen := f.pipe.FormatTCPHeader(frame, f.channel, tcpOpData, st.id)
				copy(frame[hdrLen:], readBuf[off:off+chunkLen])
				frame = frame[:hdrLen+chunkLen]
				payloads = append(payloads, frame)
				slabOff += tcpMaxFrameHeader + chunkLen
				off += chunkLen
			}
			if werr := f.pipe.SendTCPPayloads(st.path, payloads); werr != nil {
				st.abort()
				return
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if !st.isAborted() {
					_ = f.sendCtrl(st.path, tcpOpFin, st.id, 0)
				}
				return
			}
			if st.abort() {
				_ = f.sendCtrl(st.path, tcpOpRst, st.id, 0)
			}
			return
		}
	}
}

func (f *TCPForwarder) writeLocalLoop(st *tcpStream, conn net.Conn) {
	consumed := 0
	for {
		chunks, fin, aborted := st.popRecv()
		if aborted {
			return
		}
		for _, chunk := range chunks {
			if _, err := conn.Write(chunk); err != nil {
				if st.abort() {
					_ = f.sendCtrl(st.path, tcpOpRst, st.id, 0)
				}
				return
			}
			consumed += len(chunk)
			if consumed >= tcpStreamWindow/2 {
				st.grantRecvWindow(consumed)
				if err := f.sendCtrl(st.path, tcpOpWindow, st.id, uint32(consumed)); err != nil {
					st.abort()
					return
				}
				consumed = 0
			}
		}
		if fin {
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			return
		}
	}
}

// DeliverPacket processes one stream frame from path without blocking the WAN reader goroutine.
func (f *TCPForwarder) DeliverPacket(path wire.PathKey, body []byte) {
	if len(body) < tcpStreamHeaderSize {
		return
	}
	op := body[0]
	id := binary.BigEndian.Uint32(body[1:5])
	if id == 0 {
		return
	}

	if op == tcpOpOpen {
		if len(body) != tcpStreamHeaderSize || !f.provide() {
			return
		}
		st := newTCPStream(id, path)
		f.mu.Lock()
		if f.closed.Load() || len(f.streams) >= MaxTCPStreams || f.streams[id] != nil {
			f.mu.Unlock()
			f.queueCtrl(path, tcpOpRst, id, 0)
			return
		}
		f.streams[id] = st
		f.mu.Unlock()

		f.wg.Add(1)
		go f.serveProvider(st)
		return
	}

	f.mu.Lock()
	st := f.streams[id]
	f.mu.Unlock()
	if st == nil || st.path != path {
		if op == tcpOpData {
			f.queueCtrl(path, tcpOpRst, id, 0)
		}
		return
	}

	switch op {
	case tcpOpData:
		data := body[tcpStreamHeaderSize:]
		if len(data) == 0 {
			return
		}
		if !st.pushRecv(data) {
			f.queueCtrl(path, tcpOpRst, id, 0)
		}
	case tcpOpWindow:
		if len(body) != tcpWindowBodySize {
			return
		}
		delta := binary.BigEndian.Uint32(body[5:9])
		if delta > 0 {
			st.addSendWindow(int(delta))
		}
	case tcpOpFin:
		if len(body) == tcpStreamHeaderSize {
			st.noteRemoteFin()
		}
	case tcpOpRst:
		if len(body) == tcpStreamHeaderSize {
			st.abort()
		}
	}
}

func (f *TCPForwarder) removeStream(id uint32, st *tcpStream) {
	f.mu.Lock()
	if f.streams[id] == st {
		delete(f.streams, id)
	}
	f.mu.Unlock()
}

func (f *TCPForwarder) OnPathDown(path wire.PathKey) {
	path = path.Normalize()
	f.mu.Lock()
	var victims []*tcpStream
	for _, st := range f.streams {
		if st.path == path {
			victims = append(victims, st)
		}
	}
	f.mu.Unlock()
	for _, st := range victims {
		st.abort()
	}
}

func (f *TCPForwarder) ResetStreams() {
	f.mu.Lock()
	victims := make([]*tcpStream, 0, len(f.streams))
	for _, st := range f.streams {
		victims = append(victims, st)
	}
	f.mu.Unlock()
	for _, st := range victims {
		st.abort()
	}
}

func (f *TCPForwarder) Close() {
	if f.closed.Swap(true) {
		return
	}
	f.cancel()
	for _, l := range f.listeners {
		_ = l.Close()
	}
	f.ResetStreams()
	f.wg.Wait()
}

// --- tcpStream ---

type tcpStream struct {
	id   uint32
	path wire.PathKey

	mu        sync.Mutex
	conn      net.Conn
	sendWin   int
	recvAvail int
	rxQueue   [][]byte
	rxFin     bool
	aborted   bool

	rxWake chan struct{}
	txWake chan struct{}
	done   chan struct{}
}

func newTCPStream(id uint32, path wire.PathKey) *tcpStream {
	return &tcpStream{
		id:        id,
		path:      path.Normalize(),
		sendWin:   tcpStreamWindow,
		recvAvail: tcpStreamWindow,
		rxWake:    make(chan struct{}, 1),
		txWake:    make(chan struct{}, 1),
		done:      make(chan struct{}),
	}
}

func (s *tcpStream) setConn(c net.Conn) bool {
	s.mu.Lock()
	if s.aborted {
		s.mu.Unlock()
		_ = c.Close()
		return false
	}
	s.conn = c
	s.mu.Unlock()
	return true
}

func (s *tcpStream) isAborted() bool {
	s.mu.Lock()
	ab := s.aborted
	s.mu.Unlock()
	return ab
}

// abort transitions the stream into aborted state once, immediately unblocking local socket I/O.
func (s *tcpStream) abort() bool {
	s.mu.Lock()
	if s.aborted {
		s.mu.Unlock()
		return false
	}
	s.aborted = true
	s.rxQueue = nil
	c := s.conn
	close(s.done)
	s.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
	return true
}

func (s *tcpStream) closeAll() {
	s.mu.Lock()
	if !s.aborted {
		s.aborted = true
		close(s.done)
	}
	s.rxQueue = nil
	c := s.conn
	s.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
}

func (s *tcpStream) pushRecv(data []byte) bool {
	s.mu.Lock()
	if s.aborted || s.rxFin {
		s.mu.Unlock()
		return true
	}
	if len(data) > s.recvAvail {
		s.mu.Unlock()
		s.abort()
		return false
	}
	s.recvAvail -= len(data)
	cp := make([]byte, len(data))
	copy(cp, data)
	s.rxQueue = append(s.rxQueue, cp)
	s.mu.Unlock()

	select {
	case s.rxWake <- struct{}{}:
	default:
	}
	return true
}

func (s *tcpStream) noteRemoteFin() {
	s.mu.Lock()
	if !s.aborted {
		s.rxFin = true
	}
	s.mu.Unlock()
	select {
	case s.rxWake <- struct{}{}:
	default:
	}
}

func (s *tcpStream) popRecv() (chunks [][]byte, fin, aborted bool) {
	for {
		s.mu.Lock()
		if s.aborted {
			s.mu.Unlock()
			return nil, false, true
		}
		if len(s.rxQueue) > 0 || s.rxFin {
			chunks = s.rxQueue
			s.rxQueue = nil
			fin = s.rxFin
			s.mu.Unlock()
			return chunks, fin, false
		}
		s.mu.Unlock()

		select {
		case <-s.rxWake:
		case <-s.done:
			return nil, false, true
		}
	}
}

func (s *tcpStream) grantRecvWindow(delta int) {
	s.mu.Lock()
	if !s.aborted {
		s.recvAvail += delta
	}
	s.mu.Unlock()
}

func (s *tcpStream) waitSendWindow() int {
	for {
		s.mu.Lock()
		if s.aborted {
			s.mu.Unlock()
			return 0
		}
		if s.sendWin > 0 {
			avail := s.sendWin
			s.mu.Unlock()
			return avail
		}
		s.mu.Unlock()

		select {
		case <-s.txWake:
		case <-s.done:
			return 0
		}
	}
}

func (s *tcpStream) consumeSendWindow(n int) {
	s.mu.Lock()
	s.sendWin -= n
	s.mu.Unlock()
}

func (s *tcpStream) addSendWindow(delta int) {
	s.mu.Lock()
	if !s.aborted {
		s.sendWin += delta
	}
	s.mu.Unlock()
	select {
	case s.txWake <- struct{}{}:
	default:
	}
}

// --- Local TCP Listener Helpers ---

func tcpNetworkFor(addr netip.Addr) string {
	if addr.Unmap().Is4() {
		return "tcp4"
	}
	return "tcp6"
}

func listenLocalTCP(bind netip.AddrPort) ([]net.Listener, netip.AddrPort, error) {
	first, err := net.Listen(tcpNetworkFor(bind.Addr()), bind.String())
	if err != nil {
		return nil, netip.AddrPort{}, err
	}
	ap := first.Addr().(*net.TCPAddr).AddrPort()
	local := netip.AddrPortFrom(bind.Addr().Unmap(), ap.Port())
	if bind.Addr().Is6() {
		local = netip.AddrPortFrom(bind.Addr(), ap.Port())
	}
	listeners := []net.Listener{first}
	if bind.Addr().Is6() && bind.Addr().IsUnspecified() {
		v4 := netip.AddrPortFrom(netip.IPv4Unspecified(), ap.Port())
		if second, err := net.Listen("tcp4", v4.String()); err == nil {
			listeners = append(listeners, second)
		}
	}
	return listeners, local, nil
}
