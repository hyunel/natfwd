package tunnel

import (
	"encoding/binary"
	"errors"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hyunel/natfwd/internal/p2p"
	"github.com/hyunel/natfwd/internal/transport"
	"github.com/hyunel/natfwd/internal/wire"
)

const (
	MaxDatagram      = 2048
	FlowIDSize       = 2
	WireHeader       = 1 + FlowIDSize // channel(1) + flowID(2)
	RedundantSeqSize = 2              // optional uint16 seq after channel in ScheduleRedundant
	EndToEndOverhead = WireHeader + RedundantSeqSize + wire.PacketOverhead
	OuterHopOverhead = 1 + wire.RelayHeaderMaxSize + RedundantSeqSize + wire.PacketOverhead
	MaxDataHeadroom  = EndToEndOverhead + OuterHopOverhead
	MaxWireDatagram  = MaxDatagram + MaxDataHeadroom

	ChanPeerOwned   = 0x80
	ChanReservedMin = 0x7C // Reserved internal/control-plane channels (0x7C..0x7F).
	ChanReservedMax = 0x7F
	MaxChannels     = 256
)

const _ = uint(ChanReservedMin - wire.MaxForwardChannels)

var (
	ErrNoActivePath = errors.New("tunnel: no active path")
	ErrNoDirectPath = errors.New("tunnel: no direct path")
)

type Tuning struct {
	RcvBuf int
	SndBuf int
	Batch  int
}

// TransportSink is the minimal transport hook Pipe needs to dispatch WAN packets.
type TransportSink interface {
	WANWriters() []transport.Writer
	WANGroupIndex(local netip.AddrPort) int
	WriteTCP(path wire.PathKey, payloads [][]byte) error
	WriteRelay(chain wire.RelayChain, payloads [][]byte) error
}

// ChannelHandler handles reserved non-forwarder channels (ChanReservedMin..ChanReservedMax).
type ChannelHandler func(channel byte, path wire.PathKey, payload []byte, stages *StageSet, now time.Time)

// Pipe is the symmetric peer data-plane engine: it owns TX framing/routing/obfuscation
// and RX demuxing/deduplication/dispatch for one peer session.
type Pipe struct {
	sink    TransportSink
	tracker *p2p.Tracker
	tuning  Tuning
	log     *slog.Logger

	protector atomic.Pointer[wire.Protector]
	routes    atomic.Pointer[RouteTable]
	channelFn atomic.Pointer[ChannelHandler]

	// rxRedundantMode: 0 = infer from local plan, 1 = explicit false, 2 = explicit true.
	rxRedundantMode atomic.Int32
	txSeq           atomic.Uint32
	dedupMu         sync.Mutex
	dedup           p2p.Dedup
	senderPool      sync.Pool

	done      chan struct{}
	closeOnce sync.Once
}

func NewPipe(sink TransportSink, tracker *p2p.Tracker, tuning Tuning, log *slog.Logger) *Pipe {
	if log == nil {
		log = slog.Default()
	}
	p := &Pipe{
		sink:    sink,
		tracker: tracker,
		tuning:  tuning,
		log:     log,
		done:    make(chan struct{}),
	}
	p.protector.Store(wire.NewProtector(wire.ObfsConfig{}, nil))
	return p
}

func (p *Pipe) Done() <-chan struct{}           { return p.done }
func (p *Pipe) Tuning() Tuning                  { return p.tuning }
func (p *Pipe) Protector() *wire.Protector      { return p.protector.Load() }
func (p *Pipe) SetProtector(pr *wire.Protector) { p.protector.Store(pr) }
func (p *Pipe) Routes() *RouteTable             { return p.routes.Load() }

func (p *Pipe) SetRxRedundant(on bool) {
	if on {
		p.rxRedundantMode.Store(2)
	} else {
		p.rxRedundantMode.Store(1)
	}
}

func (p *Pipe) expectsRedundantSeq() bool {
	switch p.rxRedundantMode.Load() {
	case 1:
		return false
	case 2:
		return true
	default:
		plan := p.tracker.Plan()
		return plan != nil && plan.Mode == wire.ScheduleRedundant
	}
}

func (p *Pipe) SetRoutes(routes []Route) {
	p.routes.Store(NewRouteTable(routes))
}

func (p *Pipe) OnPathDown(path wire.PathKey) {
	if rt := p.routes.Load(); rt != nil {
		rt.OnPathDown(path)
	}
}

func (p *Pipe) ResetStreams() {
	if rt := p.routes.Load(); rt != nil {
		rt.ResetStreams()
	}
}

func (p *Pipe) PickTCPPath(flowID uint32) (wire.PathKey, bool) {
	return p.tracker.Plan().PickTCP(flowID)
}

func (p *Pipe) FormatTCPHeader(dst []byte, channel, op byte, streamID uint32) int {
	dst[0] = channel
	off := 1
	if plan := p.tracker.Plan(); plan != nil && plan.Mode == wire.ScheduleRedundant {
		binary.BigEndian.PutUint16(dst[1:3], uint16(p.txSeq.Add(1)))
		off = 3
	}
	dst[off] = op
	binary.BigEndian.PutUint32(dst[off+1:off+5], streamID)
	return off + 5
}

func (p *Pipe) SendTCPPayloads(path wire.PathKey, payloads [][]byte) error {
	if len(payloads) == 0 {
		return nil
	}
	plan := p.tracker.Plan()
	if plan == nil || path.Transport != wire.TransportTCP || !plan.AllowsData(path) {
		return ErrNoActivePath
	}
	if err := p.sink.WriteTCP(path, payloads); err != nil {
		return err
	}
	p.tracker.NoteDataSent(path, uint64(len(payloads)))
	return nil
}

func (p *Pipe) RuleCount() int {
	if rt := p.routes.Load(); rt != nil {
		return rt.Count()
	}
	return 0
}

func (p *Pipe) SetChannelHandler(fn ChannelHandler) {
	if fn == nil {
		p.channelFn.Store(nil)
		return
	}
	p.channelFn.Store(&fn)
}

func (p *Pipe) ResetDedup() {
	p.rxRedundantMode.Store(0)
	p.dedupMu.Lock()
	p.dedup.Reset()
	p.dedupMu.Unlock()
}

func (p *Pipe) Sweep(now time.Time) {
	if rt := p.routes.Load(); rt != nil {
		rt.Sweep(now)
	}
}

func (p *Pipe) Close() {
	p.closeOnce.Do(func() { close(p.done) })
	if rt := p.routes.Load(); rt != nil {
		rt.Close()
	}
}

// RoutePacket handles one plaintext tunnel datagram on the RX path.
// It deduplicates ScheduleRedundant packets, dispatches reserved channels,
// and stages forwarder packets into stages (or delivers immediately if stages is nil).
func (p *Pipe) RoutePacket(path wire.PathKey, pkt []byte, stages *StageSet, now time.Time) bool {
	if len(pkt) == 0 {
		return false
	}
	ch := pkt[0]
	body := pkt[1:]

	if p.expectsRedundantSeq() {
		if len(body) < RedundantSeqSize {
			return false
		}
		seq := binary.BigEndian.Uint16(body[:RedundantSeqSize])
		p.dedupMu.Lock()
		ok := p.dedup.Accept(seq)
		p.dedupMu.Unlock()
		if !ok {
			return false
		}
		body = body[RedundantSeqSize:]
	}

	if ch >= ChanReservedMin && ch <= ChanReservedMax {
		if fn := p.channelFn.Load(); fn != nil && *fn != nil {
			(*fn)(ch, path, body, stages, now)
		}
		return true
	}

	if rt := p.routes.Load(); rt != nil {
		if fwd := rt.udp[ch]; fwd != nil {
			if stages != nil {
				stages.Push(fwd, body)
			} else {
				fwd.Deliver([][]byte{body}, now)
			}
		} else if tfwd := rt.tcp[ch]; tfwd != nil && path.Transport == wire.TransportTCP {
			tfwd.DeliverPacket(path, body)
		}
	}
	return true
}

// DeliverOne routes a single data packet and accounts for it in tracker RX counters.
func (p *Pipe) DeliverOne(path wire.PathKey, pkt []byte, now time.Time) {
	if p.RoutePacket(path, pkt, nil, now) {
		p.tracker.NoteDataReceived(path, 1, now)
	}
}

// SendInternal sends a single reserved-channel payload through the active Plan.
func (p *Pipe) SendInternal(channel byte, payload []byte) error {
	s := p.AcquireSender()
	defer p.ReleaseSender(s)
	if !s.Begin() {
		return ErrNoActivePath
	}
	s.SendInternal(channel, payload)
	return s.Flush()
}

// SendDirectParts sends a single reserved-channel packet (head || tail) strictly over direct UDP/TCP paths.
func (p *Pipe) SendDirectParts(channel byte, head, tail []byte) error {
	s := p.AcquireSender()
	defer p.ReleaseSender(s)
	if !s.BeginDirect() || !s.SendDirectParts(channel, head, tail) {
		return ErrNoDirectPath
	}
	return s.Flush()
}

// SendDirectBatch sends a batch of reserved-channel payloads strictly over direct UDP/TCP paths with a single Flush.
func (p *Pipe) SendDirectBatch(channel byte, payloads [][]byte) error {
	if len(payloads) == 0 {
		return nil
	}
	s := p.AcquireSender()
	defer p.ReleaseSender(s)
	if !s.BeginDirect() {
		return ErrNoDirectPath
	}
	for _, b := range payloads {
		if !s.SendDirectParts(channel, b, nil) {
			return ErrNoDirectPath
		}
	}
	return s.Flush()
}

type tcpBatchBuf struct {
	path     wire.PathKey
	payloads [][]byte
}

type relayBatchBuf struct {
	chain    wire.RelayChain
	payloads [][]byte
}

// Sender is a goroutine-local, zero-allocation TX batcher for one Pipe.
type Sender struct {
	pipe *Pipe

	wanWriters   []transport.Writer
	udpDirty     []bool
	tcpBatches   []tcpBatchBuf
	relayBatches []relayBatchBuf
	dupPaths     []wire.PathKey
	maskBufs     [][]byte
	rawBufs      [][]byte
	maskIdx      int
	rawIdx       int

	plan      *p2p.Plan
	prot      *wire.Protector
	redundant bool
}

func (p *Pipe) NewSender() *Sender {
	writers := p.sink.WANWriters()
	return &Sender{
		pipe:       p,
		wanWriters: writers,
		udpDirty:   make([]bool, len(writers)),
	}
}

func (p *Pipe) AcquireSender() *Sender {
	if v := p.senderPool.Get(); v != nil {
		return v.(*Sender)
	}
	return p.NewSender()
}

func (p *Pipe) ReleaseSender(s *Sender) {
	if s != nil {
		s.plan = nil
		s.prot = nil
		p.senderPool.Put(s)
	}
}

func (s *Sender) Begin() bool {
	s.plan = s.pipe.tracker.Plan()
	if s.plan.Empty() {
		return false
	}
	s.prot = s.pipe.protector.Load()
	s.redundant = s.plan.Mode == wire.ScheduleRedundant
	clear(s.udpDirty)
	for i := range s.tcpBatches {
		s.tcpBatches[i].payloads = s.tcpBatches[i].payloads[:0]
	}
	s.tcpBatches = s.tcpBatches[:0]
	for i := range s.relayBatches {
		s.relayBatches[i].payloads = s.relayBatches[i].payloads[:0]
	}
	s.relayBatches = s.relayBatches[:0]
	s.maskIdx = 0
	s.rawIdx = 0
	return true
}

// BeginDirect prepares Sender for traffic that must stay strictly on direct UDP/TCP paths.
func (s *Sender) BeginDirect() bool {
	if !s.Begin() {
		return false
	}
	for i := range s.plan.Active {
		if s.plan.Active[i].Key.Transport.IsDirect() {
			return true
		}
	}
	return false
}

// SendPacket frames and queues a Forwarder packet using zero-copy headroom prepending.
func (s *Sender) SendPacket(channel byte, flowID uint16, pkt *transport.Packet) {
	headerLen := WireHeader
	var framed []byte
	if s.redundant {
		headerLen += RedundantSeqSize
		framed = pkt.Prepend(headerLen)
		framed[0] = channel
		binary.BigEndian.PutUint16(framed[1:3], uint16(s.pipe.txSeq.Add(1)))
		binary.BigEndian.PutUint16(framed[3:5], flowID)
	} else {
		framed = pkt.Prepend(headerLen)
		framed[0] = channel
		binary.BigEndian.PutUint16(framed[1:3], flowID)
	}
	s.send(flowID, framed, nil, pkt, headerLen, false)
}

func (s *Sender) allocFramedBuf(payloadLen int) ([]byte, []byte) {
	headroom := 0
	if s.prot != nil {
		headroom = s.prot.Headroom()
	}
	headerLen := 1
	if s.redundant {
		headerLen += RedundantSeqSize
	}
	total := headroom + headerLen + payloadLen
	if s.rawIdx >= len(s.rawBufs) {
		s.rawBufs = append(s.rawBufs, make([]byte, 0, max(total, MaxWireDatagram)))
	}
	buf := s.rawBufs[s.rawIdx]
	if cap(buf) < total {
		buf = make([]byte, total)
	} else {
		buf = buf[:total]
	}
	s.rawBufs[s.rawIdx] = buf
	s.rawIdx++
	return buf, buf[headroom:]
}

func (s *Sender) frameParts(channel byte, head, tail []byte) ([]byte, []byte) {
	buf, framed := s.allocFramedBuf(len(head) + len(tail))
	framed[0] = channel
	off := 1
	if s.redundant {
		binary.BigEndian.PutUint16(framed[1:3], uint16(s.pipe.txSeq.Add(1)))
		off = 3
	}
	copy(framed[off:], head)
	copy(framed[off+len(head):], tail)
	return buf, framed
}

// SendInternal copies, frames, and queues a payload on a reserved channel.
func (s *Sender) SendInternal(channel byte, payload []byte) {
	buf, framed := s.frameParts(channel, payload, nil)
	s.send(0, framed, buf, nil, 0, false)
}

// SendDirectParts frames (head || tail) onto channel and queues it strictly over direct UDP/TCP paths.
func (s *Sender) SendDirectParts(channel byte, head, tail []byte) bool {
	buf, framed := s.frameParts(channel, head, tail)
	return s.send(0, framed, buf, nil, 0, true)
}

func (s *Sender) pickDirectPath(flowID uint16) (wire.PathKey, bool) {
	if path, ok := s.plan.Pick(flowID); ok && path.Transport.IsDirect() {
		return path, true
	}
	for i := range s.plan.Active {
		if s.plan.Active[i].Key.Transport.IsDirect() {
			return s.plan.Active[i].Key, true
		}
	}
	return wire.PathKey{}, false
}

func (s *Sender) send(flowID uint16, framed, inPlaceBuf []byte, pkt *transport.Packet, headerLen int, directOnly bool) bool {
	prot := s.prot
	sealUDP := func(allowInPlace bool) []byte {
		if prot == nil || !prot.Enabled() {
			return framed
		}
		if allowInPlace {
			if pkt != nil {
				return prot.SealDataInPlace(pkt.Prepend(headerLen + prot.Headroom()))
			}
			if inPlaceBuf != nil {
				return prot.SealDataInPlace(inPlaceBuf)
			}
		}
		return s.sealScratch(prot, framed)
	}

	if s.redundant {
		s.dupPaths = s.plan.PickRedundant(s.dupPaths[:0])
		targets := 0
		for _, path := range s.dupPaths {
			if !directOnly || path.Transport.IsDirect() {
				targets++
			}
		}
		if targets == 0 {
			return false
		}
		usedInPlace := false
		for _, path := range s.dupPaths {
			if directOnly && !path.Transport.IsDirect() {
				continue
			}
			switch path.Transport {
			case wire.TransportUDP:
				inPlace := !usedInPlace && targets == 1
				usedInPlace = usedInPlace || inPlace
				s.pushUDP(path, sealUDP(inPlace))
			case wire.TransportTCP:
				tb := s.getTCPBatch(path)
				tb.payloads = append(tb.payloads, framed)
			case wire.TransportRelay:
				rb := s.getRelayBatch(path.Relay)
				rb.payloads = append(rb.payloads, framed)
			}
		}
		return true
	}

	var (
		path wire.PathKey
		ok   bool
	)
	if directOnly {
		path, ok = s.pickDirectPath(flowID)
	} else {
		path, ok = s.plan.Pick(flowID)
	}
	if !ok {
		return false
	}
	switch path.Transport {
	case wire.TransportUDP:
		s.pushUDP(path, sealUDP(true))
	case wire.TransportTCP:
		tb := s.getTCPBatch(path)
		tb.payloads = append(tb.payloads, framed)
	case wire.TransportRelay:
		rb := s.getRelayBatch(path.Relay)
		rb.payloads = append(rb.payloads, framed)
	}
	return true
}

func (s *Sender) sealScratch(prot *wire.Protector, framed []byte) []byte {
	if s.maskIdx >= len(s.maskBufs) {
		s.maskBufs = append(s.maskBufs, make([]byte, 0, MaxWireDatagram))
	}
	out := prot.SealData(s.maskBufs[s.maskIdx][:0], framed)
	s.maskBufs[s.maskIdx] = out
	s.maskIdx++
	return out
}

func (s *Sender) pushUDP(path wire.PathKey, out []byte) {
	gi := s.pipe.sink.WANGroupIndex(path.Local)
	if err := s.wanWriters[gi].Push(out, path.Remote); err == nil {
		s.udpDirty[gi] = true
		s.pipe.tracker.NoteDataSent(path, 1)
	}
}

func (s *Sender) getTCPBatch(p wire.PathKey) *tcpBatchBuf {
	for i := range s.tcpBatches {
		if s.tcpBatches[i].path == p {
			return &s.tcpBatches[i]
		}
	}
	s.tcpBatches = append(s.tcpBatches, tcpBatchBuf{path: p})
	return &s.tcpBatches[len(s.tcpBatches)-1]
}

func (s *Sender) getRelayBatch(c wire.RelayChain) *relayBatchBuf {
	for i := range s.relayBatches {
		if s.relayBatches[i].chain == c {
			return &s.relayBatches[i]
		}
	}
	s.relayBatches = append(s.relayBatches, relayBatchBuf{chain: c})
	return &s.relayBatches[len(s.relayBatches)-1]
}

func (s *Sender) Flush() error {
	var firstErr error
	for gi, dirty := range s.udpDirty {
		if dirty {
			if err := s.wanWriters[gi].Flush(); err != nil {
				s.pipe.log.Debug("udp path flush failed", "err", err)
				if firstErr == nil {
					firstErr = err
				}
			}
		}
	}
	for i := range s.tcpBatches {
		tb := &s.tcpBatches[i]
		if len(tb.payloads) == 0 {
			continue
		}
		if err := s.pipe.sink.WriteTCP(tb.path, tb.payloads); err != nil {
			s.pipe.log.Debug("tcp path write failed", "err", err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		s.pipe.tracker.NoteDataSent(tb.path, uint64(len(tb.payloads)))
	}
	for i := range s.relayBatches {
		rb := &s.relayBatches[i]
		if len(rb.payloads) == 0 {
			continue
		}
		if err := s.pipe.sink.WriteRelay(rb.chain, rb.payloads); err != nil {
			s.pipe.log.Debug("relay path write failed", "err", err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		s.pipe.tracker.NoteDataSent(wire.RelayPath(rb.chain), uint64(len(rb.payloads)))
	}
	return firstErr
}

// --- Route & RouteTable ---

type Route interface {
	Channel() byte
	Start() error
	Sweep(now time.Time)
	OnPathDown(path wire.PathKey)
	ResetStreams()
	Close()
}

type RouteTable struct {
	udp [MaxChannels]*Forwarder
	tcp [MaxChannels]*TCPForwarder
	all []Route
}

func NewRouteTable(routes []Route) *RouteTable {
	rt := &RouteTable{all: make([]Route, 0, len(routes))}
	for _, r := range routes {
		if r == nil {
			continue
		}
		rxCh := r.Channel() ^ ChanPeerOwned
		switch f := r.(type) {
		case *Forwarder:
			if f == nil {
				continue
			}
			rt.udp[rxCh] = f
		case *TCPForwarder:
			if f == nil {
				continue
			}
			rt.tcp[rxCh] = f
		default:
			continue
		}
		rt.all = append(rt.all, r)
	}
	return rt
}

func (r *RouteTable) Lookup(ch byte) *Forwarder {
	if r == nil {
		return nil
	}
	return r.udp[ch]
}

func (r *RouteTable) LookupTCP(ch byte) *TCPForwarder {
	if r == nil {
		return nil
	}
	return r.tcp[ch]
}

func (r *RouteTable) Start() error {
	for _, f := range r.all {
		if err := f.Start(); err != nil {
			r.Close()
			return err
		}
	}
	return nil
}

func (r *RouteTable) Sweep(now time.Time) {
	for _, f := range r.all {
		f.Sweep(now)
	}
}

func (r *RouteTable) OnPathDown(path wire.PathKey) {
	for _, f := range r.all {
		f.OnPathDown(path)
	}
}

func (r *RouteTable) ResetStreams() {
	for _, f := range r.all {
		f.ResetStreams()
	}
}

func (r *RouteTable) Close() {
	for _, f := range r.all {
		f.Close()
	}
}

func (r *RouteTable) Count() int { return len(r.all) }
