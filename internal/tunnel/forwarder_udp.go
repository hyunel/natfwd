package tunnel

import (
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hyunel/natfwd/internal/transport"
	"github.com/hyunel/natfwd/internal/wire"
)

// UDPForwarder bridges a local UDP port (consume or provide) with a channel on a Pipe.
type UDPForwarder struct {
	pipe     *Pipe
	log      *slog.Logger
	addr     netip.AddrPort
	channel  byte
	flows    *FlowTable
	reported uint64

	local  transport.Conn
	writer transport.Writer
	sendMu sync.Mutex

	closed atomic.Bool
	wg     sync.WaitGroup
}

func NewUDPForwarder(pipe *Pipe, log *slog.Logger, name string, addr netip.AddrPort, channel byte) *UDPForwarder {
	role := "consume"
	if channel&ChanPeerOwned != 0 {
		role = "provide"
	}
	return &UDPForwarder{
		pipe:    pipe,
		log:     log.With("rule", name, "proto", "udp", "role", role),
		addr:    addr,
		channel: channel,
		flows:   NewFlowTable(FlowLimit),
	}
}

func (f *UDPForwarder) Channel() byte               { return f.channel }
func (f *UDPForwarder) OnPathDown(_ wire.PathKey)   {}
func (f *UDPForwarder) ResetStreams()               {}
func (f *UDPForwarder) provide() bool               { return f.channel&ChanPeerOwned != 0 }

func (f *UDPForwarder) Start() error {
	if f.provide() {
		return nil
	}
	conn, res, err := transport.ListenUDP(f.addr, f.opts())
	if err != nil {
		return err
	}
	f.local, f.writer = conn, conn.NewWriter()
	f.log.Info("listening for local traffic",
		"addr", conn.LocalAddr(), "flows", f.flows.Cap(), "rcvbuf", res.RcvBuf)
	f.wg.Add(1)
	go f.readLoop(conn, nil)
	return nil
}

func (f *UDPForwarder) Deliver(payloads [][]byte, now time.Time) {
	if len(payloads) == 0 {
		return
	}
	f.sendMu.Lock()
	defer f.sendMu.Unlock()

	var (
		w    transport.Writer
		conn transport.Conn
		dst  netip.AddrPort
		cur  = -1
	)
	for _, b := range payloads {
		if len(b) < FlowIDSize {
			continue
		}
		id := binary.BigEndian.Uint16(b[:FlowIDSize])
		body := b[FlowIDSize:]
		if int(id) != cur {
			flushWriter(w)
			w, conn, dst = f.targetLocked(id, now)
			cur = int(id)
		}
		if conn != nil {
			if err := conn.WriteTo(body, dst); err != nil {
				f.log.Debug("local write failed", "flow", id, "err", err)
				conn = nil
			}
			continue
		}
		if w == nil {
			continue
		}
		if err := w.Push(body, dst); err != nil {
			f.log.Debug("local write failed", "flow", id, "err", err)
			w = nil
		}
	}
	flushWriter(w)
}

func (f *UDPForwarder) targetLocked(id uint16, now time.Time) (transport.Writer, transport.Conn, netip.AddrPort) {
	if f.closed.Load() {
		return nil, nil, netip.AddrPort{}
	}
	if f.provide() {
		if fl := f.flows.Get(id); fl != nil {
			fl.touch(now)
			return nil, fl.conn, f.addr
		}
		// Release sendMu while dialing a new flow socket so other flows aren't stalled.
		f.sendMu.Unlock()
		fl, err := f.flows.Bind(id, now, f.dialFlow)
		f.sendMu.Lock()
		if err != nil || f.closed.Load() {
			if err != nil {
				f.log.Debug("cannot reach local target", "target", f.addr, "flow", id, "err", err)
			}
			return nil, nil, netip.AddrPort{}
		}
		return nil, fl.conn, f.addr
	}
	fl := f.flows.Get(id)
	if fl == nil {
		return nil, nil, netip.AddrPort{}
	}
	fl.touch(now)
	return f.writer, nil, fl.addr
}

func (f *UDPForwarder) dialFlow(id uint16) (*Flow, error) {
	if f.closed.Load() {
		return nil, net.ErrClosed
	}
	conn, err := transport.DialUDP(f.addr, f.flowOpts())
	if err != nil {
		return nil, err
	}
	fl := &Flow{id: id, conn: conn}
	f.wg.Add(1)
	go f.readLoop(conn, fl)
	return fl, nil
}

func (f *UDPForwarder) readLoop(conn transport.Conn, fixed *Flow) {
	defer f.wg.Done()

	var dedicatedSender *Sender
	batchSize := max(f.pipe.Tuning().Batch, 1)
	if fixed != nil {
		batchSize = min(batchSize, 8)
	} else {
		dedicatedSender = f.pipe.NewSender()
	}
	slots := make([]transport.Packet, batchSize)

	var (
		lastAddr netip.AddrPort
		lastFlow *Flow
	)
	for {
		n, err := conn.ReadBatch(slots)
		if err != nil {
			if f.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			f.log.Debug("local read failed", "err", err)
			continue
		}
		sender := dedicatedSender
		if sender == nil {
			sender = f.pipe.AcquireSender()
		}
		if !sender.Begin() {
			if dedicatedSender == nil {
				f.pipe.ReleaseSender(sender)
			}
			continue
		}
		now := time.Now()
		if fixed != nil {
			fixed.touch(now)
		}
		for i := range n {
			fl := fixed
			if fl == nil {
				src := slots[i].Addr
				if lastFlow == nil || lastFlow.dead.Load() || src != lastAddr {
					lastAddr, lastFlow = src, f.flows.ForAddr(src, now)
				} else {
					lastFlow.touch(now)
				}
				if fl = lastFlow; fl == nil {
					continue
				}
			}
			sender.SendPacket(f.channel, fl.id, &slots[i])
		}
		_ = sender.Flush()
		if dedicatedSender == nil {
			f.pipe.ReleaseSender(sender)
		}
	}
}

func (f *UDPForwarder) Sweep(now time.Time) {
	if n := f.flows.Sweep(now); n > 0 {
		f.log.Debug("reclaimed idle flows", "count", n)
	}
	if n := f.flows.Evicted(); n > f.reported {
		f.log.Warn("flow table full; evicting oldest conversations", "evicted", n, "flows", f.flows.Cap())
		f.reported = n
	}
}

func (f *UDPForwarder) opts() transport.Options {
	t := f.pipe.Tuning()
	return transport.Options{
		RcvBuf:      t.RcvBuf,
		SndBuf:      t.SndBuf,
		Batch:       t.Batch,
		MaxDatagram: MaxDatagram,
		Headroom:    MaxDataHeadroom,
	}
}

func (f *UDPForwarder) flowOpts() transport.Options {
	t := f.pipe.Tuning()
	return transport.Options{
		Batch:       min(max(t.Batch, 1), 8),
		MaxDatagram: MaxDatagram,
		Headroom:    MaxDataHeadroom,
	}
}

func flushWriter(w transport.Writer) {
	if w != nil {
		_ = w.Flush()
	}
}

func (f *UDPForwarder) Close() {
	if f.closed.Swap(true) {
		return
	}
	if f.local != nil {
		f.local.Close()
	}
	f.flows.Close()
	f.wg.Wait()
}
