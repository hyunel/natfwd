package hub

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/hyunel/natfwd/internal/transport"
	"github.com/hyunel/natfwd/internal/wire"
)

const maxTCPPerIP = 16

type tcpReplayState struct {
	pub      wire.PublicKey
	replay   wire.Replay
	lastSeen time.Time
}

func (h *Hub) acceptTCPReplay(pub wire.PublicKey, epoch, counter uint64) bool {
	id := pub.ID()
	now := time.Now()
	h.tcpReplayMu.Lock()
	defer h.tcpReplayMu.Unlock()
	st, ok := h.tcpReplays[id]
	if ok && st.pub != pub {
		return false
	}
	if !ok {
		if len(h.tcpReplays) >= h.cfg.MaxSessions*2 {
			var oldestID wire.KeyID
			var oldestAt time.Time
			for k, v := range h.tcpReplays {
				if oldestAt.IsZero() || v.lastSeen.Before(oldestAt) {
					oldestID, oldestAt = k, v.lastSeen
				}
			}
			delete(h.tcpReplays, oldestID)
		}
		st = &tcpReplayState{pub: pub}
		h.tcpReplays[id] = st
	}
	if !st.replay.Accept(epoch, counter) {
		return false
	}
	st.lastSeen = now
	return true
}

func (h *Hub) sweepTCPReplays(cutoff time.Time) {
	h.tcpReplayMu.Lock()
	defer h.tcpReplayMu.Unlock()
	for id, st := range h.tcpReplays {
		if st.lastSeen.Before(cutoff) {
			delete(h.tcpReplays, id)
		}
	}
}

func (h *Hub) openTCPListeners(binds []netip.AddrPort) error {
	seen := make(map[netip.AddrPort]bool, len(binds))
	for _, bind := range binds {
		listeners, _, err := transport.ListenTCP(bind, transport.Options{
			Batch:       1,
			MaxDatagram: wire.MaxFrameSize,
		})
		if err != nil {
			return fmt.Errorf("hub tcp reflector: %w", err)
		}
		for i, listener := range listeners {
			addr := listener.LocalAddr()
			if seen[addr] {
				listener.Close()
				continue
			}
			seen[addr] = true
			if !h.addTCPListener(listener) {
				for _, unopened := range listeners[i+1:] {
					unopened.Close()
				}
				return nil
			}
			h.log.Info("hub reflector listening", "transport", "tcp", "addr", listener.LocalAddr())
		}
	}
	return nil
}

func (h *Hub) serveTCP(listener transport.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-h.done:
				return
			default:
				h.log.Debug("hub tcp accept error", "addr", listener.LocalAddr(), "err", err)
				time.Sleep(10 * time.Millisecond)
				continue
			}
		}
		if !h.acquireTCPSlot(conn.RemoteAddr().Addr()) {
			h.stats.dropped.Add(1)
			conn.Close()
			continue
		}
		h.tcpWG.Go(func() {
			defer h.releaseTCPSlot(conn.RemoteAddr().Addr())
			h.handleTCP(conn)
		})
	}
}

func (h *Hub) acquireTCPSlot(ip netip.Addr) bool {
	key := bucketKey(ip)
	select {
	case h.tcpSlots <- struct{}{}:
	default:
		return false
	}
	h.tcpIPMu.Lock()
	if h.tcpPerIP[key] >= maxTCPPerIP {
		h.tcpIPMu.Unlock()
		<-h.tcpSlots
		return false
	}
	h.tcpPerIP[key]++
	h.tcpIPMu.Unlock()
	return true
}

func (h *Hub) releaseTCPSlot(ip netip.Addr) {
	key := bucketKey(ip)
	h.tcpIPMu.Lock()
	if n := h.tcpPerIP[key] - 1; n <= 0 {
		delete(h.tcpPerIP, key)
	} else {
		h.tcpPerIP[key] = n
	}
	h.tcpIPMu.Unlock()
	<-h.tcpSlots
}

func (h *Hub) handleTCP(conn transport.Conn) {
	if !h.trackTCPConn(conn) {
		conn.Close()
		return
	}
	defer func() {
		h.untrackTCPConn(conn)
		conn.Close()
	}()

	src := conn.RemoteAddr()
	if !h.tcpLimiter.allow(src.Addr()) {
		h.stats.rateLimited.Add(1)
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	packets := make([]transport.Packet, 1)
	n, err := conn.ReadBatch(packets)
	if err != nil || n != 1 || !wire.Looks(packets[0].Payload) {
		h.stats.dropped.Add(1)
		return
	}
	f, err := wire.Parse(packets[0].Payload)
	if err != nil || f.Type != wire.TypeRegister {
		h.stats.dropped.Add(1)
		return
	}
	pub, ok := h.parseRegister(f)
	if !ok {
		h.stats.dropped.Add(1)
		return
	}
	keys, err := wire.Derive(h.cfg.PrivateKey, pub, wire.PurposeHubTCP)
	if err != nil || !f.Verify(&keys.Recv) || !h.acceptTCPReplay(pub, f.Epoch, f.Counter) {
		h.stats.dropped.Add(1)
		return
	}
	peerID := pub.ID()

	var txBuf [wire.MaxFrameSize]byte
	counter := uint64(0)
	reply := func(sid wire.SessionID, body wire.Body) error {
		counter++
		out, err := h.sealer.Seal(txBuf[:0], &keys.Send, sid, counter, body)
		if err != nil {
			return err
		}
		return conn.WriteTo(out, src)
	}
	if err := reply(f.Session, &wire.Registered{Observed: src}); err != nil {
		return
	}
	h.stats.registers.Add(1)

	for {
		_ = conn.SetReadDeadline(time.Now().Add(h.cfg.SessionTTL))
		n, err = conn.ReadBatch(packets)
		if err != nil || n != 1 {
			return
		}
		pkt := packets[0].Payload
		if !h.tcpLimiter.allow(src.Addr()) {
			h.stats.rateLimited.Add(1)
			continue
		}
		if !wire.Looks(pkt) {
			h.stats.dropped.Add(1)
			return
		}
		f, err = wire.Parse(pkt)
		if err != nil || f.Type != wire.TypeKeepalive || f.SenderID != peerID ||
			!f.Verify(&keys.Recv) || !h.acceptTCPReplay(pub, f.Epoch, f.Counter) {
			h.stats.dropped.Add(1)
			return
		}
		if _, err = f.Body(); err != nil {
			h.stats.dropped.Add(1)
			return
		}
		h.stats.keepalives.Add(1)
		if err := reply(f.Session, &wire.Pong{Observed: src}); err != nil {
			return
		}
	}
}
