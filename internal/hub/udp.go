package hub

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/hyunel/natfwd/internal/transport"
	"github.com/hyunel/natfwd/internal/wire"
)

func (h *Hub) openUDPListeners(binds []netip.AddrPort) ([]netip.AddrPort, error) {
	opt := transport.Options{
		Batch:       16,
		MaxDatagram: readBufSize,
		RcvBuf:      DefaultBufSize,
		SndBuf:      DefaultBufSize,
		PacketInfo:  true,
	}
	addrs := make([]netip.AddrPort, 0, len(binds))
	for _, bind := range binds {
		conn, res, err := transport.ListenUDP(bind, opt)
		if err != nil {
			return nil, err
		}
		if !h.addUDPConn(conn) {
			return nil, nil
		}
		addr := conn.LocalAddr()
		addrs = append(addrs, addr)
		h.log.Info("hub reflector listening",
			"transport", "udp",
			"addr", addr,
			"pubkey", h.cfg.PrivateKey.Public().String(),
			"rcvbuf", res.RcvBuf)
	}
	return addrs, nil
}

func (h *Hub) serveUDP(idx int, conn transport.Conn) {
	pkts := make([]transport.Packet, 16)
	var txBuf [wire.MaxFrameSize]byte
	for {
		n, err := conn.ReadBatch(pkts)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-h.done:
				return
			default:
				h.log.Debug("hub udp read error", "addr", conn.LocalAddr(), "err", err)
				time.Sleep(5 * time.Millisecond)
				continue
			}
		}
		for i := range n {
			h.handleUDP(idx, conn, pkts[i].Local, pkts[i].Addr, pkts[i].Payload, txBuf[:0])
		}
	}
}

func (h *Hub) handleUDP(idx int, conn transport.Conn, local netip.Addr, src netip.AddrPort, b, txBuf []byte) {
	if !local.IsValid() {
		local = conn.LocalAddr().Addr()
	}
	if !wire.Looks(b) {
		h.stats.dropped.Add(1)
		return
	}
	if !h.udpLimiter.allow(src.Addr()) {
		h.stats.rateLimited.Add(1)
		return
	}
	f, err := wire.Parse(b)
	if err != nil {
		h.stats.dropped.Add(1)
		return
	}
	switch f.Type {
	case wire.TypeRegister:
		h.handleRegister(idx, conn, local, src, f, txBuf)
	case wire.TypeKeepalive:
		h.handleKeepalive(idx, conn, local, src, f, txBuf)
	case wire.TypeRelay:
		h.handleRelay(idx, conn, local, src, f, txBuf)
	case wire.TypeProbe:
		h.handleProbe(idx, conn, local, src, f, txBuf)
	default:
		h.stats.dropped.Add(1)
	}
}

func (h *Hub) authenticate(f *wire.Frame) (*registration, bool) {
	reg, ok := h.registry.lookup(f.SenderID)
	if !ok {
		h.stats.unregistered.Add(1)
		return nil, false
	}
	if !reg.authenticate(f) {
		h.stats.dropped.Add(1)
		return nil, false
	}
	return reg, true
}

func (h *Hub) handleProbe(idx int, conn transport.Conn, local netip.Addr, src netip.AddrPort, f *wire.Frame, txBuf []byte) {
	reg, ok := h.authenticate(f)
	if !ok {
		return
	}
	body, err := f.Body()
	if err != nil {
		h.stats.dropped.Add(1)
		return
	}
	req := body.(*wire.Probe)
	h.probes.ensure(local)
	reg.observe(idx, local, src, h.cfg.SessionTTL)
	var used map[netip.Addr]bool
	if req.Want == wire.ProbeFromAddr {
		used = reg.addrsSeen()
	}
	h.stats.probes.Add(1)

	from, reason := h.probes.source(req.Want, local, used)
	if from == nil {
		_ = h.reply(conn, local, src, f.Session, reg,
			&wire.Probed{Status: wire.ProbeRefused, Want: req.Want, Reason: reason}, txBuf)
		return
	}
	if err := h.reply(from, netip.Addr{}, src, f.Session, reg,
		&wire.Probed{Status: wire.ProbeAlternate, Want: req.Want}, txBuf); err != nil {
		_ = h.reply(conn, local, src, f.Session, reg,
			&wire.Probed{Status: wire.ProbeRefused, Want: req.Want, Reason: wire.ProbeReasonNoSpareSocket}, txBuf)
		return
	}
	_ = h.reply(conn, local, src, f.Session, reg,
		&wire.Probed{Status: wire.ProbeDispatched, Want: req.Want}, txBuf)
}

func (h *Hub) handleRegister(idx int, conn transport.Conn, local netip.Addr, src netip.AddrPort, f *wire.Frame, txBuf []byte) {
	pub, ok := h.parseRegister(f)
	if !ok {
		h.stats.dropped.Add(1)
		return
	}

	reg, collision, full := h.registry.precheck(pub)
	if collision != nil {
		h.rejectCollision(pub, *collision, src)
		return
	}
	created := false
	newEndpoint := false

	if reg == nil {
		if full {
			h.rejectFull(pub, src)
			return
		}
		keys, err := wire.Derive(h.cfg.PrivateKey, pub, wire.PurposeHubUDP)
		if err != nil || !f.Verify(&keys.Recv) {
			h.stats.dropped.Add(1)
			return
		}
		var admitted bool
		if reg, admitted, collision, full = h.registry.admit(pub, keys, idx, local, src); collision != nil {
			h.rejectCollision(pub, *collision, src)
			return
		} else if full {
			h.rejectFull(pub, src)
			return
		} else {
			created = admitted
		}
	} else if !f.Verify(&reg.keys.Recv) {
		h.stats.dropped.Add(1)
		return
	}

	if !reg.acceptCounter(f.Epoch, f.Counter) {
		h.stats.dropped.Add(1)
		return
	}
	h.probes.ensure(local)
	if !created {
		newEndpoint = reg.observe(idx, local, src, h.cfg.SessionTTL)
	}
	h.stats.registers.Add(1)

	_ = h.reply(conn, local, src, f.Session, reg, &wire.Registered{Observed: src}, txBuf)
	if created {
		h.log.Info("node registered", "transport", "udp", "pubkey", pub.Short(), "observed", src, "via", conn.LocalAddr())
	} else if newEndpoint {
		h.logObservation(pub, conn.LocalAddr(), src)
	}
}

func (h *Hub) rejectCollision(pub, existing wire.PublicKey, src netip.AddrPort) {
	h.stats.dropped.Add(1)
	h.log.Warn("registration rejected: key id collision",
		"pubkey", pub.Short(), "existing", existing.Short(), "src", src)
}

func (h *Hub) rejectFull(pub wire.PublicKey, src netip.AddrPort) {
	h.stats.dropped.Add(1)
	if h.log.Enabled(context.Background(), slog.LevelDebug) {
		h.log.Debug("registration rejected: session limit reached", "pubkey", pub.Short(), "src", src)
	}
}

func (h *Hub) handleKeepalive(idx int, conn transport.Conn, local netip.Addr, src netip.AddrPort, f *wire.Frame, txBuf []byte) {
	reg, ok := h.authenticate(f)
	if !ok {
		return
	}
	if _, err := f.Body(); err != nil {
		h.stats.dropped.Add(1)
		return
	}
	h.probes.ensure(local)
	newEndpoint := reg.observe(idx, local, src, h.cfg.SessionTTL)
	h.stats.keepalives.Add(1)
	_ = h.reply(conn, local, src, f.Session, reg, &wire.Pong{Observed: src}, txBuf)
	if newEndpoint {
		h.logObservation(reg.pub, conn.LocalAddr(), src)
	}
}

func (h *Hub) handleRelay(idx int, conn transport.Conn, local netip.Addr, src netip.AddrPort, f *wire.Frame, txBuf []byte) {
	sender, ok := h.authenticate(f)
	if !ok {
		return
	}
	body, err := f.Body()
	if err != nil {
		h.stats.dropped.Add(1)
		return
	}
	env := body.(*wire.Relay)
	if sender.observe(idx, local, src, h.cfg.SessionTTL) {
		h.logObservation(sender.pub, conn.LocalAddr(), src)
	}

	if env.Peer == sender.pub.ID() {
		h.stats.dropped.Add(1)
		return
	}
	dst, ok := h.registry.lookup(env.Peer)
	if !ok {
		h.stats.unregistered.Add(1)
		_ = h.reply(conn, local, src, f.Session, sender, &wire.Unregistered{Peer: env.Peer}, txBuf)
		return
	}
	routes := dst.relayRoutes(h.cfg.SessionTTL)
	if len(routes) == 0 {
		h.stats.dropped.Add(1)
		return
	}
	h.stats.relays.Add(1)
	relayed := &wire.Relay{Peer: sender.pub.ID(), Inner: env.Inner}
	for _, rt := range routes {
		_ = h.reply(h.udpConns[rt.sock], rt.local, rt.endpoint, f.Session, dst, relayed, txBuf)
	}
}

func (h *Hub) logObservation(pub wire.PublicKey, via netip.AddrPort, current netip.AddrPort) {
	h.log.Info("node observed on hub address", "transport", "udp", "pubkey", pub.Short(), "observed", current, "via", via)
}

func (h *Hub) reply(conn transport.Conn, local netip.Addr, dst netip.AddrPort, sid wire.SessionID, reg *registration, body wire.Body, txBuf []byte) error {
	out, err := h.sealer.Seal(txBuf[:0], &reg.keys.Send, sid, reg.nextCounter(), body)
	if err != nil {
		return err
	}
	return conn.WriteFrom(out, local, dst)
}
