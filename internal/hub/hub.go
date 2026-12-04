package hub

import (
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

const readBufSize = 2048

type Hub struct {
	cfg    *Config
	log    *slog.Logger
	sealer *wire.Sealer
	allow  map[wire.PublicKey]bool

	conns  []transport.Conn
	connMu sync.Mutex

	tcpListeners []transport.Listener
	tcpConns     map[transport.Conn]struct{}
	tcpIPMu      sync.Mutex
	tcpPerIP     map[netip.Addr]int
	tcpWG        sync.WaitGroup
	tcpSlots     chan struct{}

	registry   *registry
	probes     *probeSet
	limiter    *limiter
	tcpLimiter *limiter

	tcpReplayMu sync.Mutex
	tcpReplays  map[wire.KeyID]*tcpReplayState

	done      chan struct{}
	ready     chan struct{}
	readyOnce sync.Once
	closeOnce sync.Once

	stats counters
}

type counters struct {
	registers    atomic.Uint64
	relays       atomic.Uint64
	keepalives   atomic.Uint64
	probes       atomic.Uint64
	dropped      atomic.Uint64
	rateLimited  atomic.Uint64
	unregistered atomic.Uint64
}

func (c *counters) snapshot() Stats {
	return Stats{
		Registers:    c.registers.Load(),
		Relays:       c.relays.Load(),
		Keepalives:   c.keepalives.Load(),
		Probes:       c.probes.Load(),
		Dropped:      c.dropped.Load(),
		RateLimited:  c.rateLimited.Load(),
		Unregistered: c.unregistered.Load(),
	}
}

type Stats struct {
	Registered   int
	Registers    uint64
	Relays       uint64
	Keepalives   uint64
	Probes       uint64
	Dropped      uint64
	RateLimited  uint64
	Unregistered uint64
}

func New(cfg *Config, log *slog.Logger) (*Hub, error) {
	if log == nil {
		log = slog.Default()
	}
	if cfg == nil || cfg.PrivateKey == nil {
		return nil, errors.New("hub: private key is required")
	}
	sealer := wire.NewSealer(cfg.PrivateKey.Public())
	maxSess := cfg.MaxSessions
	if maxSess <= 0 {
		maxSess = DefaultMaxSessions
	}
	ttl := cfg.SessionTTL
	if ttl < time.Millisecond {
		ttl = DefaultSessionTTL
	}
	cfgCopy := *cfg
	cfgCopy.MaxSessions = maxSess
	cfgCopy.SessionTTL = ttl

	h := &Hub{
		cfg:        &cfgCopy,
		log:        log,
		sealer:     sealer,
		tcpConns:   make(map[transport.Conn]struct{}),
		tcpPerIP:   make(map[netip.Addr]int),
		done:       make(chan struct{}),
		ready:      make(chan struct{}),
		tcpSlots:   make(chan struct{}, maxSess),
		registry:   newRegistry(maxSess),
		limiter:    newLimiter(cfg.RateLimitPPS),
		tcpLimiter: newLimiter(max(cfg.RateLimitPPS, 20)),
		tcpReplays: make(map[wire.KeyID]*tcpReplayState),
	}
	h.probes = newProbeSet(log, h.done)
	if len(cfg.Allow) > 0 {
		h.allow = make(map[wire.PublicKey]bool, len(cfg.Allow))
		for _, p := range cfg.Allow {
			h.allow[p] = true
		}
	}
	return h, nil
}

// Ready is closed once all UDP and TCP listeners are bound and serving.
func (h *Hub) Ready() <-chan struct{} { return h.ready }

// Addrs returns the bound UDP listener addresses once Ready is closed.
func (h *Hub) Addrs() []netip.AddrPort {
	h.connMu.Lock()
	defer h.connMu.Unlock()
	out := make([]netip.AddrPort, len(h.conns))
	for i, c := range h.conns {
		out[i] = c.LocalAddr()
	}
	return out
}

func (h *Hub) Run() error {
	select {
	case <-h.done:
		return nil
	default:
	}
	opt := transport.Options{
		Batch:       16,
		MaxDatagram: readBufSize,
		RcvBuf:      DefaultBufSize,
		SndBuf:      DefaultBufSize,
		PacketInfo:  true,
	}

	for _, bind := range h.cfg.Binds {
		conn, res, err := transport.ListenUDP(bind, opt)
		if err != nil {
			h.closeConns()
			return err
		}
		if !h.addConn(conn) {
			return nil
		}
		h.log.Info("hub reflector listening",
			"transport", "udp",
			"addr", conn.LocalAddr(),
			"pubkey", h.cfg.PrivateKey.Public().String(),
			"rcvbuf", res.RcvBuf)
	}
	if err := h.openTCPListeners(); err != nil {
		h.closeConns()
		return err
	}
	select {
	case <-h.done:
		h.closeConns()
		return nil
	default:
	}
	singleBind := len(h.cfg.Binds) == 1 && !h.cfg.Binds[0].Addr().IsUnspecified()
	if singleBind {
		h.log.Warn("hub bound to a single address; NAT mapping classification will be inconclusive")
	}
	h.probes.open(h.conns, singleBind)
	h.readyOnce.Do(func() { close(h.ready) })
	h.log.Info("hub ready",
		"udp_listeners", len(h.conns),
		"tcp_listeners", len(h.tcpListeners),
		"probe_sockets", h.probes.count(),
		"max_sessions", h.cfg.MaxSessions,
		"rate_limit_pps", h.cfg.RateLimitPPS,
		"session_ttl", h.cfg.SessionTTL,
		"allowlist", len(h.cfg.Allow))

	var wg sync.WaitGroup
	for i, conn := range h.conns {
		wg.Go(func() { h.serve(i, conn) })
	}
	for _, listener := range h.tcpListeners {
		wg.Go(func() { h.serveTCP(listener) })
	}
	wg.Go(h.expireLoop)

	<-h.done
	h.closeConns()
	wg.Wait()
	h.tcpWG.Wait()
	h.logActivity("hub stopped")
	return nil
}

func (h *Hub) Close() {
	h.closeOnce.Do(func() { close(h.done) })
	h.closeConns()
}

func (h *Hub) addConn(conn transport.Conn) bool {
	h.connMu.Lock()
	defer h.connMu.Unlock()
	select {
	case <-h.done:
		conn.Close()
		return false
	default:
		h.conns = append(h.conns, conn)
		return true
	}
}

func (h *Hub) addTCPListener(listener transport.Listener) bool {
	h.connMu.Lock()
	defer h.connMu.Unlock()
	select {
	case <-h.done:
		listener.Close()
		return false
	default:
		h.tcpListeners = append(h.tcpListeners, listener)
		return true
	}
}

func (h *Hub) trackTCPConn(conn transport.Conn) bool {
	h.connMu.Lock()
	defer h.connMu.Unlock()
	select {
	case <-h.done:
		return false
	default:
		h.tcpConns[conn] = struct{}{}
		return true
	}
}

func (h *Hub) untrackTCPConn(conn transport.Conn) {
	h.connMu.Lock()
	delete(h.tcpConns, conn)
	h.connMu.Unlock()
}

func (h *Hub) closeConns() {
	h.connMu.Lock()
	conns := append([]transport.Conn(nil), h.conns...)
	tcpListeners := append([]transport.Listener(nil), h.tcpListeners...)
	tcpConns := make([]transport.Conn, 0, len(h.tcpConns))
	for c := range h.tcpConns {
		tcpConns = append(tcpConns, c)
	}
	h.connMu.Unlock()
	for _, c := range conns {
		c.Close()
	}
	for _, listener := range tcpListeners {
		listener.Close()
	}
	for _, c := range tcpConns {
		c.Close()
	}
	h.probes.closeAll()
}

func (h *Hub) Snapshot() Stats {
	s := h.stats.snapshot()
	s.Registered = h.registry.count()
	return s
}

func (h *Hub) logActivity(message string) {
	s := h.Snapshot()
	h.log.Info(message,
		"registered", s.Registered,
		"registers", s.Registers,
		"relays", s.Relays,
		"keepalives", s.Keepalives,
		"probes", s.Probes,
		"dropped", s.Dropped,
		"rate_limited", s.RateLimited,
		"unregistered", s.Unregistered)
}

func (h *Hub) serve(idx int, conn transport.Conn) {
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
			h.handle(idx, conn, pkts[i].Local, pkts[i].Addr, pkts[i].Payload, txBuf[:0])
		}
	}
}

func (h *Hub) handle(idx int, conn transport.Conn, local netip.Addr, src netip.AddrPort, b, txBuf []byte) {
	if !local.IsValid() {
		local = conn.LocalAddr().Addr()
	}
	if !wire.Looks(b) {
		h.stats.dropped.Add(1)
		return
	}
	if !h.limiter.allow(src.Addr()) {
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

func (h *Hub) expireLoop() {
	interval := max(h.cfg.SessionTTL/2, 50*time.Millisecond)
	t := time.NewTicker(interval)
	defer t.Stop()
	nextActivityLog := time.Now().Add(time.Minute)
	for {
		select {
		case <-h.done:
			return
		case now := <-t.C:
			cutoff := now.Add(-h.cfg.SessionTTL)
			expired := h.registry.expire(cutoff)
			if len(expired) > 0 {
				h.log.Info("node registrations expired", "count", len(expired), "registered", h.registry.count())
			}
			if !now.Before(nextActivityLog) {
				h.logActivity("hub activity")
				nextActivityLog = now.Add(time.Minute)
			}
			h.limiter.sweep()
			h.tcpLimiter.sweep()
			h.sweepTCPReplays(cutoff)
		}
	}
}
