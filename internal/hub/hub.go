package hub

import (
	"errors"
	"log/slog"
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

	udpConns []transport.Conn
	connMu   sync.Mutex

	tcpListeners []transport.Listener
	tcpConns     map[transport.Conn]struct{}
	tcpIPMu      sync.Mutex
	tcpPerIP     map[netip.Addr]int
	tcpWG        sync.WaitGroup
	tcpSlots     chan struct{}

	registry   *registry
	probes     *probeSet
	udpLimiter *limiter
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
		udpLimiter: newLimiter(cfg.RateLimitPPS),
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
	out := make([]netip.AddrPort, len(h.udpConns))
	for i, c := range h.udpConns {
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
	addrs, err := h.openUDPListeners(h.cfg.Binds)
	if err != nil {
		h.closeConns()
		return err
	}
	if err := h.openTCPListeners(addrs); err != nil {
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
	h.probes.open(h.udpConns, singleBind)
	h.readyOnce.Do(func() { close(h.ready) })
	h.log.Info("hub ready",
		"udp_listeners", len(h.udpConns),
		"tcp_listeners", len(h.tcpListeners),
		"probe_sockets", h.probes.count(),
		"max_sessions", h.cfg.MaxSessions,
		"rate_limit_pps", h.cfg.RateLimitPPS,
		"session_ttl", h.cfg.SessionTTL,
		"allowlist", len(h.cfg.Allow))

	var wg sync.WaitGroup
	for i, conn := range h.udpConns {
		wg.Go(func() { h.serveUDP(i, conn) })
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

func (h *Hub) addUDPConn(conn transport.Conn) bool {
	h.connMu.Lock()
	defer h.connMu.Unlock()
	select {
	case <-h.done:
		conn.Close()
		return false
	default:
		h.udpConns = append(h.udpConns, conn)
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
	udpConns := append([]transport.Conn(nil), h.udpConns...)
	tcpListeners := append([]transport.Listener(nil), h.tcpListeners...)
	tcpConns := make([]transport.Conn, 0, len(h.tcpConns))
	for c := range h.tcpConns {
		tcpConns = append(tcpConns, c)
	}
	h.connMu.Unlock()
	for _, c := range udpConns {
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

// parseRegister validates a Register frame's body, sender ID, and allowlist.
func (h *Hub) parseRegister(f *wire.Frame) (wire.PublicKey, bool) {
	body, err := f.Body()
	if err != nil {
		return wire.PublicKey{}, false
	}
	req, isReg := body.(*wire.Register)
	if !isReg || f.SenderID != req.PubKey.ID() {
		return wire.PublicKey{}, false
	}
	if h.allow != nil && !h.allow[req.PubKey] {
		return wire.PublicKey{}, false
	}
	return req.PubKey, true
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
			h.udpLimiter.sweep()
			h.tcpLimiter.sweep()
			h.sweepTCPReplays(cutoff)
		}
	}
}
