package hub

import (
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/hyunel/natfwd/internal/transport"
	"github.com/hyunel/natfwd/internal/wire"
)

const (
	maxProbeSockets    = 32
	probeRetryCooldown = 30 * time.Second
)

type probeSet struct {
	log  *slog.Logger
	opt  transport.Options
	done <-chan struct{}

	mu       sync.RWMutex
	conns    []transport.Conn
	byAddr   map[netip.Addr]transport.Conn
	failedAt map[netip.Addr]time.Time
}

func newProbeSet(log *slog.Logger, done <-chan struct{}) *probeSet {
	return &probeSet{
		log:      log,
		opt:      transport.Options{Batch: 1, MaxDatagram: readBufSize},
		done:     done,
		byAddr:   make(map[netip.Addr]transport.Conn),
		failedAt: make(map[netip.Addr]time.Time),
	}
}

func (p *probeSet) open(mainConns []transport.Conn, singleBind bool) {
	seen := make(map[netip.Addr]bool, len(mainConns))
	for _, c := range mainConns {
		addr := c.LocalAddr().Addr().Unmap()
		if !addr.IsValid() || addr.IsUnspecified() || seen[addr] {
			continue
		}
		seen[addr] = true
		conn, _, err := transport.ListenUDP(netip.AddrPortFrom(addr, 0), p.opt)
		if err != nil {
			p.log.Warn("could not open filtering probe socket", "addr", addr, "err", err)
			continue
		}
		if !p.add(conn) {
			return
		}
	}
	if p.count() == 1 && singleBind {
		p.log.Warn("filtering probes can only test unused ports; expose a second address for address-dependent checks")
	}
}

func (p *probeSet) add(conn transport.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	select {
	case <-p.done:
		conn.Close()
		return false
	default:
		addr := conn.LocalAddr().Addr().Unmap()
		if _, exists := p.byAddr[addr]; exists || len(p.conns) >= maxProbeSockets {
			conn.Close()
			return true
		}
		p.conns = append(p.conns, conn)
		p.byAddr[addr] = conn
		delete(p.failedAt, addr)
		return true
	}
}

func (p *probeSet) count() int {
	p.mu.RLock()
	n := len(p.conns)
	p.mu.RUnlock()
	return n
}

func (p *probeSet) ensure(addr netip.Addr) {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() {
		return
	}
	p.mu.RLock()
	_, known := p.byAddr[addr]
	failed, hasFail := p.failedAt[addr]
	full := len(p.conns) >= maxProbeSockets
	p.mu.RUnlock()
	if known || full || (hasFail && time.Since(failed) < probeRetryCooldown) {
		return
	}

	conn, _, err := transport.ListenUDP(netip.AddrPortFrom(addr, 0), p.opt)
	if err != nil {
		p.mu.Lock()
		p.failedAt[addr] = time.Now()
		p.mu.Unlock()
		p.log.Warn("could not open filtering probe socket", "addr", addr, "err", err)
		return
	}
	p.add(conn)
}

func (p *probeSet) source(want wire.ProbeWant, via netip.Addr, used map[netip.Addr]bool) (transport.Conn, wire.ProbeReason) {
	via = via.Unmap()
	if !via.IsValid() || via.IsUnspecified() {
		return nil, wire.ProbeReasonNoSpareSocket
	}
	p.mu.RLock()
	defer p.mu.RUnlock()

	if want == wire.ProbeFromPort {
		if c := p.byAddr[via]; c != nil {
			return c, wire.ProbeReasonNone
		}
		return nil, wire.ProbeReasonNoSpareSocket
	}

	sameFamily := 0
	for _, c := range p.conns {
		addr := c.LocalAddr().Addr().Unmap()
		if addr.Is4() != via.Is4() {
			continue
		}
		sameFamily++
		if addr != via && !used[addr] {
			return c, wire.ProbeReasonNone
		}
	}
	if sameFamily < 2 {
		return nil, wire.ProbeReasonNoSpareSocket
	}
	return nil, wire.ProbeReasonNoSpareAddr
}

func (p *probeSet) closeAll() {
	p.mu.Lock()
	conns := append([]transport.Conn(nil), p.conns...)
	p.conns = nil
	clear(p.byAddr)
	p.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
}
