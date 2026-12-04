package hub

import (
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hyunel/natfwd/internal/wire"
)

const (
	maxRoutesPerNode = 16
	maxHubAddrsSeen  = 32
	maxRelayFanout   = 4
)

type clientRoute struct {
	sock     int
	local    netip.Addr
	endpoint netip.AddrPort
}

type registration struct {
	pub  wire.PublicKey
	keys *wire.Keys

	counter    atomic.Uint64
	lastSeenNS atomic.Int64

	mu       sync.Mutex
	routes   map[clientRoute]time.Time
	hubAddrs map[netip.Addr]struct{}
	replay   wire.Replay
}

func (r *registration) authenticate(f *wire.Frame) bool {
	return f.Verify(&r.keys.Recv) && r.acceptCounter(f.Epoch, f.Counter)
}

func (r *registration) acceptCounter(epoch, counter uint64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.replay.Accept(epoch, counter)
}

func (r *registration) observe(sock int, local netip.Addr, src netip.AddrPort, ttl time.Duration) (newEndpoint bool) {
	now := time.Now()
	r.lastSeenNS.Store(now.UnixNano())
	local = local.Unmap()

	r.mu.Lock()
	defer r.mu.Unlock()
	if local.IsValid() && len(r.hubAddrs) < maxHubAddrsSeen {
		r.hubAddrs[local] = struct{}{}
	}
	cutoff := now.Add(-ttl)
	endpointSeen := false
	for rt, at := range r.routes {
		if at.Before(cutoff) {
			delete(r.routes, rt)
			continue
		}
		if rt.endpoint == src {
			endpointSeen = true
		}
	}
	key := clientRoute{sock: sock, local: local, endpoint: src}
	if _, existed := r.routes[key]; !existed && len(r.routes) >= maxRoutesPerNode {
		var oldestKey clientRoute
		var oldestAt time.Time
		for k, at := range r.routes {
			if oldestAt.IsZero() || at.Before(oldestAt) {
				oldestKey, oldestAt = k, at
			}
		}
		delete(r.routes, oldestKey)
	}
	r.routes[key] = now
	return !endpointSeen
}

func (r *registration) addrsSeen() map[netip.Addr]bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[netip.Addr]bool, len(r.hubAddrs))
	for addr := range r.hubAddrs {
		out[addr] = true
	}
	return out
}

func (r *registration) relayRoutes(ttl time.Duration) []clientRoute {
	cutoff := time.Now().Add(-ttl)
	type timedRoute struct {
		route clientRoute
		at    time.Time
	}
	r.mu.Lock()
	byEndpoint := make(map[netip.AddrPort]timedRoute, len(r.routes))
	for rt, at := range r.routes {
		if at.Before(cutoff) {
			delete(r.routes, rt)
			continue
		}
		if cur, ok := byEndpoint[rt.endpoint]; !ok || at.After(cur.at) {
			byEndpoint[rt.endpoint] = timedRoute{route: rt, at: at}
		}
	}
	r.mu.Unlock()

	if len(byEndpoint) == 0 {
		return nil
	}
	unique := make([]timedRoute, 0, len(byEndpoint))
	for _, tr := range byEndpoint {
		unique = append(unique, tr)
	}
	slices.SortFunc(unique, func(a, b timedRoute) int {
		if !a.at.Equal(b.at) {
			if a.at.After(b.at) {
				return -1
			}
			return 1
		}
		return a.route.endpoint.Compare(b.route.endpoint)
	})
	n := min(len(unique), maxRelayFanout)
	out := make([]clientRoute, n)
	for i := range n {
		out[i] = unique[i].route
	}
	return out
}

func (r *registration) nextCounter() uint64 { return r.counter.Add(1) }

type registry struct {
	mu          sync.RWMutex
	nodes       map[wire.KeyID]*registration
	maxSessions int
}

func newRegistry(maxSessions int) *registry {
	return &registry{nodes: make(map[wire.KeyID]*registration), maxSessions: maxSessions}
}

func (r *registry) lookup(id wire.KeyID) (*registration, bool) {
	r.mu.RLock()
	reg, ok := r.nodes[id]
	r.mu.RUnlock()
	return reg, ok
}

func (r *registry) count() int {
	r.mu.RLock()
	n := len(r.nodes)
	r.mu.RUnlock()
	return n
}

func (r *registry) precheck(pub wire.PublicKey) (reg *registration, collision *wire.PublicKey, full bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.checkLocked(pub)
}

func (r *registry) admit(pub wire.PublicKey, keys *wire.Keys, sock int, local netip.Addr, src netip.AddrPort) (reg *registration, created bool, collision *wire.PublicKey, full bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if reg, collision, full = r.checkLocked(pub); reg != nil || collision != nil || full {
		return reg, false, collision, full
	}
	now := time.Now()
	hubAddrs := make(map[netip.Addr]struct{}, 2)
	uLocal := local.Unmap()
	if uLocal.IsValid() {
		hubAddrs[uLocal] = struct{}{}
	}
	reg = &registration{
		pub:      pub,
		keys:     keys,
		routes:   map[clientRoute]time.Time{{sock: sock, local: uLocal, endpoint: src}: now},
		hubAddrs: hubAddrs,
	}
	reg.lastSeenNS.Store(now.UnixNano())
	r.nodes[pub.ID()] = reg
	return reg, true, nil, false
}

func (r *registry) checkLocked(pub wire.PublicKey) (reg *registration, collision *wire.PublicKey, full bool) {
	existing, known := r.nodes[pub.ID()]
	switch {
	case known && existing.pub != pub:
		e := existing.pub
		return nil, &e, false
	case known:
		return existing, nil, false
	case len(r.nodes) >= r.maxSessions:
		return nil, nil, true
	default:
		return nil, nil, false
	}
}

func (r *registry) expire(cutoff time.Time) []*registration {
	cutoffNS := cutoff.UnixNano()
	r.mu.Lock()
	defer r.mu.Unlock()
	var expired []*registration
	for id, reg := range r.nodes {
		if reg.lastSeenNS.Load() < cutoffNS {
			expired = append(expired, reg)
			delete(r.nodes, id)
		}
	}
	return expired
}
