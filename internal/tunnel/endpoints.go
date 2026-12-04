package tunnel

import (
	"net/netip"
	"sync"
	"sync/atomic"
)

type EndpointKey struct {
	Group  int
	Remote netip.AddrPort
}

// EndpointTable is a lock-free read, copy-on-write endpoint-to-session lookup table.
type EndpointTable[T comparable] struct {
	table atomic.Pointer[map[EndpointKey]T]
	mu    sync.Mutex
}

func NewEndpointTable[T comparable]() *EndpointTable[T] {
	t := &EndpointTable[T]{}
	m := make(map[EndpointKey]T)
	t.table.Store(&m)
	return t
}

func (t *EndpointTable[T]) Lookup(group int, addr netip.AddrPort) T {
	return (*t.table.Load())[EndpointKey{Group: group, Remote: addr}]
}

func (t *EndpointTable[T]) Snapshot() map[EndpointKey]T {
	return *t.table.Load()
}

func (t *EndpointTable[T]) Add(group int, addr netip.AddrPort, val T) {
	key := EndpointKey{Group: group, Remote: addr}
	t.mu.Lock()
	defer t.mu.Unlock()
	old := *t.table.Load()
	if old[key] == val {
		return
	}
	next := make(map[EndpointKey]T, len(old)+1)
	for k, v := range old {
		next[k] = v
	}
	next[key] = val
	t.table.Store(&next)
}

func (t *EndpointTable[T]) Remove(group int, addr netip.AddrPort, val T) {
	key := EndpointKey{Group: group, Remote: addr}
	t.mu.Lock()
	defer t.mu.Unlock()
	old := *t.table.Load()
	if old[key] != val {
		return
	}
	next := make(map[EndpointKey]T, len(old))
	for k, v := range old {
		if k != key {
			next[k] = v
		}
	}
	t.table.Store(&next)
}

func (t *EndpointTable[T]) Unbind(val T) {
	t.mu.Lock()
	defer t.mu.Unlock()
	old := *t.table.Load()
	found := false
	for _, v := range old {
		if v == val {
			found = true
			break
		}
	}
	if !found {
		return
	}
	next := make(map[EndpointKey]T, len(old))
	for k, v := range old {
		if v != val {
			next[k] = v
		}
	}
	t.table.Store(&next)
}
