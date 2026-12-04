package tunnel

import (
	"errors"
	"math"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hyunel/natfwd/internal/transport"
)

const (
	FlowLimit = 1024
	FlowIdle  = 2 * time.Minute
	FlowSweep = 5 * time.Second
)

var errFlowRange = errors.New("natfwd: flow identifier out of range")

type Flow struct {
	id   uint16
	addr netip.AddrPort
	conn transport.Conn
	seen atomic.Int64
	dead atomic.Bool
}

func (f *Flow) touch(now time.Time) { f.seen.Store(now.UnixNano()) }

type FlowTable struct {
	slots   []atomic.Pointer[Flow]
	mu      sync.Mutex
	byAddr  map[netip.AddrPort]*Flow
	cursor  int
	evicted atomic.Uint64
}

func NewFlowTable(size int) *FlowTable {
	return &FlowTable{
		slots:  make([]atomic.Pointer[Flow], max(size, 1)),
		byAddr: make(map[netip.AddrPort]*Flow),
	}
}

func (t *FlowTable) Cap() int        { return len(t.slots) }
func (t *FlowTable) Evicted() uint64 { return t.evicted.Load() }

func (t *FlowTable) Get(id uint16) *Flow {
	if int(id) >= len(t.slots) {
		return nil
	}
	return t.slots[id].Load()
}

func (t *FlowTable) ForAddr(addr netip.AddrPort, now time.Time) *Flow {
	t.mu.Lock()
	defer t.mu.Unlock()
	if fl := t.byAddr[addr]; fl != nil {
		fl.touch(now)
		return fl
	}
	id, ok := t.claim()
	if !ok {
		return nil
	}
	fl := &Flow{id: id, addr: addr}
	fl.touch(now)
	t.byAddr[addr] = fl
	t.slots[id].Store(fl)
	return fl
}

func (t *FlowTable) Bind(id uint16, now time.Time, open func(uint16) (*Flow, error)) (*Flow, error) {
	if fl := t.Get(id); fl != nil {
		fl.touch(now)
		return fl, nil
	}
	if int(id) >= len(t.slots) {
		return nil, errFlowRange
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if fl := t.slots[id].Load(); fl != nil {
		fl.touch(now)
		return fl, nil
	}
	fl, err := open(id)
	if err != nil {
		return nil, err
	}
	fl.touch(now)
	t.slots[id].Store(fl)
	return fl, nil
}

func (t *FlowTable) claim() (uint16, bool) {
	oldest, since := -1, int64(math.MaxInt64)
	for range t.slots {
		id := t.cursor
		t.cursor = (t.cursor + 1) % len(t.slots)
		fl := t.slots[id].Load()
		if fl == nil {
			return uint16(id), true
		}
		seen := fl.seen.Load()
		if seen < since || (seen == since && (oldest < 0 || id < oldest)) {
			oldest, since = id, seen
		}
	}
	if oldest < 0 {
		return 0, false
	}
	t.release(t.slots[oldest].Load())
	t.evicted.Add(1)
	return uint16(oldest), true
}

func (t *FlowTable) release(fl *Flow) {
	fl.dead.Store(true)
	t.slots[fl.id].Store(nil)
	if fl.addr.IsValid() {
		delete(t.byAddr, fl.addr)
	}
	if fl.conn != nil {
		fl.conn.Close()
	}
}

func (t *FlowTable) Sweep(now time.Time) int {
	cutoff := now.Add(-FlowIdle).UnixNano()
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for i := range t.slots {
		if fl := t.slots[i].Load(); fl != nil && fl.seen.Load() < cutoff {
			t.release(fl)
			n++
		}
	}
	return n
}

func (t *FlowTable) Close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := range t.slots {
		if fl := t.slots[i].Load(); fl != nil {
			t.release(fl)
		}
	}
}
