package hub

import (
	"net/netip"
	"sync"
	"time"
)

type limiter struct {
	mu      sync.Mutex
	rate    float64
	burst   float64
	buckets map[netip.Addr]bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

const (
	maxBuckets     = 65536
	idleEvictAge   = 10 * time.Second
	sweepEvictAge  = 2 * time.Minute
	emergencyEvict = 128
)

func newLimiter(pps int) *limiter {
	if pps <= 0 {
		pps = 1
	}
	return &limiter{
		rate:    float64(pps),
		burst:   float64(pps),
		buckets: make(map[netip.Addr]bucket),
	}
}

func bucketKey(addr netip.Addr) netip.Addr {
	addr = addr.Unmap()
	if addr.Is6() {
		// Group IPv6 by /64 to prevent single-host bucket exhaustion.
		b := addr.As16()
		clear(b[8:])
		return netip.AddrFrom16(b)
	}
	return addr
}

func (l *limiter) allow(addr netip.Addr) bool {
	key := bucketKey(addr)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()

	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= maxBuckets {
			l.evictLocked(now)
		}
		l.buckets[key] = bucket{tokens: l.burst - 1, last: now}
		return true
	}

	if dt := now.Sub(b.last).Seconds(); dt > 0 {
		b.tokens = min(b.tokens+dt*l.rate, l.burst)
		b.last = now
	}
	if b.tokens < 1 {
		l.buckets[key] = b
		return false
	}
	b.tokens--
	l.buckets[key] = b
	return true
}

func (l *limiter) evictLocked(now time.Time) {
	cutoff := now.Add(-idleEvictAge)
	removed := 0
	for k, b := range l.buckets {
		if b.last.Before(cutoff) {
			delete(l.buckets, k)
			removed++
		}
	}
	if len(l.buckets) < maxBuckets {
		return
	}
	for k := range l.buckets {
		delete(l.buckets, k)
		removed++
		if removed >= emergencyEvict {
			break
		}
	}
}

func (l *limiter) sweep() {
	l.mu.Lock()
	defer l.mu.Unlock()
	before := len(l.buckets)
	cutoff := time.Now().Add(-sweepEvictAge)
	for addr, b := range l.buckets {
		if b.last.Before(cutoff) {
			delete(l.buckets, addr)
		}
	}
	// Shrink map backing storage after large floods subside.
	if before > 1024 && len(l.buckets)*4 < before {
		rebuilt := make(map[netip.Addr]bucket, len(l.buckets))
		for k, v := range l.buckets {
			rebuilt[k] = v
		}
		l.buckets = rebuilt
	}
}
