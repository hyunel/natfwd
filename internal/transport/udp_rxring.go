package transport

import "net/netip"

type rxRing struct {
	bufs        []byte
	addrs       []netip.AddrPort
	locals      []netip.Addr
	lens        []int32
	segs        []int32 // 0 = single datagram; >0 = GRO segment size.
	slot        int
	payload     int
	head        int
	maxDatagram int
	got         int
	cur         int
	off         int
	stats       *counters
}

func newRxRing(messages, payload int, opt Options, stats *counters) rxRing {
	slot := opt.Headroom + payload
	return rxRing{
		stats:       stats,
		bufs:        make([]byte, messages*slot),
		addrs:       make([]netip.AddrPort, messages),
		locals:      make([]netip.Addr, messages),
		lens:        make([]int32, messages),
		segs:        make([]int32, messages),
		slot:        slot,
		payload:     payload,
		head:        opt.Headroom,
		maxDatagram: opt.MaxDatagram,
	}
}

func (r *rxRing) slice(i int) []byte {
	base := i*r.slot + r.head
	return r.bufs[base : base+r.payload]
}

func (r *rxRing) arm(n int) {
	r.got, r.cur, r.off = n, 0, 0
}

func (r *rxRing) drain(p []Packet) int {
	n := 0
	for r.cur < r.got && n < len(p) {
		i := r.cur
		size := int(r.lens[i])
		end := size
		if seg := int(r.segs[i]); seg > 0 && r.off+seg < size {
			end = r.off + seg
		}
		base := i*r.slot + r.head
		if end-r.off > r.maxDatagram {
			r.stats.oversize.Add(1)
		} else {
			p[n].Payload = r.bufs[base+r.off : base+end]
			p[n].Addr = r.addrs[i]
			p[n].Local = r.locals[i]
			if r.off == 0 {
				p[n].buf = r.bufs[base-r.head : base+end]
			} else {
				p[n].buf = p[n].Payload
			}
			n++
		}
		if end >= size { // Bottom check preserves zero-length datagrams.
			r.cur++
			r.off = 0
		} else {
			r.off = end
		}
	}
	return n
}
