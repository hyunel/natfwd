package p2p

import (
	"sync/atomic"
	"time"

	"github.com/hyunel/natfwd/internal/wire"
)

type PlanEntry struct {
	Key      wire.PathKey
	Priority int
	Weight   int
	SRTT     time.Duration
	record   *pathRecord
}

// Plan is an immutable, lock-free data-plane routing snapshot published by Tracker.
type Plan struct {
	Mode         wire.ScheduleMode
	Primary      wire.PathKey
	Active       []PlanEntry
	TCP          []PlanEntry
	allowed      map[wire.PathKey]*pathRecord
	weightSum    int
	tcpWeightSum int
	maxRedundant int
	rr           atomic.Uint64
	tcpRR        atomic.Uint64
}

func (p *Plan) Empty() bool  { return p == nil || len(p.Active) == 0 }
func (p *Plan) HasTCP() bool { return p != nil && len(p.TCP) > 0 }

func (p *Plan) AllowsData(path wire.PathKey) bool {
	if p == nil {
		return false
	}
	_, ok := p.allowed[path.Normalize()]
	return ok
}

func (p *Plan) Pick(flowID uint16) (wire.PathKey, bool) {
	if p == nil || len(p.Active) == 0 {
		return wire.PathKey{}, false
	}
	if len(p.Active) == 1 {
		return p.Active[0].Key, true
	}
	switch p.Mode {
	case wire.SchedulePerFlow:
		h := uint32(flowID) * 2654435761 >> 16
		return p.Active[int(h)%len(p.Active)].Key, true
	case wire.ScheduleWeighted:
		if p.weightSum <= 0 {
			return p.Active[0].Key, true
		}
		slot := int((p.rr.Add(1) - 1) % uint64(p.weightSum))
		acc := 0
		for i := range p.Active {
			acc += p.Active[i].Weight
			if slot < acc {
				return p.Active[i].Key, true
			}
		}
		return p.Active[0].Key, true
	default:
		return p.Active[0].Key, true
	}
}

func (p *Plan) PickTCP(flowID uint32) (wire.PathKey, bool) {
	if p == nil || len(p.TCP) == 0 {
		return wire.PathKey{}, false
	}
	if len(p.TCP) == 1 {
		return p.TCP[0].Key, true
	}
	switch p.Mode {
	case wire.SchedulePerFlow:
		h := (flowID * 2654435761) >> 16
		return p.TCP[int(h)%len(p.TCP)].Key, true
	case wire.ScheduleWeighted:
		if p.tcpWeightSum <= 0 {
			return p.TCP[0].Key, true
		}
		slot := int((p.tcpRR.Add(1) - 1) % uint64(p.tcpWeightSum))
		acc := 0
		for i := range p.TCP {
			acc += p.TCP[i].Weight
			if slot < acc {
				return p.TCP[i].Key, true
			}
		}
		return p.TCP[0].Key, true
	default:
		return p.TCP[0].Key, true
	}
}

func (p *Plan) PickRedundant(dst []wire.PathKey) []wire.PathKey {
	if p == nil || len(p.Active) == 0 {
		return dst[:0]
	}
	limit := p.maxRedundant
	if limit <= 0 {
		limit = DefaultRedundantPaths
	}
	n := min(len(p.Active), limit)
	out := dst[:0]
	for i := range n {
		out = append(out, p.Active[i].Key)
	}
	return out
}

func (p *Plan) recordOf(path wire.PathKey) *pathRecord {
	if p == nil {
		return nil
	}
	return p.allowed[path.Normalize()]
}

// Dedup tracks a 4032-packet RFC 6479 circular ring window of uint16 sequence numbers for ScheduleRedundant.
type Dedup struct {
	init bool
	high uint16
	bits [dedupWords]uint64
}

const (
	dedupWords  = 64
	dedupMask   = dedupWords - 1
	dedupBits   = dedupWords * 64
	dedupWindow = (dedupWords - 1) * 64 // 4032: avoids clobbering active bits in the current head word.
)

func (d *Dedup) Reset() {
	*d = Dedup{}
}

func (d *Dedup) Accept(seq uint16) bool {
	w := (seq >> 6) & dedupMask
	mask := uint64(1) << (seq & 63)
	if !d.init {
		d.init = true
		d.high = seq
		d.bits = [dedupWords]uint64{}
		d.bits[w] = mask
		return true
	}
	diff := int16(seq - d.high)
	if diff > 0 {
		steps := uint16(diff)
		if steps >= dedupBits {
			d.bits = [dedupWords]uint64{}
		} else {
			curW := uint32(d.high) >> 6
			endW := (uint32(d.high) + uint32(steps)) >> 6
			for curW != endW {
				curW++
				d.bits[curW&dedupMask] = 0
			}
		}
		d.high = seq
		d.bits[w] |= mask
		return true
	}
	if uint16(-diff) >= dedupWindow {
		return false
	}
	if d.bits[w]&mask != 0 {
		return false
	}
	d.bits[w] |= mask
	return true
}
