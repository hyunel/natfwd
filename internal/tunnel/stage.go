package tunnel

import "time"

type stagedBatch struct {
	fwd      *UDPForwarder
	payloads [][]byte
}

// DirectBatchCallback reports the outcome of a staged SendDirectBatch flush without per-packet closures.
type DirectBatchCallback func(ctx any, payloads [][]byte, now time.Time, err error)

type stagedDirectBatch struct {
	pipe     *Pipe
	channel  byte
	ctx      any
	onDone   DirectBatchCallback
	payloads [][]byte
}

// StageSet groups received forwarder and direct-channel packets to amortize socket flushes per ReadBatch.
type StageSet struct {
	items   []stagedBatch
	used    int
	directs []stagedDirectBatch
	dUsed   int
}

func (s *StageSet) Push(fwd *UDPForwarder, payload []byte) {
	for i := range s.used {
		if s.items[i].fwd == fwd {
			s.items[i].payloads = append(s.items[i].payloads, payload)
			return
		}
	}
	if s.used == len(s.items) {
		s.items = append(s.items, stagedBatch{})
	}
	st := &s.items[s.used]
	st.fwd = fwd
	st.payloads = append(st.payloads[:0], payload)
	s.used++
}

func (s *StageSet) PushDirect(pipe *Pipe, channel byte, payload []byte, ctx any, onDone DirectBatchCallback) {
	for i := range s.dUsed {
		if s.directs[i].pipe == pipe && s.directs[i].channel == channel && s.directs[i].ctx == ctx {
			s.directs[i].payloads = append(s.directs[i].payloads, payload)
			return
		}
	}
	if s.dUsed == len(s.directs) {
		s.directs = append(s.directs, stagedDirectBatch{})
	}
	st := &s.directs[s.dUsed]
	st.pipe = pipe
	st.channel = channel
	st.ctx = ctx
	st.onDone = onDone
	st.payloads = append(st.payloads[:0], payload)
	s.dUsed++
}

func (s *StageSet) Deliver(now time.Time) {
	for i := range s.used {
		s.items[i].fwd.Deliver(s.items[i].payloads, now)
		clear(s.items[i].payloads)
		s.items[i].payloads = s.items[i].payloads[:0]
		s.items[i].fwd = nil
	}
	s.used = 0

	for i := range s.dUsed {
		db := &s.directs[i]
		err := db.pipe.SendDirectBatch(db.channel, db.payloads)
		if db.onDone != nil {
			db.onDone(db.ctx, db.payloads, now, err)
		}
		clear(db.payloads)
		db.payloads = db.payloads[:0]
		db.pipe = nil
		db.ctx = nil
		db.onDone = nil
	}
	s.dUsed = 0
}
