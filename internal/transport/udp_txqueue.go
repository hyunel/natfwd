package transport

import "net/netip"

const (
	maxSegments     = 64
	maxSegmentBytes = 60 << 10
	maxStaged       = 128
)

type txRun struct {
	buf    []byte
	dst    netip.AddrPort
	seg    int
	n      int
	closed bool // True after a short trailing segment closes a GSO run.
}

func (r *txRun) segment(i int) []byte {
	if r.seg <= 0 {
		return r.buf
	}
	off := i * r.seg
	return r.buf[off:min(off+r.seg, len(r.buf))]
}

type txQueue struct {
	runs     []txRun
	head     int
	staged   int
	limit    int
	arena    []byte
	used     int
	coalesce bool
}

func newTxQueue(opt Options, coalesce bool) txQueue {
	limit := min(opt.Batch, maxStaged)
	q := txQueue{
		runs:     make([]txRun, 0, limit),
		limit:    limit,
		coalesce: coalesce,
	}
	if coalesce {
		q.arena = make([]byte, limit*opt.MaxDatagram)
	}
	return q
}

func (q *txQueue) push(b []byte, dst netip.AddrPort) bool {
	if q.staged >= q.limit {
		return false
	}
	if !q.coalesce {
		q.runs = append(q.runs, txRun{buf: b, dst: dst, seg: len(b), n: 1, closed: true})
		q.staged++
		return true
	}
	if q.used+len(b) > len(q.arena) {
		return false
	}
	if n := len(q.runs); n > 0 {
		if r := &q.runs[n-1]; r.grows(b, dst) {
			copy(q.arena[q.used:], b)
			q.used += len(b)
			r.buf = r.buf[:len(r.buf)+len(b)]
			r.n++
			r.closed = len(b) < r.seg
			q.staged++
			return true
		}
	}
	off := q.used
	copy(q.arena[off:], b)
	q.used += len(b)
	q.runs = append(q.runs, txRun{
		buf:    q.arena[off:q.used],
		dst:    dst,
		seg:    len(b),
		n:      1,
		closed: len(b) == 0,
	})
	q.staged++
	return true
}

func (r *txRun) grows(b []byte, dst netip.AddrPort) bool {
	return !r.closed &&
		r.dst == dst &&
		r.n < maxSegments &&
		len(b) > 0 && len(b) <= r.seg &&
		len(r.buf)+len(b) <= maxSegmentBytes
}

func (q *txQueue) pending() []txRun { return q.runs[q.head:] }

func (q *txQueue) headSize() int {
	if q.empty() {
		return 0
	}
	r := &q.runs[q.head]
	if r.n > 1 {
		return r.seg
	}
	return len(r.buf)
}

func (q *txQueue) headCount() int {
	if q.empty() {
		return 0
	}
	return q.runs[q.head].n
}

func (q *txQueue) empty() bool { return q.head >= len(q.runs) }

func (q *txQueue) advance(n int) {
	q.head += n
	if q.empty() {
		q.reset()
	}
}

func (q *txQueue) reset() {
	q.runs = q.runs[:0]
	q.head = 0
	q.staged = 0
	q.used = 0
}

func (q *txQueue) split() {
	pending := q.pending()
	if len(pending) == 0 {
		return
	}
	flat := make([]txRun, 0, q.staged)
	for i := range pending {
		r := &pending[i]
		for s := range r.n {
			b := r.segment(s)
			flat = append(flat, txRun{buf: b, dst: r.dst, seg: len(b), n: 1, closed: true})
		}
	}
	q.runs = append(q.runs[:0], flat...)
	q.head = 0
	q.coalesce = false
}
