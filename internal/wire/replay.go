package wire

type Replay struct {
	started bool
	epoch   uint64
	last    uint64
	bits    [windowWords]uint64
}

const (
	windowWords = 16
	windowBits  = windowWords * 64
)

func (r *Replay) Accept(epoch, counter uint64) bool {
	if !r.started {
		r.started = true
		r.reset(epoch, counter)
		return true
	}
	if epoch < r.epoch {
		return false
	}
	if epoch > r.epoch {
		r.reset(epoch, counter)
		return true
	}

	if counter > r.last {
		r.shift(counter - r.last)
		r.last = counter
		r.setBit(0)
		return true
	}
	behind := r.last - counter
	if behind >= windowBits || r.getBit(behind) {
		return false
	}
	r.setBit(behind)
	return true
}

func (r *Replay) reset(epoch, counter uint64) {
	r.epoch = epoch
	r.last = counter
	r.bits = [windowWords]uint64{}
	r.setBit(0)
}

func (r *Replay) getBit(i uint64) bool { return r.bits[i/64]&(1<<(i%64)) != 0 }
func (r *Replay) setBit(i uint64)      { r.bits[i/64] |= 1 << (i % 64) }

func (r *Replay) shift(n uint64) {
	if n >= windowBits {
		r.bits = [windowWords]uint64{}
		return
	}
	if words := int(n / 64); words > 0 {
		for i := windowWords - 1; i >= 0; i-- {
			if i >= words {
				r.bits[i] = r.bits[i-words]
			} else {
				r.bits[i] = 0
			}
		}
	}
	if bits := n % 64; bits > 0 {
		var carry uint64
		for i := range windowWords {
			next := r.bits[i] >> (64 - bits)
			r.bits[i] = (r.bits[i] << bits) | carry
			carry = next
		}
	}
}
