package node

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hyunel/natfwd/internal/tunnel"
	"github.com/hyunel/natfwd/internal/wire"
)

const (
	chanRelayNack = byte(0x7C)
	chanRelay     = byte(0x7D)
	chanBench     = byte(0x7E)

	relayNackCooldown = 200 * time.Millisecond
)

var (
	errRelayInvalid = errors.New("relay: invalid chain")
	errRelayNoHop   = errors.New("relay: hop unavailable")
)

type nackPair struct {
	from wire.KeyID
	next wire.KeyID
}

// relayRouter implements stateless source-routed Record-Route transit between peers.
type relayRouter struct {
	node   *Node
	selfID wire.KeyID

	nackMu   sync.Mutex
	lastNack map[nackPair]time.Time

	relayedPkts  atomic.Uint64
	relayedBytes atomic.Uint64
	rejectedPkts atomic.Uint64
}

func newRelayRouter(n *Node) *relayRouter {
	return &relayRouter{
		node:     n,
		selfID:   n.key.Public().ID(),
		lastNack: make(map[nackPair]time.Time),
	}
}

// permitsPeer reports whether peerID is allowed by ACL to relay to at least one other configured peer.
func (r *relayRouter) permitsPeer(peerID wire.KeyID) bool {
	s := r.node.sessions[peerID]
	if s == nil {
		return false
	}
	for id := range r.node.sessions {
		if id != peerID && s.peer.AllowsRelayTo(id) {
			return true
		}
	}
	return false
}

func (r *relayRouter) buildRelayHeader(dst *[wire.RelayHeaderMaxSize]byte, targetID wire.KeyID, chain wire.RelayChain) (wire.KeyID, int, bool) {
	if !chain.Valid() {
		return wire.KeyID{}, 0, false
	}
	cnt := int(chain.Len)
	hdrLen := 2 + (cnt+1)*wire.IDSize
	dst[0] = 0
	dst[1] = byte(cnt)
	copy(dst[2:2+wire.IDSize], r.selfID[:])
	for k := 1; k < cnt; k++ {
		off := 2 + k*wire.IDSize
		copy(dst[off:off+wire.IDSize], chain.Hops[k][:])
	}
	finalOff := 2 + cnt*wire.IDSize
	copy(dst[finalOff:finalOff+wire.IDSize], targetID[:])
	return chain.Hops[0], hdrLen, true
}

func (r *relayRouter) WriteDataBatch(targetID wire.KeyID, chain wire.RelayChain, payloads [][]byte) error {
	var hdr [wire.RelayHeaderMaxSize]byte
	hop0, hdrLen, ok := r.buildRelayHeader(&hdr, targetID, chain)
	if !ok {
		return errRelayInvalid
	}
	hopSess := r.node.sessions[hop0]
	if hopSess == nil {
		return errRelayNoHop
	}
	s := hopSess.pipe.AcquireSender()
	defer hopSess.pipe.ReleaseSender(s)
	if !s.BeginDirect() {
		return errRelayNoHop
	}
	prefix := hdr[:hdrLen]
	for _, p := range payloads {
		if !s.SendDirectParts(chanRelay, prefix, p) {
			return errRelayNoHop
		}
	}
	return s.Flush()
}

func (r *relayRouter) SendControl(targetID wire.KeyID, chain wire.RelayChain, frame []byte) error {
	var hdr [wire.RelayHeaderMaxSize]byte
	hop0, hdrLen, ok := r.buildRelayHeader(&hdr, targetID, chain)
	if !ok {
		return errRelayInvalid
	}
	hopSess := r.node.sessions[hop0]
	if hopSess == nil {
		return errRelayNoHop
	}
	return hopSess.pipe.SendDirectParts(chanRelay, hdr[:hdrLen], frame)
}

func (r *relayRouter) HandlePacket(fromSess *Session, ch byte, body []byte, stages *tunnel.StageSet, now time.Time) {
	fromID := fromSess.peer.PubKey.ID()
	switch ch {
	case chanRelay:
		r.handleRelay(fromSess, fromID, body, stages, now)
	case chanRelayNack:
		r.handleNack(fromSess, fromID, body)
	}
}

func (r *relayRouter) handleRelay(fromSess *Session, fromID wire.KeyID, body []byte, stages *tunnel.StageSet, now time.Time) {
	if len(body) < 2 {
		return
	}
	hopIdx := int(body[0])
	hopCount := int(body[1])
	if hopCount < 1 || hopCount > wire.MaxRelayHops || hopIdx > hopCount {
		return
	}
	hdrLen := 2 + (hopCount+1)*wire.IDSize
	if len(body) <= hdrLen {
		return
	}

	var originID wire.KeyID
	copy(originID[:], body[2:2+wire.IDSize])

	// Destination node: hopIdx == hopCount.
	if hopIdx == hopCount {
		var dstID wire.KeyID
		finalOff := 2 + hopCount*wire.IDSize
		copy(dstID[:], body[finalOff:finalOff+wire.IDSize])
		if dstID != r.selfID {
			return
		}
		if originID == r.selfID || originID == fromID {
			r.rejectedPkts.Add(1)
			return
		}
		originSess := r.node.sessions[originID]
		if originSess == nil {
			return
		}

		var revHops [wire.MaxRelayHops]wire.KeyID
		revHops[0] = fromID
		for i := 1; i < hopCount; i++ {
			slotOff := 2 + (hopCount-i)*wire.IDSize
			copy(revHops[i][:], body[slotOff:slotOff+wire.IDSize])
		}
		revChain, ok := wire.NewRelayChain(revHops[:hopCount]...)
		if !ok || revChain.Contains(originID) || revChain.Contains(r.selfID) {
			r.rejectedPkts.Add(1)
			return
		}

		inner := body[hdrLen:]
		if wire.Looks(inner) {
			r.node.queueRelayedCtrl(originID, revChain, inner)
			return
		}
		revPath := wire.RelayPath(revChain)
		if originSess.tracker.Plan().AllowsData(revPath) {
			if originSess.pipe.RoutePacket(revPath, inner, stages, now) {
				originSess.tracker.NoteDataReceived(revPath, 1, now)
			}
		}
		return
	}

	// Transit node: incoming peer's ACL must allow relaying to nextID.
	if hopIdx == 0 {
		if originID != fromID {
			r.rejectedPkts.Add(1)
			return
		}
	} else {
		if originID == fromID || originID == r.selfID {
			r.rejectedPkts.Add(1)
			return
		}
		for k := 1; k < hopIdx; k++ {
			var prevID wire.KeyID
			off := 2 + k*wire.IDSize
			copy(prevID[:], body[off:off+wire.IDSize])
			if prevID == fromID || prevID == r.selfID {
				r.rejectedPkts.Add(1)
				return
			}
		}
	}

	var nextID wire.KeyID
	nextOff := 2 + (hopIdx+1)*wire.IDSize
	copy(nextID[:], body[nextOff:nextOff+wire.IDSize])
	if nextID == r.selfID || nextID == fromID || nextID == originID {
		r.rejectedPkts.Add(1)
		return
	}

	nextSess := r.node.sessions[nextID]
	if !fromSess.peer.AllowsRelayTo(nextID) || nextSess == nil || !nextSess.hasDirectPath() {
		r.rejectedPkts.Add(1)
		r.maybeSendNack(fromSess, fromID, hopIdx, hopCount, body[:hdrLen], now)
		return
	}

	if hopIdx > 0 {
		curOff := 2 + hopIdx*wire.IDSize
		copy(body[curOff:curOff+wire.IDSize], fromID[:])
	}
	body[0] = byte(hopIdx + 1)

	if stages != nil {
		stages.PushDirect(nextSess.pipe, chanRelay, body, fromSess, r.onStagedBatch)
		return
	}
	if err := nextSess.pipe.SendDirectParts(chanRelay, body, nil); err != nil {
		r.rejectedPkts.Add(1)
		r.maybeSendNack(fromSess, fromID, hopIdx, hopCount, body[:hdrLen], now)
		return
	}
	r.relayedPkts.Add(1)
	r.relayedBytes.Add(uint64(len(body)))
}

func (r *relayRouter) onStagedBatch(ctx any, payloads [][]byte, now time.Time, err error) {
	if err == nil {
		var bytes uint64
		for _, p := range payloads {
			bytes += uint64(len(p))
		}
		r.relayedPkts.Add(uint64(len(payloads)))
		r.relayedBytes.Add(bytes)
		return
	}
	r.rejectedPkts.Add(uint64(len(payloads)))
	fromSess, ok := ctx.(*Session)
	if !ok || fromSess == nil || len(payloads) == 0 {
		return
	}
	first := payloads[0]
	if len(first) < 2 || first[0] == 0 {
		return
	}
	origHopIdx := int(first[0]) - 1
	hopCount := int(first[1])
	hdrLen := 2 + (hopCount+1)*wire.IDSize
	if hopCount < 1 || hopCount > wire.MaxRelayHops || origHopIdx >= hopCount || len(first) < hdrLen {
		return
	}
	r.maybeSendNack(fromSess, fromSess.peer.PubKey.ID(), origHopIdx, hopCount, first[:hdrLen], now)
}

func (r *relayRouter) maybeSendNack(fromSess *Session, fromID wire.KeyID, hopIdx, hopCount int, hdr []byte, now time.Time) {
	var nextID wire.KeyID
	nextOff := 2 + (hopIdx+1)*wire.IDSize
	copy(nextID[:], hdr[nextOff:nextOff+wire.IDSize])

	pair := nackPair{from: fromID, next: nextID}
	r.nackMu.Lock()
	if last, ok := r.lastNack[pair]; ok && now.Sub(last) < relayNackCooldown {
		r.nackMu.Unlock()
		return
	}
	if len(r.lastNack) > 256 {
		clear(r.lastNack)
	}
	r.lastNack[pair] = now
	r.nackMu.Unlock()

	var prefix [wire.MaxRelayHops]wire.KeyID
	pLen := 0
	for k := 1; k < hopIdx && pLen < wire.MaxRelayHops; k++ {
		off := 2 + k*wire.IDSize
		copy(prefix[pLen][:], hdr[off:off+wire.IDSize])
		pLen++
	}
	if hopIdx > 0 && pLen < wire.MaxRelayHops {
		prefix[pLen] = fromID
		pLen++
	}
	if pLen < wire.MaxRelayHops {
		prefix[pLen] = r.selfID
		pLen++
	}
	if hopIdx+1 < hopCount && pLen < wire.MaxRelayHops {
		prefix[pLen] = nextID
		pLen++
	}

	var finalID wire.KeyID
	finalOff := 2 + hopCount*wire.IDSize
	copy(finalID[:], hdr[finalOff:finalOff+wire.IDSize])

	backRemain := hopIdx
	var buf [1 + wire.MaxRelayHops*wire.IDSize + wire.IDSize + 1 + wire.MaxRelayHops*wire.IDSize]byte
	buf[0] = byte(backRemain)
	pos := 1
	for k := hopIdx - 1; k >= 0; k-- {
		off := 2 + k*wire.IDSize
		copy(buf[pos:pos+wire.IDSize], hdr[off:off+wire.IDSize])
		pos += wire.IDSize
	}
	copy(buf[pos:pos+wire.IDSize], finalID[:])
	pos += wire.IDSize
	flags := byte(pLen)
	if hopIdx+1 == hopCount {
		flags |= 0x80 // Final hop (selfID -> finalID) failed; do not kill longer chains continuing past selfID.
	}
	buf[pos] = flags
	pos++
	for k := range pLen {
		copy(buf[pos:pos+wire.IDSize], prefix[k][:])
		pos += wire.IDSize
	}

	_ = fromSess.pipe.SendDirectParts(chanRelayNack, buf[:pos], nil)
}

func (r *relayRouter) handleNack(fromSess *Session, fromID wire.KeyID, body []byte) {
	if len(body) < 1+wire.IDSize+1+wire.IDSize {
		return
	}
	backRemain := int(body[0])
	if backRemain > wire.MaxRelayHops {
		return
	}
	minLen := 1 + backRemain*wire.IDSize + wire.IDSize + 1 + wire.IDSize
	if len(body) < minLen {
		return
	}

	if backRemain > 0 {
		var nextHop wire.KeyID
		copy(nextHop[:], body[1:1+wire.IDSize])
		if !fromSess.peer.AllowsRelayTo(nextHop) {
			return
		}
		nextSess := r.node.sessions[nextHop]
		if nextSess == nil || !nextSess.hasDirectPath() {
			return
		}
		var fwd [1 + wire.MaxRelayHops*wire.IDSize + wire.IDSize + 1 + wire.MaxRelayHops*wire.IDSize]byte
		fwd[0] = byte(backRemain - 1)
		rest := body[1+wire.IDSize:]
		if 1+len(rest) > len(fwd) {
			return
		}
		copy(fwd[1:], rest)
		_ = nextSess.pipe.SendDirectParts(chanRelayNack, fwd[:1+len(rest)], nil)
		return
	}

	var targetID wire.KeyID
	copy(targetID[:], body[1:1+wire.IDSize])
	rawLen := body[1+wire.IDSize]
	finalHop := (rawLen & 0x80) != 0
	pLen := int(rawLen & 0x7F)
	if pLen < 1 || pLen > wire.MaxRelayHops || len(body) != 1+wire.IDSize+1+pLen*wire.IDSize {
		return
	}
	var hops [wire.MaxRelayHops]wire.KeyID
	pos := 1 + wire.IDSize + 1
	for k := range pLen {
		copy(hops[k][:], body[pos:pos+wire.IDSize])
		pos += wire.IDSize
	}
	if hops[0] != fromID {
		return
	}
	prefix, ok := wire.NewRelayChain(hops[:pLen]...)
	if !ok {
		return
	}
	r.node.queueRelayNack(targetID, prefix, finalHop)
}

func (r *relayRouter) stats() (pkts, bytes, rejected uint64) {
	return r.relayedPkts.Load(), r.relayedBytes.Load(), r.rejectedPkts.Load()
}
