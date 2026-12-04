package node

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hyunel/natfwd/internal/tunnel"
	"github.com/hyunel/natfwd/internal/wire"
)

const (
	benchMaxDuration         = 30 * time.Second
	benchMaxDatagram         = 1400
	benchPingBudget          = 20
	benchPingSpacing         = 50 * time.Millisecond
	benchProgressInterval    = 250 * time.Millisecond
	defaultBenchDuration     = 10 * time.Second
	defaultBenchDatagramSize = 1100
	benchEstablishTimeout    = 30 * time.Second
	benchReplyTimeout        = 3 * time.Second

	benchOpPing       byte = 1
	benchOpPong       byte = 2
	benchOpLoadStart  byte = 3
	benchOpLoad       byte = 4
	benchOpLoadReport byte = 5

	benchDirUpload   byte = 0
	benchDirDownload byte = 1

	benchLoadHeaderSize = 25 // op(1) + token(8) + seq(8) + sendTime(8)
)

type benchPongMsg struct {
	seq            uint32
	senderSendTime int64
	peerRecvTime   int64
	peerSendTime   int64
}

type benchReportMsg struct {
	token      uint64
	packets    uint64
	bytes      uint64
	firstRecv  int64
	lastRecv   int64
	highestSeq uint64
	final      bool
}

type benchTally struct {
	token               uint64
	deadline            time.Time
	packets, bytes      uint64
	firstRecv, lastRecv int64
	haveFirst           bool
	highestSeq          uint64
	lastProgressAt      time.Time
	sendBack            bool
	timer               *time.Timer
}

func (t *benchTally) count(seq uint64, size int, now time.Time) {
	t.packets++
	t.bytes += uint64(size)
	if !t.haveFirst {
		t.firstRecv, t.haveFirst = now.UnixNano(), true
	}
	t.lastRecv = now.UnixNano()
	if seq > t.highestSeq {
		t.highestSeq = seq
	}
}

func (t *benchTally) due(now time.Time) bool {
	if now.Sub(t.lastProgressAt) < benchProgressInterval {
		return false
	}
	t.lastProgressAt = now
	return true
}

func (t *benchTally) report(final bool) benchReportMsg {
	first, last := t.firstRecv, t.lastRecv
	if !t.haveFirst {
		now := time.Now().UnixNano()
		first, last = now, now
	}
	return benchReportMsg{
		token: t.token, packets: t.packets, bytes: t.bytes,
		firstRecv: first, lastRecv: last, highestSeq: t.highestSeq,
		final: final,
	}
}

// benchEndpoint handles ChanBench traffic entirely over tunnel.Pipe with zero coupling to Session or wire control frames.
type benchEndpoint struct {
	pipe  *tunnel.Pipe
	inbox chan any

	mu          sync.Mutex
	tally       *benchTally
	lastTokens  [4]uint64
	tokenIdx    int
	burstActive atomic.Bool
}

func newBenchEndpoint(pipe *tunnel.Pipe) *benchEndpoint {
	return &benchEndpoint{pipe: pipe, inbox: make(chan any, 8)}
}

func (b *benchEndpoint) deliver(msg any) {
	select {
	case b.inbox <- msg:
	default:
	}
}

func (b *benchEndpoint) seenTokenLocked(tok uint64) bool {
	for _, t := range b.lastTokens {
		if t == tok {
			return true
		}
	}
	b.lastTokens[b.tokenIdx%len(b.lastTokens)] = tok
	b.tokenIdx++
	return false
}

func (b *benchEndpoint) handle(_ wire.PathKey, payload []byte, now time.Time) {
	if len(payload) == 0 {
		return
	}
	switch payload[0] {
	case benchOpPing:
		if len(payload) < 13 {
			return
		}
		var pong [29]byte
		pong[0] = benchOpPong
		copy(pong[1:5], payload[1:5])   // seq
		copy(pong[5:13], payload[5:13]) // senderSendTime
		binary.BigEndian.PutUint64(pong[13:21], uint64(now.UnixNano()))
		binary.BigEndian.PutUint64(pong[21:29], uint64(time.Now().UnixNano()))
		_ = b.pipe.SendInternal(chanBench, pong[:])

	case benchOpPong:
		if len(payload) < 29 {
			return
		}
		b.deliver(benchPongMsg{
			seq:            binary.BigEndian.Uint32(payload[1:5]),
			senderSendTime: int64(binary.BigEndian.Uint64(payload[5:13])),
			peerRecvTime:   int64(binary.BigEndian.Uint64(payload[13:21])),
			peerSendTime:   int64(binary.BigEndian.Uint64(payload[21:29])),
		})

	case benchOpLoadStart:
		if len(payload) < 16 {
			return
		}
		token := binary.BigEndian.Uint64(payload[1:9])
		dir := payload[9]
		dur := time.Duration(binary.BigEndian.Uint32(payload[10:14])) * time.Millisecond
		size := int(binary.BigEndian.Uint16(payload[14:16]))
		if dur <= 0 || dur > benchMaxDuration || size > benchMaxDatagram {
			return
		}
		b.mu.Lock()
		dup := b.seenTokenLocked(token)
		b.mu.Unlock()
		if dup {
			return
		}
		if dir == benchDirDownload {
			if !b.burstActive.CompareAndSwap(false, true) {
				return
			}
			go func() {
				defer b.burstActive.Store(false)
				b.runBurst(token, dur, size, nil)
			}()
			return
		}
		b.armTally(token, dur, true)

	case benchOpLoad:
		if len(payload) < benchLoadHeaderSize {
			return
		}
		token := binary.BigEndian.Uint64(payload[1:9])
		seq := binary.BigEndian.Uint64(payload[9:17])

		b.mu.Lock()
		t := b.tally
		if t == nil || t.token != token {
			b.mu.Unlock()
			return
		}
		t.count(seq, len(payload), now)
		if now.After(t.deadline) {
			b.finishTallyLocked(t)
			b.mu.Unlock()
			return
		}
		var prog *benchReportMsg
		if t.due(now) {
			r := t.report(false)
			prog = &r
		}
		b.mu.Unlock()
		if prog != nil {
			b.deliver(*prog)
		}

	case benchOpLoadReport:
		if len(payload) < 49 {
			return
		}
		b.deliver(benchReportMsg{
			token:      binary.BigEndian.Uint64(payload[1:9]),
			packets:    binary.BigEndian.Uint64(payload[9:17]),
			bytes:      binary.BigEndian.Uint64(payload[17:25]),
			firstRecv:  int64(binary.BigEndian.Uint64(payload[25:33])),
			lastRecv:   int64(binary.BigEndian.Uint64(payload[33:41])),
			highestSeq: binary.BigEndian.Uint64(payload[41:49]),
			final:      true,
		})
	}
}

func (b *benchEndpoint) armTally(token uint64, dur time.Duration, sendBack bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.tally != nil && b.tally.timer != nil {
		b.tally.timer.Stop()
	}
	t := &benchTally{
		token:    token,
		deadline: time.Now().Add(dur),
		sendBack: sendBack,
	}
	t.timer = time.AfterFunc(dur+50*time.Millisecond, func() {
		b.mu.Lock()
		if b.tally == t {
			b.finishTallyLocked(t)
		}
		b.mu.Unlock()
	})
	b.tally = t
}

func (b *benchEndpoint) finishTallyLocked(t *benchTally) {
	if t.timer != nil {
		t.timer.Stop()
	}
	b.tally = nil
	msg := t.report(true)
	if t.sendBack {
		var buf [49]byte
		buf[0] = benchOpLoadReport
		binary.BigEndian.PutUint64(buf[1:9], msg.token)
		binary.BigEndian.PutUint64(buf[9:17], msg.packets)
		binary.BigEndian.PutUint64(buf[17:25], msg.bytes)
		binary.BigEndian.PutUint64(buf[25:33], uint64(msg.firstRecv))
		binary.BigEndian.PutUint64(buf[33:41], uint64(msg.lastRecv))
		binary.BigEndian.PutUint64(buf[41:49], msg.highestSeq)
		_ = b.pipe.SendInternal(chanBench, buf[:])
		// Retransmit final report once after burst queue drains so tail drops never stall upload bench.
		time.AfterFunc(30*time.Millisecond, func() {
			select {
			case <-b.pipe.Done():
			default:
				_ = b.pipe.SendInternal(chanBench, buf[:])
			}
		})
	}
	b.deliver(msg)
}

func (b *benchEndpoint) runBurst(token uint64, dur time.Duration, datagramSize int, observe func(BenchUpdate)) {
	sender := b.pipe.AcquireSender()
	defer b.pipe.ReleaseSender(sender)
	batch := max(b.pipe.Tuning().Batch, 1)
	sz := max(datagramSize, benchLoadHeaderSize)
	pkt := make([]byte, sz)
	pkt[0] = benchOpLoad
	binary.BigEndian.PutUint64(pkt[1:9], token)

	start := time.Now()
	deadline := start.Add(dur)
	lastProgress := start
	var packets, bytes uint64
	seq := uint64(0)

	for {
		select {
		case <-b.pipe.Done():
			return
		default:
		}
		now := time.Now()
		if !now.Before(deadline) {
			break
		}
		if !sender.Begin() {
			break
		}
		for range batch {
			now = time.Now()
			if !now.Before(deadline) {
				break
			}
			binary.BigEndian.PutUint64(pkt[9:17], seq)
			binary.BigEndian.PutUint64(pkt[17:25], uint64(now.UnixNano()))
			sender.SendInternal(chanBench, pkt)
			seq++
			packets++
			bytes += uint64(sz)
		}
		if sender.Flush() != nil {
			break
		}
		if observe != nil && now.Sub(lastProgress) >= benchProgressInterval {
			lastProgress = now
			elapsed := now.Sub(start)
			observe(BenchUpdate{Packets: packets, Bytes: bytes, Elapsed: elapsed, Mbps: mbps(bytes, elapsed)})
		}
	}
}

type BenchOptions struct {
	Duration     time.Duration
	DatagramSize int
}

type BenchReport struct {
	Peer                   string
	PingSent, PingRecv     int
	RTTMin, RTTAvg, RTTMax time.Duration
	Jitter                 time.Duration
	UploadMbps             float64
	UploadLossPct          float64
	DownloadMbps           float64
	DownloadLossPct        float64
}

type BenchUpdate struct {
	Phase          string
	Seq            int
	Lost           bool
	RTT            time.Duration
	Jitter         time.Duration
	Packets, Bytes uint64
	Elapsed        time.Duration
	Mbps           float64
}

func mbps(bytes uint64, elapsed time.Duration) float64 {
	if elapsed <= 0 {
		return 0
	}
	return float64(bytes*8) / elapsed.Seconds() / 1e6
}

func RunBench(cfg *Config, log *slog.Logger, peerName string, opts BenchOptions, observe func(BenchUpdate)) (BenchReport, error) {
	if opts.Duration <= 0 {
		opts.Duration = defaultBenchDuration
	}
	if opts.DatagramSize <= 0 || opts.DatagramSize > benchMaxDatagram {
		opts.DatagramSize = defaultBenchDatagramSize
	}
	if observe == nil {
		observe = func(BenchUpdate) {}
	}

	target := slices.IndexFunc(cfg.Peers, func(p PeerConfig) bool { return p.Name == peerName })
	if target < 0 {
		return BenchReport{}, fmt.Errorf("bench: no peer named %q in configuration", peerName)
	}
	solo := *cfg
	targetPeer := cfg.Peers[target]
	targetPeer.Forwards = nil
	targetPeer.Allow = tunnel.DenyAll()
	targetPeer.AllowAllPeers = false
	targetPeer.AllowPeers = nil

	// Retain other configured peers (stripped of forwards/ACLs) so both explicit and peer-reflexive relay hops work.
	solo.Peers = make([]PeerConfig, 0, len(cfg.Peers))
	solo.Peers = append(solo.Peers, targetPeer)
	for i, p := range cfg.Peers {
		if i == target {
			continue
		}
		cp := p
		cp.Forwards = nil
		cp.Allow = tunnel.DenyAll()
		cp.AllowAllPeers = false
		cp.AllowPeers = nil
		solo.Peers = append(solo.Peers, cp)
	}

	n, err := New(&solo, log)
	if err != nil {
		return BenchReport{}, err
	}
	errc := make(chan error, 1)
	go func() { errc <- n.Run() }()
	defer n.Close()

	s := n.sessions[solo.Peers[0].PubKey.ID()]
	if err := waitSessionEstablished(s, errc, benchEstablishTimeout); err != nil {
		return BenchReport{}, err
	}

	ep := s.bench
	report := BenchReport{Peer: peerName}
	report.PingSent, report.PingRecv, report.RTTMin, report.RTTAvg, report.RTTMax, report.Jitter = runBenchPings(ep, observe)

	up, err := runBenchLoadLeg(ep, benchDirUpload, "upload", opts.Duration, opts.DatagramSize, observe)
	if err != nil {
		return report, err
	}
	report.UploadMbps, report.UploadLossPct = up.mbps(opts.Duration), up.lossPct()

	down, err := runBenchLoadLeg(ep, benchDirDownload, "download", opts.Duration, opts.DatagramSize, observe)
	if err != nil {
		return report, err
	}
	report.DownloadMbps, report.DownloadLossPct = down.mbps(opts.Duration), down.lossPct()
	return report, nil
}

func waitSessionEstablished(s *Session, errc <-chan error, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case err := <-errc:
			return fmt.Errorf("bench: node failed to start: %w", err)
		default:
		}
		switch state, failure := s.status(); state {
		case StateEstablished:
			return nil
		case StateFailed:
			return fmt.Errorf("bench: could not establish path: %s", failure)
		}
		time.Sleep(25 * time.Millisecond)
	}
	return fmt.Errorf("bench: timed out waiting for path after %s", timeout)
}

func runBenchPings(ep *benchEndpoint, observe func(BenchUpdate)) (sent, recv int, rttMin, rttAvg, rttMax, jitter time.Duration) {
	rttMin = time.Duration(1<<63 - 1)
	var rttSum time.Duration
	var haveLastOneWay bool
	var lastOneWay, jitterEstimate float64
	var pingBuf [13]byte
	pingBuf[0] = benchOpPing

	for seq := uint32(0); int(seq) < benchPingBudget; seq++ {
		sendTime := time.Now()
		binary.BigEndian.PutUint32(pingBuf[1:5], seq)
		binary.BigEndian.PutUint64(pingBuf[5:13], uint64(sendTime.UnixNano()))
		if err := ep.pipe.SendInternal(chanBench, pingBuf[:]); err != nil {
			return
		}
		sent++

		pong, ok := waitForPong(ep, seq, benchReplyTimeout)
		if !ok {
			observe(BenchUpdate{Phase: "ping", Seq: int(seq), Lost: true})
			time.Sleep(benchPingSpacing)
			continue
		}
		recv++
		rtt := time.Since(sendTime)
		rttSum += rtt
		rttMin, rttMax = min(rttMin, rtt), max(rttMax, rtt)

		oneWay := float64(pong.peerRecvTime - pong.senderSendTime)
		if haveLastOneWay {
			jitterEstimate += (math.Abs(oneWay-lastOneWay) - jitterEstimate) / 16
		}
		lastOneWay, haveLastOneWay = oneWay, true

		observe(BenchUpdate{Phase: "ping", Seq: int(seq), RTT: rtt, Jitter: time.Duration(jitterEstimate)})
		time.Sleep(benchPingSpacing)
	}
	if recv == 0 {
		rttMin = 0
	} else {
		rttAvg = rttSum / time.Duration(recv)
	}
	jitter = time.Duration(jitterEstimate)
	return
}

func waitForPong(ep *benchEndpoint, seq uint32, timeout time.Duration) (benchPongMsg, bool) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case msg := <-ep.inbox:
			if pong, ok := msg.(benchPongMsg); ok && pong.seq == seq {
				return pong, true
			}
		case <-timer.C:
			return benchPongMsg{}, false
		}
	}
}

type loadLegResult struct {
	report     benchReportMsg
	haveReport bool
}

func (r loadLegResult) mbps(want time.Duration) float64 {
	if !r.haveReport {
		return 0
	}
	elapsed := time.Duration(r.report.lastRecv - r.report.firstRecv)
	if elapsed <= 0 {
		elapsed = want
	}
	return mbps(r.report.bytes, elapsed)
}

func (r loadLegResult) lossPct() float64 {
	if !r.haveReport {
		return 100
	}
	expected := r.report.highestSeq + 1
	if r.report.packets >= expected {
		return 0
	}
	return (1 - float64(r.report.packets)/float64(expected)) * 100
}

func runBenchLoadLeg(ep *benchEndpoint, dir byte, phase string, dur time.Duration, size int, observe func(BenchUpdate)) (loadLegResult, error) {
	token := rand.Uint64()
	if dir == benchDirDownload {
		ep.armTally(token, dur, false)
	}

	var startBuf [16]byte
	startBuf[0] = benchOpLoadStart
	binary.BigEndian.PutUint64(startBuf[1:9], token)
	startBuf[9] = dir
	binary.BigEndian.PutUint32(startBuf[10:14], uint32(dur.Milliseconds()))
	binary.BigEndian.PutUint16(startBuf[14:16], uint16(size))
	if err := ep.pipe.SendInternal(chanBench, startBuf[:]); err != nil {
		return loadLegResult{}, fmt.Errorf("bench: send %s start: %w", phase, err)
	}
	_ = ep.pipe.SendInternal(chanBench, startBuf[:])
	if dir == benchDirUpload {
		go ep.runBurst(token, dur, size, func(u BenchUpdate) {
			u.Phase = phase
			observe(u)
		})
	}

	timer := time.NewTimer(dur + benchReplyTimeout)
	defer timer.Stop()
	for {
		select {
		case msg := <-ep.inbox:
			rep, ok := msg.(benchReportMsg)
			if !ok || rep.token != token {
				continue
			}
			elapsed := time.Duration(rep.lastRecv - rep.firstRecv)
			observe(BenchUpdate{Phase: phase, Packets: rep.packets, Bytes: rep.bytes, Elapsed: elapsed, Mbps: mbps(rep.bytes, elapsed)})
			if rep.final {
				return loadLegResult{report: rep, haveReport: true}, nil
			}
		case <-timer.C:
			return loadLegResult{}, fmt.Errorf("bench: no report received for %s leg", phase)
		}
	}
}
