package p2p

import (
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hyunel/natfwd/internal/wire"
)

type Role uint8

const (
	Follower Role = iota
	Controller
)

type PathState uint8

const (
	PathDiscovered PathState = iota + 1
	PathProbing
	PathStandby
	PathActive
	PathDegraded
	PathUnavailable
)

func (s PathState) String() string {
	switch s {
	case PathDiscovered:
		return "discovered"
	case PathProbing:
		return "probing"
	case PathStandby:
		return "standby"
	case PathActive:
		return "active"
	case PathDegraded:
		return "degraded"
	case PathUnavailable:
		return "unavailable"
	default:
		return "unknown"
	}
}

type ProbeMode uint8

const (
	ProbeCheck ProbeMode = iota + 1
	ProbeNominate
)

type Probe struct {
	Path  wire.PathKey
	Token uint64
	Mode  ProbeMode
}

type Decision struct {
	Validated         bool
	ActiveChanged     bool
	ActiveLost        bool
	Recovering        bool
	Previous          wire.PathKey
	Current           wire.PathKey
	BecameEstablished bool
	Probe             *Probe
	Probes            []Probe
	DownPaths         []wire.PathKey
}

type PathSnapshot struct {
	Path      wire.PathKey
	Origin    wire.Origin
	State     PathState
	Priority  int
	SRTT      time.Duration
	MinRTT    time.Duration
	RTTVar    time.Duration
	LossRate  float64
	Weight    int
	RxPackets uint64
	TxPackets uint64
}

type pathRecord struct {
	path      wire.PathKey
	origin    wire.Origin
	state     PathState
	confirmed bool         // QUIC-style validation: true after PathPing/PathPong confirms both sides.
	lastRecv  atomic.Int64 // Monotonic ns since Tracker.base.
	rxPackets atomic.Uint64
	txPackets atomic.Uint64

	srtt            time.Duration
	minRTT          time.Duration
	rttVar          time.Duration
	lossBits        uint16 // Bit ring of last 16 probe outcomes (1=acked, 0=lost).
	lossCount       uint8
	consecMiss      uint8
	consecOK        uint8
	flaps           uint8
	quarantineUntil time.Time
}

func (r *pathRecord) noteRTT(rtt time.Duration) {
	if rtt <= 0 {
		rtt = time.Microsecond
	}
	if r.srtt == 0 {
		r.srtt = rtt
		r.minRTT = rtt
		r.rttVar = 0
		return
	}
	if rtt < r.minRTT {
		r.minRTT = rtt
	}
	diff := r.srtt - rtt
	if diff < 0 {
		diff = -diff
	}
	// RFC 6298 EWMA: rttVar = 3/4*rttVar + 1/4*|srtt-rtt|, srtt = 7/8*srtt + 1/8*rtt.
	r.rttVar = (3*r.rttVar + diff) / 4
	r.srtt = (7*r.srtt + rtt) / 8
}

func (r *pathRecord) noteProbeOutcome(ok bool) {
	r.lossBits <<= 1
	if ok {
		r.lossBits |= 1
		r.consecMiss = 0
		if r.consecOK < 255 {
			r.consecOK++
		}
	} else {
		r.consecOK = 0
		if r.consecMiss < 255 {
			r.consecMiss++
		}
	}
	if r.lossCount < 16 {
		r.lossCount++
	}
}

func (r *pathRecord) lossRate() float64 {
	if r.lossCount == 0 {
		return 0
	}
	acked := 0
	for i := range r.lossCount {
		if (r.lossBits & (1 << i)) != 0 {
			acked++
		}
	}
	return float64(int(r.lossCount)-acked) / float64(r.lossCount)
}

func (r *pathRecord) usable() bool {
	return r.state == PathActive || r.state == PathStandby || r.state == PathDegraded
}

func (r *pathRecord) qualityScore() time.Duration {
	base := r.srtt
	if base == 0 {
		base = 50 * time.Millisecond
	}
	lossPenalty := time.Duration(r.lossRate() * float64(500*time.Millisecond))
	return base + 2*r.rttVar + lossPenalty
}

type pendingProbe struct {
	probe   Probe
	sentAt  time.Time
	promote bool
}

const (
	recoveryProbeInterval = 250 * time.Millisecond
	nominationRetryGap    = 250 * time.Millisecond
	maxNominationRetries  = 3
	minHoldDown           = 2 * time.Second
	latencySwitchMargin   = 5 * time.Millisecond
	latencySwitchRatioNum = 85
	latencySwitchRatioDen = 100
	probeDegradeMisses    = 2
	probeDownMisses       = 3
	minProbeTimeout       = 500 * time.Millisecond
	maxProbeTimeout       = 3 * time.Second
)

// Tracker manages validated/probing paths, RTT/loss quality estimation,
// controller/follower nomination, warm-standby failover, and lock-free Plan publication.
type Tracker struct {
	role        Role
	base        time.Time
	localPolicy *transportPolicy
	policy      atomic.Pointer[transportPolicy]

	plan   atomic.Pointer[Plan]
	dataRx atomic.Uint64
	dataTx atomic.Uint64

	mu             sync.RWMutex
	established    bool
	knownRemote    []wire.Candidate
	knownPredicted []wire.Candidate

	paths   map[wire.PathKey]*pathRecord
	pending map[uint64]pendingProbe

	primary         wire.PathKey
	holdDownUntil   time.Time
	nomPendingPath  wire.PathKey
	nomRetries      int
	nextNomRetry    time.Time
	nextHeartbeat   time.Time
	recovering      bool
	recoveryPrev    wire.PathKey
	recoveryStarted time.Time
	nextRecovery    time.Time
}

func NewTracker(role Role, transports ...wire.Transport) *Tracker {
	t := &Tracker{
		role:        role,
		base:        time.Now(),
		localPolicy: newRulePolicy(defaultRulesFor(transports), wire.ScheduleFailover, DefaultRedundantPaths, false),
		paths:       make(map[wire.PathKey]*pathRecord),
		pending:     make(map[uint64]pendingProbe),
	}
	t.policy.Store(t.localPolicy)
	return t
}

func (t *Tracker) Role() Role  { return t.role }
func (t *Tracker) Plan() *Plan { return t.plan.Load() }

func (t *Tracker) Current() (wire.PathKey, bool) {
	if p := t.plan.Load(); p != nil && len(p.Active) > 0 {
		return p.Primary, true
	}
	return wire.PathKey{}, false
}

func (t *Tracker) monoNS(now time.Time) int64 {
	ns := now.Sub(t.base).Nanoseconds()
	if ns <= 0 {
		return 1
	}
	return ns
}

// Reset clears all path state and pending probes for a new session attempt.
func (t *Tracker) Reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.plan.Store(nil)
	t.policy.Store(t.localPolicy)
	t.established = false
	t.knownRemote = nil
	t.knownPredicted = nil
	clear(t.paths)
	clear(t.pending)
	t.primary = wire.PathKey{}
	t.holdDownUntil = time.Time{}
	t.clearNominationLocked()
	t.nextHeartbeat = time.Time{}
	t.clearRecoveryLocked()
}

// ClearActive drops active plan and probes without resetting negotiated policy.
func (t *Tracker) ClearActive() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.plan.Store(nil)
	t.established = false
	t.primary = wire.PathKey{}
	clear(t.pending)
	t.clearNominationLocked()
	t.nextHeartbeat = time.Time{}
	t.clearRecoveryLocked()
}

func (t *Tracker) SetKnownCandidates(remote, predicted []wire.Candidate) {
	t.mu.Lock()
	if remote != nil {
		t.knownRemote = slices.Clone(remote)
	}
	if predicted != nil {
		t.knownPredicted = slices.Clone(predicted)
	}
	t.mu.Unlock()
}

func (t *Tracker) RecordAttempts(paths []wire.PathKey) {
	t.mu.Lock()
	for _, path := range paths {
		path = path.Normalize()
		if !t.pathAllowed(path) {
			continue
		}
		r := t.ensurePathLocked(path)
		if r.state == PathDiscovered {
			r.state = PathProbing
		}
	}
	t.mu.Unlock()
}

func (t *Tracker) OnHandshake(path wire.PathKey, now time.Time) Decision {
	path = path.Normalize()
	if !t.pathAllowed(path) {
		return Decision{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	r := t.noteControlReceiveLocked(path, now)
	if r.origin == 0 {
		r.origin = t.inferOriginLocked(path)
	}
	r.consecMiss = 0
	r.quarantineUntil = time.Time{}

	if !t.primary.Valid() {
		d := t.adoptPrimaryLocked(path, now)
		if t.role == Controller {
			p := t.issueNominationLocked(path, now)
			d.Probe = &p
		}
		return d
	}
	if t.primary == path {
		r.state = PathActive
		t.rebuildPlanLocked()
		return Decision{Validated: true, Current: path}
	}

	if r.state != PathActive {
		r.state = PathStandby
	}
	t.rebuildPlanLocked()

	promote := (t.role == Controller && t.prefersPath(path, t.primary)) || t.strictlyHigherTier(path, t.primary)
	p := t.issueProbeLocked(path, ProbeCheck, promote, now)
	return Decision{Validated: true, Current: t.primary, Probe: &p}
}

func (t *Tracker) OnPathPing(path wire.PathKey, mode ProbeMode, now time.Time) Decision {
	path = path.Normalize()
	if !t.pathAllowed(path) || (mode != ProbeCheck && mode != ProbeNominate) {
		return Decision{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	r := t.noteControlReceiveLocked(path, now)
	if r.origin == 0 {
		r.origin = t.inferOriginLocked(path)
	}
	r.consecMiss = 0
	if t.primary == path {
		r.state = PathActive
		t.rebuildPlanLocked()
		return Decision{Validated: true, Current: path}
	}

	if !r.usable() {
		r.state = PathStandby
	}
	pol := t.policy.Load()
	if mode == ProbeNominate && t.role == Follower {
		keepOwn := t.primary.Valid() &&
			(t.strictlyHigherTier(t.primary, path) || pol.schedule == wire.ScheduleLowestLatency)
		if !keepOwn {
			return t.adoptPrimaryLocked(path, now)
		}
	}
	t.rebuildPlanLocked()

	if !t.primary.Valid() ||
		(t.role == Controller && t.prefersPath(path, t.primary)) ||
		t.strictlyHigherTier(path, t.primary) ||
		pol.schedule == wire.ScheduleLowestLatency {
		p := t.issueProbeLocked(path, ProbeCheck, true, now)
		return Decision{Validated: true, Current: t.primary, Probe: &p}
	}
	return Decision{Validated: true, Current: t.primary}
}

func (t *Tracker) OnPathPong(path wire.PathKey, token uint64, now time.Time) Decision {
	path = path.Normalize()
	if !t.pathAllowed(path) || token == 0 {
		return Decision{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	pending, ok := t.pending[token]
	if !ok || pending.probe.Path != path {
		return Decision{}
	}
	delete(t.pending, token)

	r := t.noteControlReceiveLocked(path, now)
	if r.origin == 0 {
		r.origin = t.inferOriginLocked(path)
	}
	r.noteRTT(now.Sub(pending.sentAt))
	r.noteProbeOutcome(true)
	r.confirmed = true
	r.quarantineUntil = time.Time{}
	if r.consecOK >= 3 {
		r.flaps = 0
	}

	if pending.probe.Mode == ProbeNominate && t.nomPendingPath == path {
		t.clearNominationLocked()
	}

	if t.primary == path {
		r.state = PathActive
		t.rebuildPlanLocked()
		return Decision{Validated: true, Current: path}
	}

	wasUnavailable := !r.usable()
	if r.state != PathActive {
		r.state = PathStandby
	}

	canPromote := t.role == Controller || t.strictlyHigherTier(path, t.primary) || t.Schedule() == wire.ScheduleLowestLatency
	shouldPromote := !t.primary.Valid() ||
		(canPromote && pending.promote && (t.prefersPath(path, t.primary) || t.recovering)) ||
		(canPromote && t.shouldSwitchPrimaryLocked(path, now))

	if shouldPromote {
		d := t.adoptPrimaryLocked(path, now)
		if t.role == Controller {
			p := t.issueNominationLocked(path, now)
			d.Probe = &p
		}
		return d
	}

	if wasUnavailable || t.isMultiActiveMode() || path.Transport == wire.TransportTCP {
		t.rebuildPlanLocked()
	}
	return Decision{Validated: true, Current: t.primary}
}

// MarkRelayHopDown marks all relay paths traversing hop as unavailable and fails over if needed.
func (t *Tracker) MarkRelayHopDown(hop wire.KeyID, now time.Time) Decision {
	if hop == (wire.KeyID{}) {
		return Decision{}
	}
	return t.markRelayPredicateDown(func(c wire.RelayChain) bool { return c.Contains(hop) }, now)
}

// MarkRelayDown marks relay paths down after a transit NACK.
// When finalHop is true, the failed edge is (prefix.Last -> target), so only chains ending at prefix.Last fail;
// otherwise the failed edge is an intermediate hop in prefix, so all chains starting with prefix fail.
func (t *Tracker) MarkRelayDown(prefix wire.RelayChain, finalHop bool, now time.Time) Decision {
	if !prefix.Valid() {
		return Decision{}
	}
	if finalHop {
		last := prefix.Hops[prefix.Len-1]
		return t.markRelayPredicateDown(func(c wire.RelayChain) bool {
			return c.Len > 0 && c.Hops[c.Len-1] == last
		}, now)
	}
	return t.markRelayPredicateDown(func(c wire.RelayChain) bool { return c.HasPrefix(prefix) }, now)
}

func (t *Tracker) markRelayPredicateDown(match func(wire.RelayChain) bool, now time.Time) Decision {
	t.mu.Lock()
	defer t.mu.Unlock()

	var targets []wire.PathKey
	for pk, r := range t.paths {
		if pk.Transport == wire.TransportRelay && match(pk.Relay) && r.state != PathUnavailable {
			targets = append(targets, pk)
		}
	}
	var out Decision
	for _, pk := range targets {
		d := t.markPathDownLocked(pk, now, 0)
		down := append(out.DownPaths, d.DownPaths...)
		if d.ActiveChanged || d.ActiveLost {
			probes := append(out.Probes, d.Probes...)
			if d.Probe != nil {
				probes = append(probes, *d.Probe)
			}
			out = d
			out.Probes = probes
		} else if d.Validated {
			out.Validated = true
		}
		out.DownPaths = down
	}
	return out
}

func (t *Tracker) OnPathDown(path wire.PathKey, now time.Time) Decision {
	path = path.Normalize()
	if !t.pathAllowed(path) {
		return Decision{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.markPathDownLocked(path, now, 0)
}

func (t *Tracker) markPathDownLocked(path wire.PathKey, now time.Time, warmWindow time.Duration) Decision {
	r := t.paths[path]
	if r != nil {
		r.state = PathUnavailable
		r.consecOK = 0
		if r.flaps < 5 {
			r.flaps++
		}
		backoff := min(time.Duration(1<<r.flaps)*time.Second, 30*time.Second)
		r.quarantineUntil = now.Add(backoff)
	}
	t.deletePendingForPathLocked(path)
	if t.nomPendingPath == path {
		t.clearNominationLocked()
	}

	if t.primary != path {
		t.rebuildPlanLocked()
		if !t.recovering {
			return Decision{Validated: true, DownPaths: []wire.PathKey{path}}
		}
		if !t.hasProbingOrStandbyLocked() {
			prev := t.recoveryPrev
			t.clearRecoveryLocked()
			t.established = false
			return Decision{Validated: true, ActiveLost: true, Previous: prev, DownPaths: []wire.PathKey{path}}
		}
		return Decision{Validated: true, ActiveLost: true, Recovering: true, Previous: t.recoveryPrev, DownPaths: []wire.PathKey{path}}
	}

	prev := t.primary
	t.primary = wire.PathKey{}

	if warm := t.bestWarmStandbyLocked(now, warmWindow); warm != nil {
		d := t.adoptPrimaryLocked(warm.path, now)
		d.Previous = prev
		d.DownPaths = []wire.PathKey{path}
		if t.role == Controller {
			p := t.issueNominationLocked(warm.path, now)
			d.Probe = &p
		}
		return d
	}

	t.plan.Store(nil)
	decision := Decision{Validated: true, ActiveLost: true, Previous: prev, DownPaths: []wire.PathKey{path}}
	t.recoveryPrev = prev
	return t.startParallelRecoveryLocked(decision, now)
}

// TickMaintenance drives warm-standby heartbeats, probe timeouts, nomination retries, and recovery.
func (t *Tracker) TickMaintenance(now time.Time, keepalive, recoveryTimeout time.Duration) (Decision, []Probe) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if keepalive <= 0 {
		keepalive = 15 * time.Second
	}
	if recoveryTimeout <= 0 {
		recoveryTimeout = 3 * time.Second
	}

	var probes []Probe
	var decision Decision

	// 1. Check timed-out probes.
	if t.established || t.recovering {
		var timedOut []wire.PathKey
		for token, pend := range t.pending {
			timeout := maxProbeTimeout
			if r := t.paths[pend.probe.Path]; r != nil && r.srtt > 0 {
				floor := minProbeTimeout
				if pend.probe.Path.Transport == wire.TransportTCP {
					floor = min(max(2*keepalive, 1500*time.Millisecond), maxProbeTimeout)
				}
				timeout = clampDuration(4*r.srtt, floor, maxProbeTimeout)
			}
			if now.Sub(pend.sentAt) >= timeout {
				delete(t.pending, token)
				timedOut = append(timedOut, pend.probe.Path)
			}
		}
		for _, p := range timedOut {
			r := t.paths[p]
			if r == nil || !r.usable() {
				continue
			}
			r.noteProbeOutcome(false)
			if r.consecMiss >= probeDownMisses {
				d := t.markPathDownLocked(p, now, 2*keepalive)
				downPaths := append(decision.DownPaths, d.DownPaths...)
				if d.ActiveChanged || d.ActiveLost {
					decision = d
					if d.Probe != nil {
						probes = append(probes, *d.Probe)
					}
					probes = append(probes, d.Probes...)
				} else {
					decision.Validated = true
				}
				decision.DownPaths = downPaths
			} else if r.consecMiss >= probeDegradeMisses && r.state != PathDegraded {
				r.state = PathDegraded
				if t.role == Controller && p == t.primary {
					if warm := t.bestWarmStandbyLocked(now, 2*keepalive); warm != nil && warm.state != PathDegraded {
						prev := t.primary
						d := t.adoptPrimaryLocked(warm.path, now)
						d.Previous = prev
						np := t.issueNominationLocked(warm.path, now)
						d.Probe = &np
						decision = d
						probes = append(probes, np)
						continue
					}
				}
				t.rebuildPlanLocked()
			}
		}
	}

	// 2. Active-path and TCP-underlay silence timeout.
	if t.established && !t.recovering {
		var silent []wire.PathKey
		for _, r := range t.paths {
			if !r.usable() {
				continue
			}
			if r.path != t.primary && r.path.Transport != wire.TransportTCP {
				continue
			}
			if t.recordSilentFor(r, now) > 3*keepalive {
				silent = append(silent, r.path)
			}
		}
		for _, p := range silent {
			if r := t.paths[p]; r == nil || !r.usable() {
				continue
			}
			d := t.markPathDownLocked(p, now, 2*keepalive)
			downPaths := append(decision.DownPaths, d.DownPaths...)
			if d.ActiveChanged || d.ActiveLost {
				decision = d
				if d.Probe != nil {
					probes = append(probes, *d.Probe)
				}
				probes = append(probes, d.Probes...)
			} else {
				decision.Validated = true
			}
			decision.DownPaths = downPaths
		}
	}

	// 3. Fast retransmit of unacked controller nominations.
	if t.established && !t.recovering && t.role == Controller && t.nomPendingPath.Valid() &&
		t.nomPendingPath == t.primary && !now.Before(t.nextNomRetry) {
		if t.nomRetries < maxNominationRetries {
			t.nomRetries++
			t.nextNomRetry = now.Add(nominationRetryGap)
			probes = append(probes, t.issueProbeLocked(t.nomPendingPath, ProbeNominate, false, now))
		} else {
			t.clearNominationLocked()
		}
	}

	// 4. Parallel recovery tick.
	if t.recovering && !t.primary.Valid() {
		if !now.Before(t.recoveryStarted.Add(recoveryTimeout)) {
			for _, r := range t.paths {
				if r.state == PathProbing {
					r.state = PathUnavailable
					t.deletePendingForPathLocked(r.path)
				}
			}
			prev := t.recoveryPrev
			t.clearRecoveryLocked()
			t.established = false
			decision = Decision{Validated: true, ActiveLost: true, Recovering: false, Previous: prev}
			return decision, probes
		}
		if !now.Before(t.nextRecovery) {
			for _, r := range t.paths {
				if r.state == PathProbing {
					probes = append(probes, t.issueProbeLocked(r.path, ProbeCheck, true, now))
				}
			}
			t.nextRecovery = now.Add(recoveryProbeInterval)
		}
		return decision, probes
	}

	// 5. Continuous heartbeats for all validated paths (active + warm standbys).
	if t.established && !now.Before(t.nextHeartbeat) {
		probeInterval := keepalive
		if t.Schedule() != wire.ScheduleFailover && probeInterval > 2*time.Second {
			probeInterval = 2 * time.Second
		}
		for _, r := range t.paths {
			if r.usable() {
				mode := ProbeCheck
				if t.role == Controller && r.path == t.primary {
					mode = ProbeNominate
				}
				probes = append(probes, t.issueProbeLocked(r.path, mode, false, now))
				continue
			}
			// Periodically re-probe previously validated paths once their quarantine backoff expires
			// so recovered WAN links seamlessly rejoin warm standby / multi-active pools.
			if r.state == PathUnavailable && r.lastRecv.Load() > 0 && !now.Before(r.quarantineUntil) && !t.hasPendingForPathLocked(r.path) {
				promote := (t.role == Controller && t.prefersPath(r.path, t.primary)) || t.strictlyHigherTier(r.path, t.primary)
				probes = append(probes, t.issueProbeLocked(r.path, ProbeCheck, promote, now))
				if r.flaps < 5 {
					r.flaps++
				}
				backoff := min(time.Duration(1<<r.flaps)*time.Second, 30*time.Second)
				r.quarantineUntil = now.Add(backoff)
			}
		}
		t.nextHeartbeat = now.Add(probeInterval)
	}

	return decision, probes
}

func (t *Tracker) ScheduleHeartbeat(at time.Time) {
	t.mu.Lock()
	t.nextHeartbeat = at
	t.mu.Unlock()
}

func (t *Tracker) recordSilentFor(r *pathRecord, now time.Time) time.Duration {
	if r == nil {
		return 0
	}
	ns := r.lastRecv.Load()
	if ns == 0 {
		return 0
	}
	cur := t.monoNS(now)
	if cur <= ns {
		return 0
	}
	return time.Duration(cur - ns)
}

func (t *Tracker) NoteDataReceived(path wire.PathKey, n uint64, now time.Time) {
	if n == 0 {
		return
	}
	t.dataRx.Add(n)
	if p := t.plan.Load(); p != nil {
		if r := p.recordOf(path); r != nil {
			r.rxPackets.Add(n)
			r.lastRecv.Store(t.monoNS(now))
		}
	}
}

func (t *Tracker) NoteDataSent(path wire.PathKey, n uint64) {
	if n == 0 {
		return
	}
	t.dataTx.Add(n)
	if p := t.plan.Load(); p != nil {
		if r := p.recordOf(path); r != nil {
			r.txPackets.Add(n)
		}
	}
}

func (t *Tracker) DataCounters() (rx, tx uint64) {
	return t.dataRx.Load(), t.dataTx.Load()
}

func (t *Tracker) SnapshotPaths() []PathSnapshot {
	t.mu.RLock()
	defer t.mu.RUnlock()
	pol := t.policy.Load()
	out := make([]PathSnapshot, 0, len(t.paths))
	for _, r := range t.paths {
		if r.state == PathDiscovered || r.state == PathProbing {
			continue
		}
		prio, w, ok := pol.matchPath(r.path)
		if !ok {
			prio = peerReflexiveRelayPri
			w = pol.weightOf(r.path.Transport)
		}
		out = append(out, PathSnapshot{
			Path:      r.path,
			Origin:    r.origin,
			State:     r.state,
			Priority:  prio,
			SRTT:      r.srtt,
			MinRTT:    r.minRTT,
			RTTVar:    r.rttVar,
			LossRate:  r.lossRate(),
			Weight:    w,
			RxPackets: r.rxPackets.Load(),
			TxPackets: r.txPackets.Load(),
		})
	}
	slices.SortFunc(out, func(a, b PathSnapshot) int {
		if a.Path == t.primary {
			return -1
		}
		if b.Path == t.primary {
			return 1
		}
		if t.pathLess(a.Path, b.Path) {
			return -1
		}
		return 1
	})
	return out
}

func (t *Tracker) HasValidatedTransport(tr wire.Transport) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	for _, r := range t.paths {
		if r.path.Transport == tr && r.usable() {
			return true
		}
	}
	return false
}

func (t *Tracker) IsPathUsable(path wire.PathKey) bool {
	path = path.Normalize()
	t.mu.RLock()
	defer t.mu.RUnlock()
	r := t.paths[path]
	return r != nil && r.usable()
}

func (t *Tracker) isMultiActiveMode() bool {
	s := t.Schedule()
	return s == wire.SchedulePerFlow || s == wire.ScheduleWeighted || s == wire.ScheduleRedundant
}

func (t *Tracker) shouldSwitchPrimaryLocked(cand wire.PathKey, now time.Time) bool {
	if !t.primary.Valid() || t.primary == cand {
		return false
	}
	cur := t.paths[t.primary]
	cr := t.paths[cand]
	if cur == nil || cr == nil || !cr.usable() || cr.state == PathDegraded || now.Before(cr.quarantineUntil) {
		return false
	}
	if cur.state == PathDegraded {
		return true
	}
	curPrio, _, okCur := t.pathPriorityWeight(t.primary)
	candPrio, _, okCand := t.pathPriorityWeight(cand)
	if !okCand {
		return false
	}
	if okCur && candPrio != curPrio {
		if candPrio > curPrio {
			return false
		}
		// Higher-priority tier recovered: allow immediate promotion if flap-free, otherwise respect hold-down.
		if cr.flaps == 0 && cr.consecOK >= 1 {
			return true
		}
		return !now.Before(t.holdDownUntil) && cr.consecOK >= 1
	}
	if now.Before(t.holdDownUntil) {
		return false
	}
	if t.Schedule() != wire.ScheduleLowestLatency {
		if t.prefersPath(cand, t.primary) && cr.consecOK >= 1 {
			return true
		}
		return false
	}
	if cur.srtt == 0 || cr.srtt == 0 {
		return t.prefersPath(cand, t.primary)
	}
	curScore, candScore := cur.qualityScore(), cr.qualityScore()
	return candScore+latencySwitchMargin < curScore &&
		candScore*latencySwitchRatioDen < curScore*latencySwitchRatioNum
}

func (t *Tracker) adoptPrimaryLocked(path wire.PathKey, now time.Time) Decision {
	prev := t.primary
	if prev == path {
		if r := t.paths[path]; r != nil {
			r.state = PathActive
		}
		t.clearRecoveryLocked()
		t.established = true
		t.rebuildPlanLocked()
		return Decision{Validated: true, Current: path}
	}

	d := Decision{
		Validated:         true,
		ActiveChanged:     true,
		Current:           path,
		BecameEstablished: !t.established && !t.recovering,
	}
	if prev.Valid() {
		d.Previous = prev
		if pr := t.paths[prev]; pr != nil && pr.state == PathActive {
			pr.state = PathStandby
		}
	} else if t.recovering {
		d.Previous = t.recoveryPrev
	}

	if t.recovering {
		for _, r := range t.paths {
			if r.path != path && r.state == PathProbing && r.lastRecv.Load() > 0 {
				r.state = PathStandby
			}
		}
	}

	r := t.ensurePathLocked(path)
	r.state = PathActive
	t.primary = path
	t.holdDownUntil = now.Add(minHoldDown)
	for token, pending := range t.pending {
		if pending.promote {
			delete(t.pending, token)
		}
	}
	t.clearRecoveryLocked()
	t.established = true
	t.rebuildPlanLocked()
	return d
}

func (t *Tracker) rebuildPlanLocked() {
	if !t.primary.Valid() {
		t.plan.Store(nil)
		return
	}
	pol := t.policy.Load()
	allowed := make(map[wire.PathKey]*pathRecord, len(t.paths))
	var candidates []PlanEntry
	var tcpCandidates []PlanEntry
	multi := t.isMultiActiveMode()

	primaryPrio, _, okPrimary := pol.matchPath(t.primary)
	if !okPrimary {
		primaryPrio = peerReflexiveRelayPri
	}

	for _, r := range t.paths {
		if !r.usable() {
			continue
		}
		prio, w, ok := pol.matchPath(r.path)
		if !ok {
			if r.path != t.primary {
				continue
			}
			prio, w = peerReflexiveRelayPri, 1
		}
		allowed[r.path] = r
		entry := PlanEntry{
			Key:      r.path,
			Priority: prio,
			Weight:   w,
			SRTT:     r.srtt,
			record:   r,
		}
		if r.path.Transport == wire.TransportTCP {
			tcpCandidates = append(tcpCandidates, entry)
		}
		if r.path == t.primary || (multi && r.confirmed && r.state != PathDegraded) {
			candidates = append(candidates, entry)
		} else if r.state == PathActive {
			r.state = PathStandby
		}
	}
	if len(candidates) == 0 {
		t.plan.Store(nil)
		return
	}

	slices.SortFunc(candidates, func(a, b PlanEntry) int {
		if a.Key == t.primary {
			return -1
		}
		if b.Key == t.primary {
			return 1
		}
		if a.Priority != b.Priority {
			return a.Priority - b.Priority
		}
		if (pol.schedule == wire.ScheduleLowestLatency || pol.schedule == wire.ScheduleRedundant) &&
			a.SRTT > 0 && b.SRTT > 0 && a.SRTT != b.SRTT {
			sa, sb := a.record.qualityScore(), b.record.qualityScore()
			if sa != sb {
				if sa < sb {
					return -1
				}
				return 1
			}
		}
		if t.pathLess(a.Key, b.Key) {
			return -1
		}
		return 1
	})

	var active []PlanEntry
	switch pol.schedule {
	case wire.ScheduleWeighted, wire.SchedulePerFlow:
		bestTier := primaryPrio
		for _, c := range candidates {
			if c.record.state != PathDegraded && c.Priority < bestTier {
				bestTier = c.Priority
			}
		}
		for _, c := range candidates {
			if c.Key == t.primary && c.Priority <= bestTier {
				c.record.state = PathActive
				active = append(active, c)
			} else if c.Priority == bestTier {
				c.record.state = PathActive
				active = append(active, c)
			} else if c.record.state == PathActive && c.Key != t.primary {
				c.record.state = PathStandby
			}
		}
		if len(active) == 0 {
			candidates[0].record.state = PathActive
			active = append(active, candidates[0])
		}
	case wire.ScheduleRedundant:
		limit := pol.redundantPaths
		if limit < DefaultRedundantPaths {
			limit = DefaultRedundantPaths
		}
		for i, c := range candidates {
			if i < limit {
				c.record.state = PathActive
				active = append(active, c)
			} else if c.record.state == PathActive {
				c.record.state = PathStandby
			}
		}
	default:
		candidates[0].record.state = PathActive
		active = append(active, candidates[0])
		for _, c := range candidates[1:] {
			if c.record.state == PathActive {
				c.record.state = PathStandby
			}
		}
	}

	weightSum := 0
	for i := range active {
		weightSum += active[i].Weight
	}

	var tcpActive []PlanEntry
	tcpWeightSum := 0
	if len(tcpCandidates) > 0 {
		slices.SortFunc(tcpCandidates, func(a, b PlanEntry) int {
			if (a.record.state == PathDegraded) != (b.record.state == PathDegraded) {
				if a.record.state != PathDegraded {
					return -1
				}
				return 1
			}
			if a.Priority != b.Priority {
				return a.Priority - b.Priority
			}
			if a.SRTT > 0 && b.SRTT > 0 && a.SRTT != b.SRTT {
				sa, sb := a.record.qualityScore(), b.record.qualityScore()
				if sa != sb {
					if sa < sb {
						return -1
					}
					return 1
				}
			}
			if t.pathLess(a.Key, b.Key) {
				return -1
			}
			return 1
		})
		if pol.schedule == wire.ScheduleWeighted || pol.schedule == wire.SchedulePerFlow {
			bestTier := tcpCandidates[0].Priority
			wantHealthy := tcpCandidates[0].record.state != PathDegraded
			for _, c := range tcpCandidates {
				if wantHealthy && c.record.state == PathDegraded {
					continue
				}
				if c.Priority == bestTier {
					tcpActive = append(tcpActive, c)
					tcpWeightSum += c.Weight
				}
			}
		} else {
			tcpActive = tcpCandidates[:1]
			tcpWeightSum = tcpActive[0].Weight
		}
	}

	t.plan.Store(&Plan{
		Mode:         pol.schedule,
		Primary:      t.primary,
		Active:       active,
		TCP:          tcpActive,
		allowed:      allowed,
		weightSum:    weightSum,
		tcpWeightSum: tcpWeightSum,
		maxRedundant: pol.redundantPaths,
	})
}

func (t *Tracker) bestWarmStandbyLocked(now time.Time, warmWindow time.Duration) *pathRecord {
	var best *pathRecord
	for _, r := range t.paths {
		if !r.usable() || r.path == t.primary || r.lastRecv.Load() == 0 {
			continue
		}
		if now.Before(r.quarantineUntil) {
			continue
		}
		if warmWindow > 0 && t.recordSilentFor(r, now) > warmWindow {
			continue
		}
		if best == nil || t.betterStandby(r, best) {
			best = r
		}
	}
	return best
}

func (t *Tracker) betterStandby(a, b *pathRecord) bool {
	if (a.state == PathDegraded) != (b.state == PathDegraded) {
		return b.state == PathDegraded
	}
	pa, _, _ := t.pathPriorityWeight(a.path)
	pb, _, _ := t.pathPriorityWeight(b.path)
	if pa != pb {
		return pa < pb
	}
	if t.Schedule() == wire.ScheduleLowestLatency && a.srtt > 0 && b.srtt > 0 {
		sa, sb := a.qualityScore(), b.qualityScore()
		if sa != sb {
			return sa < sb
		}
	}
	if a.path.Transport != b.path.Transport {
		return t.prefers(a.path.Transport, b.path.Transport)
	}
	if a.srtt > 0 && b.srtt > 0 {
		sa, sb := a.qualityScore(), b.qualityScore()
		if sa != sb {
			return sa < sb
		}
	}
	return t.pathLess(a.path, b.path)
}

func (t *Tracker) startParallelRecoveryLocked(base Decision, now time.Time) Decision {
	var candidates []*pathRecord
	for _, r := range t.paths {
		if r.lastRecv.Load() > 0 && (r.state == PathStandby || r.state == PathDegraded || r.state == PathActive) {
			if r.path != t.recoveryPrev {
				candidates = append(candidates, r)
			}
		}
	}
	if len(candidates) == 0 {
		t.clearRecoveryLocked()
		t.established = false
		base.Recovering = false
		return base
	}
	slices.SortFunc(candidates, func(a, b *pathRecord) int {
		if t.betterStandby(a, b) {
			return -1
		}
		return 1
	})
	t.recovering = true
	t.recoveryStarted = now
	t.nextRecovery = now.Add(recoveryProbeInterval)
	base.Recovering = true
	for _, r := range candidates {
		r.state = PathProbing
		base.Probes = append(base.Probes, t.issueProbeLocked(r.path, ProbeCheck, true, now))
	}
	if len(base.Probes) > 0 {
		p := base.Probes[0]
		base.Probe = &p
	}
	return base
}

func (t *Tracker) hasProbingOrStandbyLocked() bool {
	for _, r := range t.paths {
		if r.state == PathProbing || r.state == PathStandby || r.state == PathDegraded {
			return true
		}
	}
	return false
}

func (t *Tracker) clearRecoveryLocked() {
	t.recovering = false
	t.recoveryPrev = wire.PathKey{}
	t.recoveryStarted = time.Time{}
	t.nextRecovery = time.Time{}
}

func (t *Tracker) clearNominationLocked() {
	t.nomPendingPath = wire.PathKey{}
	t.nomRetries = 0
	t.nextNomRetry = time.Time{}
}

func (t *Tracker) issueNominationLocked(path wire.PathKey, now time.Time) Probe {
	t.nomPendingPath = path
	t.nomRetries = 0
	t.nextNomRetry = now.Add(nominationRetryGap)
	return t.issueProbeLocked(path, ProbeNominate, false, now)
}

func (t *Tracker) deletePendingForPathLocked(path wire.PathKey) {
	for token, pending := range t.pending {
		if pending.probe.Path == path {
			delete(t.pending, token)
		}
	}
}

func (t *Tracker) hasPendingForPathLocked(path wire.PathKey) bool {
	for _, pending := range t.pending {
		if pending.probe.Path == path {
			return true
		}
	}
	return false
}

func (t *Tracker) pathLess(a, b wire.PathKey) bool {
	pa, _, oka := t.pathPriorityWeight(a)
	pb, _, okb := t.pathPriorityWeight(b)
	if oka && okb && pa != pb {
		return pa < pb
	}
	if a.Transport != b.Transport {
		return t.transportRank(a.Transport) < t.transportRank(b.Transport)
	}
	if a.Transport == wire.TransportRelay {
		return a.Relay.Compare(b.Relay) < 0
	}
	if cmp := a.Local.Compare(b.Local); cmp != 0 {
		return cmp < 0
	}
	if a.Iface != b.Iface {
		return a.Iface < b.Iface
	}
	return a.Remote.Compare(b.Remote) < 0
}

func (t *Tracker) issueProbeLocked(path wire.PathKey, mode ProbeMode, promote bool, now time.Time) Probe {
	token := randomChallenge()
	for _, exists := t.pending[token]; exists; _, exists = t.pending[token] {
		token = randomChallenge()
	}
	p := Probe{Path: path, Token: token, Mode: mode}
	t.pending[p.Token] = pendingProbe{probe: p, sentAt: now, promote: promote}
	t.ensurePathLocked(path)
	return p
}

func (t *Tracker) inferOriginLocked(path wire.PathKey) wire.Origin {
	if path.Transport == wire.TransportRelay {
		prio, _, ok := t.pathPriorityWeight(path)
		if ok && prio < peerReflexiveRelayPri {
			return wire.OriginReflected
		}
		return wire.OriginPeerReflexive
	}
	for _, c := range t.knownRemote {
		if c.Transport == path.Transport && c.Endpoint == path.Remote {
			return c.Origin
		}
	}
	for _, c := range t.knownPredicted {
		if c.Transport == path.Transport && c.Endpoint == path.Remote {
			return wire.OriginPredicted
		}
	}
	return wire.OriginPeerReflexive
}

func (t *Tracker) noteControlReceiveLocked(path wire.PathKey, now time.Time) *pathRecord {
	r := t.ensurePathLocked(path)
	r.lastRecv.Store(t.monoNS(now))
	return r
}

func (t *Tracker) ensurePathLocked(path wire.PathKey) *pathRecord {
	if r := t.paths[path]; r != nil {
		return r
	}
	r := &pathRecord{
		path:  path,
		state: PathDiscovered,
	}
	t.paths[path] = r
	return r
}

func (t *Tracker) pathAllowed(path wire.PathKey) bool {
	_, _, ok := t.pathPriorityWeight(path)
	return ok
}

func clampDuration(d, lo, hi time.Duration) time.Duration {
	if d < lo {
		return lo
	}
	if d > hi {
		return hi
	}
	return d
}
