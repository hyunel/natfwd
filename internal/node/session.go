package node

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hyunel/natfwd/internal/p2p"
	"github.com/hyunel/natfwd/internal/transport"
	"github.com/hyunel/natfwd/internal/tunnel"
	"github.com/hyunel/natfwd/internal/wire"
)

type State uint8

const (
	StateIdle State = iota
	StateSignaling
	StatePunching
	StateProbing
	StateEstablished
	StateFailed
	StateRecovering
)

func (s State) String() string {
	switch s {
	case StateSignaling:
		return "signaling"
	case StatePunching:
		return "punching"
	case StateProbing:
		return "probing"
	case StateEstablished:
		return "established"
	case StateFailed:
		return "failed"
	case StateRecovering:
		return "recovering"
	default:
		return "idle"
	}
}

const (
	offerInterval        = 2 * time.Second
	punchBurst           = 5
	punchSpacing         = 50 * time.Millisecond
	punchRetry           = 250 * time.Millisecond
	relayHeadstartDur    = 150 * time.Millisecond
	secondaryDiscoverDur = 1500 * time.Millisecond
)

var (
	retryAfterFailure    = 30 * time.Second
	pathRecoveryInterval = 10 * time.Second
	relayUpgradeInterval = 2 * time.Second
)

// Session orchestrates a single peer's signaling, hole punching, path tracker, and data pipe.
type Session struct {
	node *Node
	peer PeerConfig
	keys *wire.Keys
	log  *slog.Logger

	tcpObfsState atomic.Pointer[wire.ObfsConfig]
	wireProfiles []wire.PathProfile

	state            atomic.Uint32
	peerRelayCapable atomic.Bool
	peerRelays       []wire.KeyID
	directSignalSrc  netip.AddrPort
	hadDirect        bool

	failureMu  sync.RWMutex
	failure    string
	sid        wire.SessionID
	sidAtom    atomic.Pointer[wire.SessionID]
	nonce      uint64
	sendCount  atomic.Uint64
	absentFrom map[wire.KeyID]bool

	// Session-level connection-attempt timers and candidate cursors.
	attemptStarted   time.Time
	nextSignal       time.Time
	nextProbe        time.Time
	failedAt         time.Time
	remoteCandidates    []wire.Candidate
	lastLocalCandidates []wire.Candidate
	predictions         []wire.Candidate
	predUsed         int

	haveOffer         bool
	offerEpoch        uint64
	offerCounter      uint64
	haveSolicit       bool
	solicitSID        wire.SessionID
	havePeerSignal    bool
	peerSignalEpoch   uint64
	peerSignalCounter uint64

	replay           wire.Replay
	nextSweep        time.Time
	discoverUntil    time.Time
	nextSecondary    time.Time
	nextPathRecovery time.Time

	consumers []tunnel.Route
	wants     []wire.Forward
	providers []tunnel.Route
	peerWants []wire.Forward

	tracker       *p2p.Tracker
	lastRoutePlan *p2p.Plan
	lastRouteSig  string
	pipe    *tunnel.Pipe
	bench   *benchEndpoint
}

func buildWireProfiles(paths []PathConfig) []wire.PathProfile {
	out := make([]wire.PathProfile, 0, min(len(paths), 3))
	seen := make(map[wire.Transport]bool, 3)
	for _, p := range paths {
		if seen[p.Transport] {
			continue
		}
		seen[p.Transport] = true
		out = append(out, wire.PathProfile{Transport: p.Transport, Obfs: p.Obfs})
	}
	return out
}

func newSession(n *Node, peer PeerConfig) (*Session, error) {
	keys, err := wire.Derive(n.key, peer.PubKey, wire.PurposePeer)
	if err != nil {
		return nil, err
	}
	role := p2p.Follower
	self := n.key.Public()
	if bytes.Compare(self[:], peer.PubKey[:]) < 0 {
		role = p2p.Controller
	}
	if len(peer.Paths) == 0 {
		peer.Paths = []PathConfig{
			{Transport: wire.TransportUDP, Weight: 1},
			{Transport: wire.TransportTCP, Weight: 1},
		}
		peer.DefaultPaths = true
	}
	wireProfiles := buildWireProfiles(peer.Paths)
	tracker := p2p.NewTracker(role)

	log := n.log.With("peer", peer.Name)
	s := &Session{
		node:         n,
		peer:         peer,
		keys:         keys,
		log:          log,
		wireProfiles: wireProfiles,
		tracker:      tracker,
	}
	s.rebuildPathRules()
	s.pipe = tunnel.NewPipe(sessionSink{mux: n.mux, session: s}, tracker, n.cfg.Tuning.tunnelTuning(), log)
	s.bench = newBenchEndpoint(s.pipe)
	s.pipe.SetChannelHandler(func(ch byte, path wire.PathKey, payload []byte, stages *tunnel.StageSet, now time.Time) {
		if ch == chanBench {
			s.bench.handle(path, payload, now)
			return
		}
		n.relay.HandlePacket(s, ch, payload, stages, now)
	})
	s.resetLocalObfs()

	if len(peer.Forwards) > wire.MaxForwardChannels {
		return nil, fmt.Errorf("peer %s: more than %d forward rules", peer.Name, wire.MaxForwardChannels)
	}
	for _, rule := range peer.Forwards {
		if len(rule.Name) == 0 || len(rule.Name) > 255 {
			return nil, fmt.Errorf("peer %s: invalid rule name %q", peer.Name, rule.Name)
		}
	}
	s.consumers = make([]tunnel.Route, len(peer.Forwards))
	s.wants = make([]wire.Forward, len(peer.Forwards))
	for i, rule := range peer.Forwards {
		proto := rule.EffectiveProto()
		s.wants[i] = wire.Forward{Name: rule.Name, Proto: proto, Target: rule.Target}
		if proto == wire.TransportTCP {
			s.consumers[i] = tunnel.NewTCPForwarder(s.pipe, s.log, rule.Name, rule.Listen, byte(i))
		} else {
			s.consumers[i] = tunnel.NewUDPForwarder(s.pipe, s.log, rule.Name, rule.Listen, byte(i))
		}
	}
	return s, nil
}

func (s *Session) rebuildPathRules() {
	rules := make([]p2p.PathRule, 0, len(s.peer.Paths))
	for _, p := range s.peer.Paths {
		r := p2p.PathRule{
			Transport: p.Transport,
			Bind:      p.Bind,
			Priority:  p.Priority,
			Weight:    p.Weight,
		}
		if p.Transport == wire.TransportRelay && !p.Wildcard {
			r.Relay = p.Relay
		}
		rules = append(rules, r)
	}
	// Accept peer-reflexive inbound relay replies unless only explicit non-relay direct binds were locked down?
	// Allowing peer-reflexive relay at lowest fallback priority (256) lets peers reached via relay reply symmetrically.
	s.tracker.SetPathRules(rules, s.peer.Multipath, s.peer.RedundantPaths, true)
}

func (s *Session) hasDirectPath() bool {
	if s.State() != StateEstablished {
		return false
	}
	plan := s.tracker.Plan()
	if plan == nil {
		return false
	}
	for i := range plan.Active {
		if plan.Active[i].Key.Transport.IsDirect() {
			return true
		}
	}
	return false
}

func (s *Session) hasRelayRules() bool {
	for _, p := range s.peer.Paths {
		if p.Transport == wire.TransportRelay {
			return true
		}
	}
	return false
}

func (s *Session) usesRelayHop(hopID wire.KeyID) bool {
	for _, p := range s.peer.Paths {
		if p.Transport == wire.TransportRelay {
			if p.Wildcard || p.Relay.Contains(hopID) {
				return true
			}
		}
	}
	return false
}

func (s *Session) syncRelayAvailability(now time.Time) {
	cur := s.hasDirectPath()
	if cur == s.hadDirect {
		return
	}
	s.hadDirect = cur
	hopID := s.peer.PubKey.ID()
	if cur {
		s.node.onUnderlayRelayUp(hopID, now)
	} else {
		s.node.onUnderlayRelayDown(hopID, now)
	}
}

func (s *Session) State() State          { return State(s.state.Load()) }
func (s *Session) setState(st State)     { s.state.Store(uint32(st)) }
func (s *Session) isOfferer() bool       { return s.tracker.Role() == p2p.Controller }
func (s *Session) signalNow()            { s.nextSignal = time.Time{} }
func (s *Session) setSID(sid wire.SessionID) {
	s.sid = sid
	cp := sid
	s.sidAtom.Store(&cp)
}

func (s *Session) sendBye() {
	if s.State() != StateEstablished {
		return
	}
	sid := s.sidAtom.Load()
	path, ok := s.CurrentPath()
	if sid == nil || !ok {
		return
	}
	s.sendControlPath(path, *sid, &wire.Bye{})
}

func (s *Session) CurrentPath() (wire.PathKey, bool) { return s.tracker.Current() }

func (s *Session) Failure() string {
	s.failureMu.RLock()
	defer s.failureMu.RUnlock()
	return s.failure
}

func (s *Session) setFailure(reason string) {
	s.failureMu.Lock()
	s.failure = reason
	s.failureMu.Unlock()
}

func (s *Session) status() (State, string) {
	return s.State(), s.Failure()
}

func (s *Session) tcpObfs() wire.ObfsConfig {
	if p := s.tcpObfsState.Load(); p != nil {
		return *p
	}
	return wire.ObfsConfig{}
}

func (s *Session) resetLocalObfs() {
	udpCfg, _ := s.peer.Path(wire.TransportUDP)
	tcpCfg, _ := s.peer.Path(wire.TransportTCP)
	s.setObfs(udpCfg.Obfs, tcpCfg.Obfs)
}

func (s *Session) noteDirectSignalSrc(src netip.AddrPort) {
	if src.IsValid() && src.Port() != 0 {
		s.directSignalSrc = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
	}
}

func (s *Session) directSignalTargets() []netip.AddrPort {
	n := len(s.peer.Endpoints)
	if n == 0 && !s.directSignalSrc.IsValid() {
		return nil
	}
	out := make([]netip.AddrPort, 0, n+1)
	out = append(out, s.peer.Endpoints...)
	if s.directSignalSrc.IsValid() && !slices.Contains(out, s.directSignalSrc) {
		out = append(out, s.directSignalSrc)
	}
	return out
}

func (s *Session) setObfs(udp, tcp wire.ObfsConfig) {
	s.pipe.SetProtector(wire.NewProtector(udp, s.keys))
	cp := tcp
	s.tcpObfsState.Store(&cp)
}

func (s *Session) pathObfs(tr wire.Transport) wire.ObfsConfig {
	switch tr {
	case wire.TransportTCP:
		return s.tcpObfs()
	case wire.TransportUDP:
		return s.pipe.Protector().Config()
	default:
		return wire.ObfsConfig{}
	}
}

func (s *Session) seal(dst []byte, sid wire.SessionID, body wire.Body) ([]byte, error) {
	return s.node.sealer.Seal(dst, &s.keys.Send, sid, s.sendCount.Add(1), body)
}

func (s *Session) applyPeerWants(reqs []wire.Forward) {
	permitted := make([]bool, len(reqs))
	for i, r := range reqs {
		proto := r.EffectiveProto()
		if proto == wire.TransportTCP && !s.tracker.Allows(wire.TransportTCP) {
			s.refuseReason(fmt.Sprintf("rule %q: tcp forwarding is not enabled on peer %s", r.Name, s.peer.Name))
			continue
		}
		if permitted[i] = s.peer.Allow.PermitsProto(proto, r.Target); !permitted[i] {
			s.refuse(r)
		}
	}
	if slices.Equal(reqs, s.peerWants) {
		return
	}
	for _, f := range s.providers {
		if f != nil {
			f.Close()
		}
	}
	s.peerWants = slices.Clone(reqs)
	s.providers = make([]tunnel.Route, len(reqs))
	for i, r := range reqs {
		if permitted[i] {
			ch := tunnel.ChanPeerOwned | byte(i)
			if r.EffectiveProto() == wire.TransportTCP {
				s.providers[i] = tunnel.NewTCPForwarder(s.pipe, s.log, r.Name, r.Target, ch)
				_ = s.providers[i].Start()
			} else {
				s.providers[i] = tunnel.NewUDPForwarder(s.pipe, s.log, r.Name, r.Target, ch)
			}
		}
	}
	s.publishRoutes()
	for i, r := range reqs {
		if !permitted[i] {
			s.log.Warn("refused peer rule", "rule", r.Name, "proto", r.EffectiveProto(), "target", r.Target)
		} else {
			s.log.Info("providing peer rule", "rule", r.Name, "proto", r.EffectiveProto(), "target", r.Target)
		}
	}
}

func (s *Session) publishRoutes() {
	all := make([]tunnel.Route, 0, len(s.consumers)+len(s.providers))
	all = append(all, s.consumers...)
	all = append(all, s.providers...)
	s.pipe.SetRoutes(all)
}

func (s *Session) refuse(r wire.Forward) {
	s.refuseReason(fmt.Sprintf("rule %q (%s): %s is not in allow list for peer %s", r.Name, r.EffectiveProto(), r.Target, s.peer.Name))
}

func (s *Session) refuseReason(reason string) {
	s.node.sendViaHubs(s, &wire.Refused{Reason: reason})
}

func (s *Session) onRefused(reason string) {
	if s.Failure() != reason {
		s.setFailure(reason)
		s.log.Error("peer refused forwarding rule", "reason", reason)
	}
}

func (s *Session) start() error {
	for _, f := range s.consumers {
		if f != nil {
			if err := f.Start(); err != nil {
				return err
			}
		}
	}
	s.publishRoutes()
	return s.beginSession(time.Now())
}

func (s *Session) close() {
	s.node.endpoints.Unbind(s)
	if s.node.mux.tcp != nil {
		s.node.mux.tcp.reset(s)
	}
	s.tracker.ClearActive()
	s.lastRoutePlan = nil
	s.lastRouteSig = ""
	s.setState(StateIdle)
	s.hadDirect = false
	s.pipe.Close()
}

func (s *Session) resetAttempt(now time.Time) {
	s.node.endpoints.Unbind(s)
	if s.node.mux.tcp != nil {
		s.node.mux.tcp.reset(s)
	}
	s.tracker.Reset()
	s.lastRoutePlan = nil
	s.lastRouteSig = ""
	s.rebuildPathRules()
	s.pipe.ResetDedup()
	s.pipe.ResetStreams()
	s.resetLocalObfs()
	s.setFailure("")
	s.remoteCandidates = nil
	s.lastLocalCandidates = nil
	s.predictions = nil
	s.predUsed = 0
	s.attemptStarted = now
	s.nextSignal = time.Time{}
	s.nextProbe = time.Time{}
	s.failedAt = time.Time{}
	s.sidAtom.Store(nil)
	s.haveOffer = false
	s.offerEpoch, s.offerCounter = 0, 0
	s.absentFrom = nil
	s.discoverUntil = time.Time{}
	s.nextSecondary = time.Time{}
	s.nextPathRecovery = time.Time{}
	s.setState(StateSignaling)
	s.syncRelayAvailability(now)
}

func (s *Session) beginSession(now time.Time) error {
	var random [wire.SessionSize + 8]byte
	if _, err := rand.Read(random[:]); err != nil {
		return fmt.Errorf("generate session identity: %w", err)
	}
	s.resetAttempt(now)
	var sid wire.SessionID
	copy(sid[:], random[:wire.SessionSize])
	s.setSID(sid)
	s.nonce = binary.BigEndian.Uint64(random[wire.SessionSize:])
	return nil
}

func (s *Session) fail(now time.Time, reason string) {
	s.node.endpoints.Unbind(s)
	if s.node.mux.tcp != nil {
		s.node.mux.tcp.reset(s)
	}
	s.tracker.ClearActive()
	s.logRouteChange(reason)
	s.setFailure(reason)
	s.failedAt = now
	s.setState(StateFailed)
	s.syncRelayAvailability(now)
	s.log.Error("could not establish path", "reason", reason, "local_mapping", s.node.Mapping().String())
}

func (s *Session) tick(now time.Time) {
	if now.After(s.nextSweep) {
		s.nextSweep = now.Add(tunnel.FlowSweep)
		s.pipe.Sweep(now)
	}

	switch s.State() {
	case StateSignaling:
		if !now.Before(s.nextSignal) && s.node.udpReflectionsReady(now) {
			if s.isOfferer() {
				s.sendExchange(now)
			} else {
				s.sendSolicit()
			}
			s.nextSignal = now.Add(offerInterval)
		}
	case StatePunching:
		if !s.attemptStarted.IsZero() && !now.Before(s.attemptStarted.Add(s.node.cfg.Tuning.PunchTimeout)) {
			s.beginProbing(now)
			return
		}
		if !now.Before(s.nextProbe) {
			s.firePunches(now, s.remoteCandidates)
		}
	case StateProbing:
		if !now.Before(s.nextProbe) {
			if s.predUsed >= len(s.predictions) {
				s.fail(now, "port prediction exhausted; both ends may sit behind symmetric NATs")
			} else {
				s.fireProbes(now)
			}
		}
	case StateEstablished, StateRecovering:
		s.tickEstablished(now)
	case StateFailed:
		retryWait := min(retryAfterFailure, max(2*s.node.cfg.Tuning.Keepalive, 2*time.Second))
		if !s.failedAt.IsZero() && !now.Before(s.failedAt.Add(retryWait)) {
			s.log.Info("retrying after failure", "previous", s.Failure())
			if err := s.beginSession(now); err != nil {
				s.fail(now, err.Error())
			}
		}
	}
}

func (s *Session) tickEstablished(now time.Time) {
	// Continue secondary UDP and standby Relay punching briefly after establishing so multi-WAN / warm-standby paths join.
	if s.State() == StateEstablished && !s.discoverUntil.IsZero() && now.Before(s.discoverUntil) && !now.Before(s.nextSecondary) {
		sent := s.fireUDPPunchesOnly(s.remoteCandidates)
		relayed := s.fireRelayPunches(now, true)
		s.tracker.RecordAttempts(append(sent, relayed...))
		s.nextSecondary = now.Add(punchRetry)
	}

	// Background preferred-transport & multi-WAN upgrade: re-punch missing UDP or TCP WAN binds.
	if s.State() == StateEstablished && !now.Before(s.nextPathRecovery) {
		curPath, ok := s.CurrentPath()
		interval := pathRecoveryInterval
		if ok && curPath.Transport == wire.TransportRelay {
			interval = min(pathRecoveryInterval, relayUpgradeInterval)
		} else if s.tracker.HasValidatedTransport(wire.TransportUDP) || s.tracker.HasValidatedTransport(wire.TransportTCP) {
			interval = min(pathRecoveryInterval, max(4*s.node.cfg.Tuning.Keepalive, 2*time.Second))
		}
		attempted := false
		if s.needsDirectPath(wire.TransportUDP) {
			sent := s.fireUDPPunchesOnly(s.remoteCandidates)
			s.tracker.RecordAttempts(sent)
			attempted = true
		}
		if s.needsDirectPath(wire.TransportTCP) {
			cands := s.remoteCandidates
			if len(s.predictions) > 0 {
				cands = append(slices.Clone(s.remoteCandidates), s.predictions...)
			}
			s.node.mux.tcp.upgradeCandidates(s, cands)
			attempted = true
		}
		if attempted {
			s.nextPathRecovery = now.Add(interval)
		}
	}

	d, probes := s.tracker.TickMaintenance(now, s.node.cfg.Tuning.Keepalive, s.node.cfg.Tuning.PunchTimeout)
	for _, p := range probes {
		s.sendPathProbe(p)
	}
	if d.ActiveChanged || d.ActiveLost || len(d.DownPaths) > 0 {
		s.applyPath(d, now, "path maintenance")
		if d.ActiveLost && !d.ActiveChanged && !d.Recovering {
			s.log.Warn("no responsive standby path, re-establishing")
			if err := s.beginSession(now); err != nil {
				s.fail(now, err.Error())
			}
		}
	} else {
		s.logRouteChange("path maintenance")
	}
}

func (s *Session) hasForwardProto(tr wire.Transport) bool {
	for _, r := range s.wants {
		if r.EffectiveProto() == tr {
			return true
		}
	}
	for _, r := range s.peerWants {
		if r.EffectiveProto() == tr {
			return true
		}
	}
	return false
}

func (s *Session) hasUDPForwards() bool { return s.hasForwardProto(wire.TransportUDP) }
func (s *Session) hasTCPForwards() bool { return s.hasForwardProto(wire.TransportTCP) }

func (s *Session) needsDirectPath(tr wire.Transport) bool {
	if !s.tracker.Allows(tr) {
		return false
	}
	var binds []transport.BindSpec
	switch tr {
	case wire.TransportUDP:
		binds = s.node.mux.udpBindSpecs()
	case wire.TransportTCP:
		if s.node.mux.tcp == nil {
			return false
		}
		binds = s.node.mux.tcp.binds
	default:
		return false
	}
	if !s.tracker.HasValidatedTransport(tr) {
		if tr == wire.TransportTCP && !s.hasTCPForwards() && s.tracker.HasValidatedTransport(wire.TransportUDP) {
			return false
		}
		return true
	}
	if len(binds) <= 1 {
		return false
	}
	snaps := s.tracker.SnapshotPaths()
	for _, b := range binds {
		reachesRemote := false
		for _, rc := range s.remoteCandidates {
			if rc.Transport == tr && b.Reaches(rc.Endpoint.Addr()) &&
				s.tracker.AllowsPath(wire.PathKey{Transport: tr, Local: b.Addr, Remote: rc.Endpoint, Iface: b.Iface}) {
				reachesRemote = true
				break
			}
		}
		if !reachesRemote {
			continue
		}
		hasBind := false
		for _, ps := range snaps {
			if ps.Path.Transport == tr && b.MatchesSocket(ps.Path.Local, ps.Path.Remote, ps.Path.Iface) &&
				(ps.State == p2p.PathActive || ps.State == p2p.PathStandby) {
				hasBind = true
				break
			}
		}
		if !hasBind {
			return true
		}
	}
	return false
}
