package node

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/hyunel/natfwd/internal/p2p"
	"github.com/hyunel/natfwd/internal/wire"
)

const peerAbsentReason = "peer is not registered with any hub; it is most likely not running"

// --- Hub & Peer-Assisted Signaling (Offer / Answer / Solicit) ---

func (s *Session) currentLocalCandidates(now time.Time) []wire.Candidate {
	selected := p2p.SelectCandidates(s.node.selfCandidates(now), s.tracker.Allows)
	return s.tracker.NormalizeCandidates(selected)
}

func (s *Session) effectiveWireProfiles() []wire.PathProfile {
	out := make([]wire.PathProfile, 0, len(s.wireProfiles))
	for _, p := range s.wireProfiles {
		if s.tracker.Allows(p.Transport) {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return s.wireProfiles
	}
	return out
}

func (s *Session) sendExchange(now time.Time) {
	local := s.currentLocalCandidates(now)
	s.lastLocalCandidates = slices.Clone(local)
	peerID := s.peer.PubKey.ID()
	e := wire.Exchange{
		Nonce:        s.nonce,
		RxRedundant:  s.peer.Multipath == wire.ScheduleRedundant,
		RelayCapable: s.node.relay.permitsPeer(peerID),
		Relays:       s.node.advertisedRelaysFor(peerID),
		Paths:        s.effectiveWireProfiles(),
		Forwards:     s.wants,
		Candidates:   local,
	}
	e.TrimToFit()
	var body wire.Body = &wire.Answer{Exchange: e}
	if s.isOfferer() {
		body = &wire.Offer{Exchange: e}
	}
	s.node.sendViaHubs(s, body)
}

func (s *Session) onLocalCandidatesChanged(now time.Time) {
	if !s.isOfferer() && !s.haveOffer {
		return
	}
	local := s.currentLocalCandidates(now)
	if slices.Equal(local, s.lastLocalCandidates) {
		return
	}
	s.sendExchange(now)
	if sent := s.fireUDPPunchesOnly(s.remoteCandidates); len(sent) > 0 {
		s.tracker.RecordAttempts(sent)
	}
}

func (s *Session) sendSolicit() {
	s.node.sendViaHubs(s, &wire.Solicit{})
}

func (s *Session) onSolicit(f *wire.Frame, now time.Time) {
	if !s.isOfferer() {
		return
	}
	if s.haveSolicit && f.Session == s.solicitSID {
		s.notePeerSignal(f)
		return
	}
	if s.peerSignalStale(f) {
		return
	}
	s.haveSolicit = true
	s.solicitSID = f.Session
	s.notePeerSignal(f)

	if s.State() != StateSignaling {
		previous := s.State()
		if err := s.beginSession(now); err != nil {
			s.fail(now, err.Error())
			return
		}
		s.log.Info("peer requested re-establishment", "previous", previous)
	}
	s.sendExchange(now)
	s.nextSignal = now.Add(offerInterval)
}

func (s *Session) onPeerAbsent(hubID wire.KeyID, sid wire.SessionID) {
	if s.State() != StateSignaling || sid != s.sid {
		return
	}
	if s.absentFrom == nil {
		s.absentFrom = make(map[wire.KeyID]bool)
	}
	s.absentFrom[hubID] = true
	if !s.node.hubs.AllRegisteredAbsent(s.absentFrom) {
		return
	}
	if s.Failure() == peerAbsentReason {
		return
	}
	s.setFailure(peerAbsentReason)
	s.log.Info(peerAbsentReason)
}

func (s *Session) mergeRemoteCandidates(cands []wire.Candidate) []wire.Candidate {
	merged := make([]wire.Candidate, 0, len(cands)+2*len(s.peer.Endpoints))
	merged = append(merged, cands...)
	for _, ep := range s.peer.Endpoints {
		merged = append(merged,
			wire.Candidate{Transport: wire.TransportUDP, Origin: wire.OriginHost, Endpoint: ep},
			wire.Candidate{Transport: wire.TransportTCP, Origin: wire.OriginHost, Endpoint: ep},
		)
	}
	return s.tracker.NormalizeCandidates(s.node.reachable(merged))
}

func (s *Session) absorbExtraCandidates(cands []wire.Candidate) {
	merged := s.mergeRemoteCandidates(append(slices.Clone(s.remoteCandidates), cands...))
	var added []wire.Candidate
	for _, c := range merged {
		exists := slices.ContainsFunc(s.remoteCandidates, func(cur wire.Candidate) bool {
			return cur.Transport == c.Transport && cur.Endpoint == c.Endpoint
		})
		if !exists {
			added = append(added, c)
		}
	}
	if len(added) == 0 {
		return
	}
	s.remoteCandidates = merged
	s.tracker.SetKnownCandidates(s.remoteCandidates, nil)
	st := s.State()
	if st != StatePunching && st != StateProbing && st != StateEstablished {
		return
	}
	if sent := s.fireUDPPunchesOnly(added); len(sent) > 0 {
		s.tracker.RecordAttempts(sent)
	}
	if s.node.mux.tcp != nil {
		s.node.mux.tcp.dialCandidates(s, added)
	}
}

func (s *Session) applyExchangeRelayMeta(e *wire.Exchange) {
	s.pipe.SetRxRedundant(e.RxRedundant)
	s.peerRelayCapable.Store(e.RelayCapable)
	s.peerRelays = slices.Clone(e.Relays)
}

func (s *Session) onOffer(f *wire.Frame, e *wire.Exchange, now time.Time) {
	if s.isOfferer() {
		return
	}
	sameAttempt := f.Session == s.sid && e.Nonce == s.nonce
	if sameAttempt {
		if f.Epoch != s.offerEpoch || f.Counter > s.offerCounter {
			s.offerEpoch, s.offerCounter = f.Epoch, f.Counter
			s.haveOffer = true
		}
		s.applyExchangeRelayMeta(e)
		s.absorbExtraCandidates(e.Candidates)
		s.sendExchange(now)
		return
	}
	if s.haveOffer && f.Epoch == s.offerEpoch && f.Counter <= s.offerCounter {
		return
	}

	s.resetAttempt(now)
	s.haveOffer = true
	s.offerEpoch, s.offerCounter = f.Epoch, f.Counter
	s.setSID(f.Session)
	s.nonce = e.Nonce
	s.applyExchangeRelayMeta(e)
	if err := s.negotiatePaths(e.Paths, e.Forwards); err != nil {
		s.sendExchange(now)
		s.fail(now, err.Error())
		return
	}
	s.applyPeerWants(e.Forwards)
	s.remoteCandidates = s.mergeRemoteCandidates(e.Candidates)
	s.tracker.SetKnownCandidates(s.remoteCandidates, nil)
	s.sendExchange(now)
	s.beginPunching(now)
}

func (s *Session) onAnswer(f *wire.Frame, e *wire.Exchange, now time.Time) {
	if !s.isOfferer() || f.Session != s.sid || e.Nonce != s.nonce {
		return
	}
	s.notePeerSignal(f)
	if s.State() != StateSignaling {
		s.applyExchangeRelayMeta(e)
		s.absorbExtraCandidates(e.Candidates)
		return
	}
	if s.Failure() == peerAbsentReason {
		s.setFailure("")
	}
	s.applyExchangeRelayMeta(e)
	if err := s.negotiatePaths(e.Paths, e.Forwards); err != nil {
		s.fail(now, err.Error())
		return
	}
	s.applyPeerWants(e.Forwards)
	s.remoteCandidates = s.mergeRemoteCandidates(e.Candidates)
	s.tracker.SetKnownCandidates(s.remoteCandidates, nil)
	s.beginPunching(now)
}

func (s *Session) hasNegotiatedProto(tr wire.Transport, remoteForwards []wire.Forward) bool {
	for _, r := range s.wants {
		if r.EffectiveProto() == tr {
			return true
		}
	}
	for _, r := range remoteForwards {
		if r.EffectiveProto() == tr {
			return true
		}
	}
	return false
}

func (s *Session) negotiatePaths(remote []wire.PathProfile, remoteForwards []wire.Forward) error {
	transports := make([]wire.Transport, len(remote))
	for i, profile := range remote {
		transports[i] = profile.Transport
	}
	effective, ok := s.tracker.RestrictRemoteTransports(transports)
	if !ok {
		return fmt.Errorf("path negotiation: invalid policy or no mutually enabled transport")
	}
	if s.peer.DefaultPaths {
		needUDP := s.hasNegotiatedProto(wire.TransportUDP, remoteForwards)
		needTCP := s.hasNegotiatedProto(wire.TransportTCP, remoteForwards)
		var drop wire.Transport
		switch {
		case needTCP && !needUDP && slices.Contains(effective, wire.TransportTCP):
			drop = wire.TransportUDP
		case needUDP && !needTCP && slices.Contains(effective, wire.TransportUDP):
			drop = wire.TransportTCP
		}
		if drop != 0 {
			filtered := make([]wire.Transport, 0, len(transports))
			for _, tr := range transports {
				if tr != drop {
					filtered = append(filtered, tr)
				}
			}
			if narrowed, ok := s.tracker.RestrictRemoteTransports(filtered); ok {
				effective = narrowed
			}
		}
	}

	var udpConfig, tcpConfig wire.ObfsConfig
	for _, tr := range effective {
		if !tr.IsDirect() {
			continue
		}
		local, okLocal := s.peer.Path(tr)
		if !okLocal {
			continue
		}
		remoteConfig, found := obfsFor(remote, tr)
		if !found {
			return fmt.Errorf("path negotiation: missing remote %s profile", tr)
		}
		cfg, err := wire.NegotiateObfs(local.Obfs, remoteConfig)
		if err != nil {
			return fmt.Errorf("path negotiation: %w", err)
		}
		if tr == wire.TransportUDP {
			udpConfig = cfg
		} else {
			tcpConfig = cfg
		}
	}
	s.setObfs(udpConfig, tcpConfig)
	s.log.Debug("path policy negotiated",
		"schedule", s.tracker.Schedule().String(),
		"udp_obfs", udpConfig.String(),
		"tcp_obfs", tcpConfig.String(),
		"tcp_host", tcpConfig.Host)
	return nil
}

func obfsFor(profiles []wire.PathProfile, tr wire.Transport) (wire.ObfsConfig, bool) {
	for _, profile := range profiles {
		if profile.Transport == tr {
			return profile.Obfs, true
		}
	}
	return wire.ObfsConfig{}, false
}

func (s *Session) peerSignalStale(f *wire.Frame) bool {
	return s.havePeerSignal && f.Epoch == s.peerSignalEpoch && f.Counter <= s.peerSignalCounter
}

func (s *Session) notePeerSignal(f *wire.Frame) {
	if !s.havePeerSignal || f.Epoch != s.peerSignalEpoch || f.Counter > s.peerSignalCounter {
		s.havePeerSignal = true
		s.peerSignalEpoch = f.Epoch
		s.peerSignalCounter = f.Counter
	}
}

// --- Hole Punching, Relay Discovery, Port Prediction & Path Validation ---

// candidateRelayChains returns deduplicated relay chains whose first hop currently has an active direct path.
func (s *Session) candidateRelayChains() []wire.RelayChain {
	peerID := s.peer.PubKey.ID()
	var out []wire.RelayChain
	seen := make(map[wire.RelayChain]bool)
	addChain := func(c wire.RelayChain) {
		if !c.Valid() || seen[c] {
			return
		}
		hopSess := s.node.sessions[c.First()]
		if hopSess == nil || !hopSess.hasDirectPath() {
			return
		}
		seen[c] = true
		out = append(out, c)
	}

	hasWildcard := false
	for _, p := range s.peer.Paths {
		if p.Transport != wire.TransportRelay {
			continue
		}
		if p.Wildcard {
			hasWildcard = true
			continue
		}
		addChain(p.Relay)
	}
	if !hasWildcard {
		return out
	}

	// Wildcard discovery: prioritize mutual relays advertised by peer, then any local relay-capable peer.
	var mutual, other []wire.KeyID
	for id, hopSess := range s.node.sessions {
		if id == peerID || !hopSess.hasDirectPath() || !hopSess.peerRelayCapable.Load() {
			continue
		}
		if slices.Contains(s.peerRelays, id) {
			mutual = append(mutual, id)
		} else {
			other = append(other, id)
		}
	}
	slices.SortFunc(mutual, func(a, b wire.KeyID) int { return bytes.Compare(a[:], b[:]) })
	slices.SortFunc(other, func(a, b wire.KeyID) int { return bytes.Compare(a[:], b[:]) })
	for _, id := range mutual {
		if c, ok := wire.NewRelayChain(id); ok {
			addChain(c)
		}
	}
	for _, id := range other {
		if c, ok := wire.NewRelayChain(id); ok {
			addChain(c)
		}
	}
	return out
}

func (s *Session) shouldPunchRelayNow(chain wire.RelayChain, now time.Time, force bool) bool {
	if force || len(s.remoteCandidates) == 0 || s.tracker.Schedule() == wire.ScheduleRedundant {
		return true
	}
	if !s.tracker.RelaySubordinate(chain) {
		return true
	}
	return !now.Before(s.attemptStarted.Add(relayHeadstartDur))
}

func (s *Session) fireRelayPunches(now time.Time, force bool) []wire.PathKey {
	chains := s.candidateRelayChains()
	if len(chains) == 0 {
		return nil
	}
	punch := &wire.Punch{Nonce: s.nonce}
	var sent []wire.PathKey
	for _, chain := range chains {
		if !s.shouldPunchRelayNow(chain, now, force) {
			continue
		}
		pk := wire.RelayPath(chain)
		s.sendControlPath(pk, s.sid, punch)
		sent = append(sent, pk)
	}
	return sent
}

func (s *Session) beginPunching(now time.Time) {
	s.attemptStarted = now
	s.nextProbe = time.Time{}
	s.predUsed = 0
	s.setState(StatePunching)
	s.discoverUntil = now.Add(min(s.node.cfg.Tuning.PunchTimeout, secondaryDiscoverDur))
	s.nextSecondary = now.Add(punchRetry)
	s.nextPathRecovery = now.Add(min(pathRecoveryInterval, relayUpgradeInterval))

	tcpCount := 0
	if s.node.mux.tcp != nil {
		s.node.mux.tcp.beginAttempt(s)
		tcpCount = s.node.mux.tcp.dialCandidates(s, s.remoteCandidates)
	}
	udpCount, relayCount := s.firePunches(now, s.remoteCandidates)
	args := []any{"udp", udpCount, "tcp", tcpCount}
	if relayCount > 0 {
		args = append(args, "relay", relayCount)
	}
	s.log.Info("punching", args...)
}

func (s *Session) fireUDPPunchesOnly(candidates []wire.Candidate) []wire.PathKey {
	checklist := s.tracker.BuildChecklist(s.node.mux.udpBindSpecs(), candidates, wire.TransportUDP)
	punch := &wire.Punch{Nonce: s.nonce}
	sent := make([]wire.PathKey, 0, len(checklist))
	for _, pair := range checklist {
		s.sendHandshakeRequest(pair.Path, s.sid, punch)
		sent = append(sent, pair.Path)
	}
	return sent
}

func (s *Session) firePunches(now time.Time, candidates []wire.Candidate) (udpCount, relayCount int) {
	sent := s.fireUDPPunchesOnly(candidates)
	relayed := s.fireRelayPunches(now, false)
	udpCount, relayCount = len(sent), len(relayed)
	all := append(sent, relayed...)
	s.tracker.RecordAttempts(all)
	if len(all) == 0 && !s.hasRelayRules() {
		s.nextProbe = s.attemptStarted.Add(s.node.cfg.Tuning.PunchTimeout)
		return udpCount, relayCount
	}
	if now.Sub(s.attemptStarted) < punchBurst*punchSpacing {
		s.nextProbe = now.Add(punchSpacing)
	} else {
		s.nextProbe = now.Add(punchRetry)
	}
	return udpCount, relayCount
}

func (s *Session) beginProbing(now time.Time) {
	// Final relay punch attempt before giving up when no direct candidates exist to predict from.
	if relayed := s.fireRelayPunches(now, true); len(relayed) > 0 {
		s.tracker.RecordAttempts(relayed)
	}
	predicted := p2p.PredictCandidates(s.remoteCandidates, p2p.PredictionLimit)
	if len(predicted) == 0 {
		s.fail(now, "no direct or relay path established and no candidates to predict from")
		return
	}
	s.predictions = s.tracker.NormalizeCandidates(predicted)
	s.tracker.SetKnownCandidates(nil, s.predictions)
	s.predUsed = 0
	s.nextProbe = time.Time{}
	s.setState(StateProbing)
	s.log.Info("candidates exhausted, predicting ports", "guesses", len(s.predictions))
	if s.node.mux.tcp != nil {
		s.node.mux.tcp.dialCandidates(s, s.predictions)
	}
	s.fireProbes(now)
}

func (s *Session) fireProbes(now time.Time) {
	const perTick = 16
	if s.predUsed >= len(s.predictions) {
		return
	}
	end := min(s.predUsed+perTick, len(s.predictions))
	batch := s.predictions[s.predUsed:end]
	s.predUsed = end

	if s.node.mux.tcp != nil {
		s.node.mux.tcp.dialCandidates(s, batch)
	}
	sent := s.fireUDPPunchesOnly(batch)
	relayed := s.fireRelayPunches(now, true)
	s.tracker.RecordAttempts(append(sent, relayed...))
	if s.predUsed >= len(s.predictions) {
		s.nextProbe = now.Add(2 * punchRetry)
		return
	}
	s.nextProbe = now.Add(punchSpacing)
}

func (s *Session) acceptsPath(path wire.PathKey, f *wire.Frame, body wire.Body) bool {
	if !s.tracker.Allows(path.Transport) || f.Session != s.sid {
		return false
	}
	state := s.State()
	pathReady := state == StateEstablished || state == StateRecovering
	plan := s.tracker.Plan()
	switch b := body.(type) {
	case *wire.Punch:
		return b.Nonce == s.nonce && (state == StatePunching || state == StateProbing || pathReady)
	case *wire.PunchAck:
		return b.Nonce == s.nonce && (state == StatePunching || state == StateProbing || pathReady)
	case *wire.PathPing, *wire.PathPong:
		return pathReady
	case *wire.Bye:
		return pathReady && plan.AllowsData(path)
	default:
		return false
	}
}

func (s *Session) dispatchPeerBody(
	path wire.PathKey,
	sid wire.SessionID,
	body wire.Body,
	handshake wire.Handshake,
	now time.Time,
) {
	switch m := body.(type) {
	case *wire.Punch:
		s.onPunch(path, sid, m, handshake, now)
	case *wire.PunchAck:
		s.onPunchAck(path, handshake, now)
	case *wire.PathPing:
		s.onPathPing(path, sid, m, now)
	case *wire.PathPong:
		s.onPathPong(path, m, now)
	case *wire.Bye:
		s.log.Info("peer said goodbye", "transport", path.Transport)
		s.tracker.ClearActive()
		s.logRouteChange("peer bye")
		if err := s.beginSession(now); err != nil {
			s.fail(now, err.Error())
		}
	}
}

func (s *Session) onPunch(path wire.PathKey, sid wire.SessionID, p *wire.Punch, handshake wire.Handshake, now time.Time) {
	if path.Transport == wire.TransportUDP {
		if !s.pipe.Protector().AcceptsHandshakeRequest(handshake) {
			return
		}
		s.sendHandshakeResponse(path, sid, &wire.PunchAck{Nonce: p.Nonce}, handshake)
	} else {
		s.sendControlPath(path, sid, &wire.PunchAck{Nonce: p.Nonce})
	}
	s.bindUDPEndpoint(path)
	s.applyPath(s.tracker.OnHandshake(path, now), now, "punch received")
}

func (s *Session) onPunchAck(path wire.PathKey, handshake wire.Handshake, now time.Time) {
	if path.Transport == wire.TransportUDP && !s.pipe.Protector().AcceptsHandshakeResponse(handshake) {
		return
	}
	s.bindUDPEndpoint(path)
	s.applyPath(s.tracker.OnHandshake(path, now), now, "punch acknowledged")
}

func (s *Session) onPathPing(path wire.PathKey, sid wire.SessionID, ping *wire.PathPing, now time.Time) {
	mode := p2p.ProbeCheck
	if ping.Mode == wire.PathPingNominate {
		mode = p2p.ProbeNominate
	}
	s.bindUDPEndpoint(path)
	d := s.tracker.OnPathPing(path, mode, now)
	s.sendControlPath(path, sid, &wire.PathPong{Token: ping.Token})
	why := "path check"
	if mode == p2p.ProbeNominate {
		why = "path nomination"
	}
	s.applyPath(d, now, why)
}

func (s *Session) onPathPong(path wire.PathKey, pong *wire.PathPong, now time.Time) {
	s.bindUDPEndpoint(path)
	s.applyPath(s.tracker.OnPathPong(path, pong.Token, now), now, "path validated")
}

func (s *Session) onRelayPrefixDown(prefix wire.RelayChain, finalHop bool, now time.Time) {
	d := s.tracker.MarkRelayDown(prefix, finalHop, now)
	if d.ActiveChanged || d.ActiveLost || len(d.DownPaths) > 0 {
		s.applyPath(d, now, "relay nack")
		if d.ActiveLost && !d.ActiveChanged && !d.Recovering {
			s.log.Warn("relay path failed and no standby path, re-establishing")
			if err := s.beginSession(now); err != nil {
				s.fail(now, err.Error())
			}
		}
	}
}

func (s *Session) bindUDPEndpoint(path wire.PathKey) {
	if path.Transport == wire.TransportUDP {
		gi := s.node.mux.udpGroupIndex(path)
		s.node.endpoints.Add(gi, path.Remote, s)
	}
}

func (s *Session) unbindUDPEndpoint(path wire.PathKey) {
	if path.Transport == wire.TransportUDP {
		gi := s.node.mux.udpGroupIndex(path)
		s.node.endpoints.Remove(gi, path.Remote, s)
	}
}

func (s *Session) sendHandshakeRequest(path wire.PathKey, sid wire.SessionID, body *wire.Punch) {
	out, err := s.seal(nil, sid, body)
	if err != nil {
		s.log.Error("seal punch frame", "err", err)
		return
	}
	s.node.mux.sendPathUDP(path, s.pipe.Protector().WrapHandshakeRequest(nil, out))
}

func (s *Session) sendHandshakeResponse(path wire.PathKey, sid wire.SessionID, body *wire.PunchAck, req wire.Handshake) {
	out, err := s.seal(nil, sid, body)
	if err != nil {
		s.log.Error("seal punch_ack frame", "err", err)
		return
	}
	s.node.mux.sendPathUDP(path, s.pipe.Protector().WrapHandshakeResponse(nil, out, req))
}

func (s *Session) sendPathProbe(probe p2p.Probe) {
	mode := wire.PathPingCheck
	if probe.Mode == p2p.ProbeNominate {
		mode = wire.PathPingNominate
	}
	s.sendControlPath(probe.Path, s.sid, &wire.PathPing{Token: probe.Token, Mode: mode})
}

func (s *Session) sendControlPath(path wire.PathKey, sid wire.SessionID, body wire.Body) {
	switch path.Transport {
	case wire.TransportUDP:
		out, err := s.seal(nil, sid, body)
		if err != nil {
			s.log.Error("seal control frame", "type", body.Type(), "err", err)
			return
		}
		out = s.pipe.Protector().SealControl(nil, out)
		s.node.mux.sendPathUDP(path, out)
	case wire.TransportTCP:
		if s.node.mux.tcp == nil {
			return
		}
		if err := s.node.mux.tcp.sendControl(s, path, sid, body); err != nil {
			s.log.Debug("tcp control write failed", "endpoint", path.Remote, "type", body.Type(), "err", err)
		}
	case wire.TransportRelay:
		out, err := s.seal(nil, sid, body)
		if err != nil {
			s.log.Error("seal relay control frame", "type", body.Type(), "err", err)
			return
		}
		if err := s.node.relay.SendControl(s.peer.PubKey.ID(), path.Relay, out); err != nil {
			s.log.Debug("relay control write failed", "via", path.Relay.String(), "type", body.Type(), "err", err)
		}
	}
}

func (s *Session) routeSummary(plan *p2p.Plan) (sig string, routes, tcpRoutes []string) {
	if plan == nil || plan.Empty() {
		return "", nil, nil
	}
	routes = s.node.formatPlanRoutes(plan.Active)
	if s.hasTCPForwards() {
		tcpRoutes = s.node.formatPlanRoutes(plan.TCP)
		if slices.Equal(tcpRoutes, routes) {
			tcpRoutes = nil
		}
	}
	var b strings.Builder
	b.WriteString(plan.Mode.String())
	b.WriteByte('|')
	b.WriteString(strings.Join(routes, ","))
	if len(tcpRoutes) > 0 {
		b.WriteByte('|')
		b.WriteString(strings.Join(tcpRoutes, ","))
	}
	return b.String(), routes, tcpRoutes
}

func appendRouteArgs(args []any, routes, tcpRoutes []string) []any {
	if len(tcpRoutes) > 0 {
		return append(args, "udp_routes", routes, "tcp_routes", tcpRoutes)
	}
	return append(args, "routes", routes)
}

func (s *Session) logRouteChange(why string) {
	plan := s.tracker.Plan()
	if plan == s.lastRoutePlan {
		return
	}
	s.lastRoutePlan = plan
	sig, routes, tcpRoutes := s.routeSummary(plan)
	if sig == s.lastRouteSig {
		return
	}
	prev := s.lastRouteSig
	s.lastRouteSig = sig
	if sig == "" {
		if prev != "" {
			s.log.Warn("route cleared", "why", why)
		}
		return
	}
	args := []any{"schedule", plan.Mode.String()}
	args = appendRouteArgs(args, routes, tcpRoutes)
	args = append(args, "why", why)
	s.log.Info("route changed", args...)
}

func (s *Session) applyPath(d p2p.Decision, now time.Time, why string) {
	if !d.Validated {
		return
	}
	for _, dp := range d.DownPaths {
		s.unbindUDPEndpoint(dp)
		if dp.Transport == wire.TransportTCP {
			s.pipe.OnPathDown(dp)
			if s.node.mux.tcp != nil {
				s.node.mux.tcp.dropPath(s, dp)
			}
		}
	}
	if d.ActiveLost && !d.ActiveChanged {
		if d.Recovering {
			s.setState(StateRecovering)
		} else {
			s.node.endpoints.Unbind(s)
		}
	}
	if d.ActiveChanged {
		s.setState(StateEstablished)
		if !strings.HasPrefix(s.Failure(), "rule ") {
			s.setFailure("")
		}
		s.bindUDPEndpoint(d.Current)
		nextHeartbeat := now.Add(s.node.cfg.Tuning.Keepalive)
		if s.tracker.Schedule() != wire.ScheduleFailover && nextHeartbeat.Sub(now) > 2*time.Second {
			nextHeartbeat = now.Add(2 * time.Second)
		}
		if d.BecameEstablished && d.Probe != nil && d.Probe.Mode == p2p.ProbeNominate {
			nextHeartbeat = now.Add(punchRetry)
		}
		s.tracker.ScheduleHeartbeat(nextHeartbeat)

		if d.BecameEstablished {
			plan := s.tracker.Plan()
			sig, routes, tcpRoutes := s.routeSummary(plan)
			s.lastRoutePlan = plan
			s.lastRouteSig = sig
			obfsCfg := s.pathObfs(d.Current.Transport)
			args := []any{"schedule", s.tracker.Schedule().String()}
			args = appendRouteArgs(args, routes, tcpRoutes)
			args = append(args,
				"obfuscate", obfsCfg.String(),
				"why", why,
				"after", now.Sub(s.attemptStarted).Round(time.Millisecond),
				"rules", s.pipe.RuleCount(),
			)
			if obfsCfg.Host != "" {
				args = append(args, "host", obfsCfg.Host)
			}
			s.log.Info("established", args...)
		}
	}
	s.logRouteChange(why)
	s.syncRelayAvailability(now)
	if d.Probe != nil {
		s.sendPathProbe(*d.Probe)
	}
	for _, p := range d.Probes {
		if d.Probe != nil && p == *d.Probe {
			continue
		}
		s.sendPathProbe(p)
	}
}
