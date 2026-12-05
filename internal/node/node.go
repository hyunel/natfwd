package node

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hyunel/natfwd/internal/hub"
	"github.com/hyunel/natfwd/internal/p2p"
	"github.com/hyunel/natfwd/internal/transport"
	"github.com/hyunel/natfwd/internal/tunnel"
	"github.com/hyunel/natfwd/internal/wire"
)

const (
	tickInterval   = 25 * time.Millisecond
	ctrlQueue      = 512
	tcpCtrlQueue   = 1024
	maxAutoReaders = 4
)

type Node struct {
	cfg    *Config
	key    *wire.PrivateKey
	log    *slog.Logger
	sealer *wire.Sealer

	lifeMu    sync.Mutex
	mux       *endpointMux
	hubs      *hub.Client
	relay     *relayRouter
	sessions  map[wire.KeyID]*Session
	endpoints *tunnel.EndpointTable[*Session]

	mapping          atomic.Int32
	startedAt        time.Time
	hostCandidates   []wire.Candidate
	hostCandidatesAt time.Time

	ctrl    chan ctrlMsg
	tcpCtrl chan tcpEvent
	bufPool sync.Pool

	ready     chan struct{}
	readyOnce sync.Once
	done      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

type ctrlMsg struct {
	group        int
	src          netip.AddrPort
	relayFrom    wire.KeyID
	relayChain   wire.RelayChain
	nackTarget   wire.KeyID
	nackPrefix   wire.RelayChain
	nackFinalHop bool
	buf          *[]byte
	unmasked     bool
}

func New(cfg *Config, log *slog.Logger) (*Node, error) {
	if log == nil {
		log = slog.Default()
	}
	sealer := wire.NewSealer(cfg.PrivateKey.Public())
	hubClient, err := hub.NewClient(cfg.PrivateKey, sealer, cfg.Hubs, log)
	if err != nil {
		return nil, fmt.Errorf("node: %w", err)
	}
	n := &Node{
		cfg:       cfg,
		key:       cfg.PrivateKey,
		log:       log,
		sealer:    sealer,
		hubs:      hubClient,
		sessions:  make(map[wire.KeyID]*Session, len(cfg.Peers)),
		ctrl:      make(chan ctrlMsg, ctrlQueue),
		tcpCtrl:   make(chan tcpEvent, tcpCtrlQueue),
		ready:     make(chan struct{}),
		done:      make(chan struct{}),
		endpoints: tunnel.NewEndpointTable[*Session](),
	}
	n.mux = newEndpointMux(n)
	n.relay = newRelayRouter(n)
	n.bufPool.New = func() any { b := make([]byte, tunnel.MaxWireDatagram); return &b }

	for _, p := range cfg.Peers {
		s, err := newSession(n, p)
		if err != nil {
			return nil, fmt.Errorf("node: peer %s: %w", p.Name, err)
		}
		id := p.PubKey.ID()
		if existing := n.sessions[id]; existing != nil {
			return nil, fmt.Errorf("node: peer key id collision between %s and %s", existing.peer.Name, p.Name)
		}
		n.sessions[id] = s
	}
	return n, nil
}

func (n *Node) Ready() <-chan struct{} { return n.ready }

func (n *Node) WANAddrs() []netip.AddrPort {
	n.lifeMu.Lock()
	defer n.lifeMu.Unlock()
	out := make([]netip.AddrPort, len(n.mux.udpGroups))
	for i, g := range n.mux.udpGroups {
		out[i] = g.bind.Addr
	}
	return out
}

func (n *Node) Mapping() p2p.Mapping { return p2p.Mapping(n.mapping.Load()) }

func (n *Node) readers() int {
	if r := n.cfg.Tuning.Readers; r > 0 {
		return r
	}
	if !transport.ReusePortSupported() {
		return 1
	}
	return max(1, min(len(n.sessions), runtime.GOMAXPROCS(0), maxAutoReaders))
}

func (n *Node) Run() error {
	if len(n.cfg.WANBinds) == 0 {
		return fmt.Errorf("node: no WAN bind address configured")
	}

	groups, firstRes, err := n.mux.openUDP(n.cfg.WANBinds, n.readers())
	if err != nil {
		return err
	}
	closeGroups := func() {
		for _, g := range groups {
			for _, c := range g.conns {
				c.Close()
			}
		}
	}

	n.lifeMu.Lock()
	select {
	case <-n.done:
		n.lifeMu.Unlock()
		closeGroups()
		return nil
	default:
	}

	started := false
	defer func() {
		if !started {
			closeGroups()
			if n.mux.tcp != nil {
				n.mux.tcp.close()
				n.mux.tcp = nil
			}
			for _, s := range n.sessions {
				s.close()
			}
			n.mux.setUDPGroups(nil)
			n.lifeMu.Unlock()
		}
	}()

	n.mux.setUDPGroups(groups)
	wanSpecs := n.mux.udpBindSpecs()
	if err := n.hubs.RestrictToBinds(wanSpecs); err != nil {
		return fmt.Errorf("node: %w", err)
	}
	if n.usesTransport(wire.TransportTCP) {
		tcp, err := newTCPPool(n, wanSpecs)
		if err != nil {
			return fmt.Errorf("node: %w", err)
		}
		n.mux.tcp = tcp
	}

	totalReaders := 0
	udpBinds := make([]string, len(groups))
	for i, g := range groups {
		totalReaders += len(g.conns)
		udpBinds[i] = g.bind.String()
	}
	var tcpBinds []string
	if n.mux.tcp != nil {
		tcpBinds = make([]string, len(n.mux.tcp.binds))
		for i, b := range n.mux.tcp.binds {
			tcpBinds[i] = b.String()
		}
	}
	n.log.Info("node started",
		"name", n.cfg.Name,
		"pubkey", n.key.Public().String(),
		"udp", udpBinds,
		"tcp", tcpBinds,
		"readers", totalReaders,
		"gso", firstRes.GSO,
		"gro", firstRes.GRO,
		"hubs", n.hubs.Len(),
		"peers", len(n.sessions))
	if firstRes.RcvBuf > 0 && firstRes.RcvBuf < n.cfg.Tuning.RcvBuf {
		n.log.Warn("kernel clamped socket receive buffer", "asked", n.cfg.Tuning.RcvBuf, "got", firstRes.RcvBuf)
	}
	if want := n.readers(); transport.ReusePortSupported() && len(groups[0].conns) < want {
		n.log.Warn("could not open requested receive sockets", "asked", want, "got", len(groups[0].conns))
	}

	for _, s := range n.sessions {
		if err := s.start(); err != nil {
			return fmt.Errorf("node: peer %s: %w", s.peer.Name, err)
		}
	}
	if n.mux.tcp != nil {
		n.mux.tcp.start()
	}

	n.wg.Add(totalReaders + 1)
	for gi, g := range groups {
		for _, conn := range g.conns {
			go n.mux.readUDP(gi, conn)
		}
	}
	started = true
	n.startedAt = time.Now()
	n.lifeMu.Unlock()
	n.readyOnce.Do(func() { close(n.ready) })

	defer n.wg.Done()
	return n.controlLoop()
}

func (n *Node) Close() {
	n.closeOnce.Do(func() {
		n.lifeMu.Lock()
		close(n.done)
		for _, s := range n.sessions {
			s.sendBye()
		}
		n.mux.closeAll()
		n.lifeMu.Unlock()
	})
	n.wg.Wait()
	for _, s := range n.sessions {
		s.close()
	}
}

func (n *Node) usesTransport(tr wire.Transport) bool {
	for _, session := range n.sessions {
		if session.tracker.Allows(tr) {
			return true
		}
	}
	return false
}

// udpReflectionsReady waits briefly at startup so all WAN groups register reflected addresses before signaling.
func (n *Node) udpReflectionsReady(now time.Time) bool {
	if n.hubs.Len() == 0 {
		return true
	}
	if !n.startedAt.IsZero() && now.Sub(n.startedAt) >= 400*time.Millisecond {
		return true
	}
	return n.hubs.HasAllUDPGroups(len(n.mux.udpGroups))
}

func (n *Node) enqueueCtrl(msg ctrlMsg, b []byte) {
	bufp := n.bufPool.Get().(*[]byte)
	if cap(*bufp) < len(b) {
		*bufp = make([]byte, len(b))
	}
	*bufp = (*bufp)[:len(b)]
	copy(*bufp, b)
	msg.buf = bufp

	select {
	case n.ctrl <- msg:
	default:
		n.bufPool.Put(bufp)
	}
}

func (n *Node) queueCtrl(groupIdx int, src netip.AddrPort, b []byte, unmasked bool) {
	n.enqueueCtrl(ctrlMsg{group: groupIdx, src: src, unmasked: unmasked}, b)
}

func (n *Node) queueRelayedCtrl(originID wire.KeyID, revChain wire.RelayChain, b []byte) {
	n.enqueueCtrl(ctrlMsg{relayFrom: originID, relayChain: revChain, unmasked: true}, b)
}

func (n *Node) queueRelayNack(targetID wire.KeyID, prefix wire.RelayChain, finalHop bool) {
	select {
	case n.ctrl <- ctrlMsg{nackTarget: targetID, nackPrefix: prefix, nackFinalHop: finalHop}:
	default:
	}
}

func (n *Node) controlLoop() error {
	tick := time.NewTicker(tickInterval)
	defer tick.Stop()

	for {
		select {
		case <-n.done:
			return nil
		case m := <-n.ctrl:
			now := time.Now()
			switch {
			case m.nackTarget != (wire.KeyID{}):
				n.handleRelayNack(m.nackTarget, m.nackPrefix, m.nackFinalHop, now)
			case m.relayChain.Valid():
				n.handleRelayedFrame(m.relayFrom, m.relayChain, *m.buf, now)
				n.bufPool.Put(m.buf)
			default:
				n.handleUDPControl(m.group, m.src, *m.buf, m.unmasked, now)
				n.bufPool.Put(m.buf)
			}
		case event := <-n.tcpCtrl:
			n.handleTCPEvent(event, time.Now())
		case now := <-tick.C:
			n.mux.checkPathMTU()
			wanBinds := n.mux.udpBindSpecs()
			for _, tr := range n.hubs.Tick(now, n.cfg.Tuning.Keepalive, wanBinds, n.mux.sendGroupUDP) {
				n.onReflectionChanged(tr, now)
			}
			for _, s := range n.sessions {
				s.tick(now)
			}
		}
	}
}

func (n *Node) handleUDPControl(groupIdx int, src netip.AddrPort, raw []byte, unmasked bool, now time.Time) {
	var b []byte
	var handshake wire.Handshake
	if unmasked {
		b = raw
	} else {
		b, handshake = wire.OpenHandshake(raw)
	}
	f, err := wire.Parse(b)
	if err != nil {
		if !unmasked && !handshake.Active() {
			if s, inner := n.tryUnmaskPeer(raw); s != nil {
				if pf, err := wire.Parse(inner); err == nil {
					n.handleUDPPeerFrame(groupIdx, src, pf, inner, wire.Handshake{}, now)
					return
				}
			}
			n.redeliverAsData(groupIdx, src, raw, now)
		}
		return
	}
	if n.hubs.IsHub(f.SenderID) {
		if handshake.Active() {
			return
		}
		ev, _ := n.hubs.HandleUDP(groupIdx, src, f, now)
		n.handleHubEvent(ev, now)
		return
	}
	n.handleUDPPeerFrame(groupIdx, src, f, raw, handshake, now)
}

func (n *Node) handleRelayedFrame(originID wire.KeyID, revChain wire.RelayChain, raw []byte, now time.Time) {
	s, ok := n.sessions[originID]
	if !ok {
		return
	}
	f, err := wire.Parse(raw)
	if err != nil || f.SenderID != originID || !f.Verify(&s.keys.Recv) {
		return
	}
	body, err := f.Body()
	if err != nil {
		return
	}
	switch b := body.(type) {
	case *wire.Offer:
		if s.replay.Accept(f.Epoch, f.Counter) {
			s.onOffer(f, &b.Exchange, now)
		}
		return
	case *wire.Answer:
		if s.replay.Accept(f.Epoch, f.Counter) {
			s.onAnswer(f, &b.Exchange, now)
		}
		return
	case *wire.Solicit:
		if s.replay.Accept(f.Epoch, f.Counter) {
			s.onSolicit(f, now)
		}
		return
	case *wire.Refused:
		if s.replay.Accept(f.Epoch, f.Counter) {
			s.onRefused(b.Reason)
		}
		return
	}
	path := wire.RelayPath(revChain)
	if !s.acceptsPath(path, f, body) || !s.replay.Accept(f.Epoch, f.Counter) {
		return
	}
	s.dispatchPeerBody(path, f.Session, body, wire.Handshake{}, now)
}

func (n *Node) handleRelayNack(targetID wire.KeyID, prefix wire.RelayChain, finalHop bool, now time.Time) {
	s, ok := n.sessions[targetID]
	if !ok {
		return
	}
	st := s.State()
	if st != StateEstablished && st != StateRecovering {
		return
	}
	s.onRelayPrefixDown(prefix, finalHop, now)
}

func (n *Node) tryUnmaskPeer(raw []byte) (*Session, []byte) {
	for _, s := range n.sessions {
		inner, ok := wire.UnmaskControl(&s.keys.ObfsRecv, raw)
		if !ok {
			continue
		}
		if f, err := wire.Parse(inner); err == nil && f.SenderID == s.peer.PubKey.ID() && f.Verify(&s.keys.Recv) {
			return s, inner
		}
	}
	return nil, nil
}

func (n *Node) handleHubEvent(ev hub.Event, now time.Time) {
	switch ev.Kind {
	case hub.EventReflection:
		if ev.FirstReach {
			n.log.Info("hub reachable", "transport", wire.TransportUDP,
				"hub", ev.HubPubKey.Short(), "via", ev.Via, "observed", ev.Observed)
		}
		if ev.Changed {
			n.onReflectionChanged(wire.TransportUDP, now)
		}
	case hub.EventUnregistered:
		if s, ok := n.sessions[ev.Peer]; ok {
			s.onPeerAbsent(ev.HubID, ev.Session)
		}
	case hub.EventRelay:
		n.onHubRelay(ev.Peer, ev.Inner, now)
	}
}

func (n *Node) onHubRelay(peerID wire.KeyID, inner []byte, now time.Time) {
	s, ok := n.sessions[peerID]
	if !ok {
		return
	}
	inf, err := wire.Parse(inner)
	if err != nil || !inf.Authentic(s.keys, &s.replay) {
		return
	}
	body, err := inf.Body()
	if err != nil {
		return
	}
	switch b := body.(type) {
	case *wire.Offer:
		s.onOffer(inf, &b.Exchange, now)
	case *wire.Answer:
		s.onAnswer(inf, &b.Exchange, now)
	case *wire.Solicit:
		s.onSolicit(inf, now)
	case *wire.Refused:
		s.onRefused(b.Reason)
	}
}

func withObservedCandidate(e *wire.Exchange, src netip.AddrPort) *wire.Exchange {
	src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
	if !src.IsValid() || src.Port() == 0 {
		return e
	}
	cp := *e
	cp.Candidates = make([]wire.Candidate, len(e.Candidates), len(e.Candidates)+1)
	copy(cp.Candidates, e.Candidates)
	cp.Candidates = append(cp.Candidates, wire.Candidate{
		Transport: wire.TransportUDP,
		Origin:    wire.OriginReflected,
		Endpoint:  src,
	})
	return &cp
}

func (n *Node) handleUDPPeerFrame(
	groupIdx int,
	src netip.AddrPort,
	f *wire.Frame,
	raw []byte,
	handshake wire.Handshake,
	now time.Time,
) {
	s, ok := n.sessions[f.SenderID]
	if !ok || !f.Verify(&s.keys.Recv) {
		n.redeliverAsData(groupIdx, src, raw, now)
		return
	}
	body, err := f.Body()
	if err != nil {
		return
	}
	if handshake.Active() {
		_, punch := body.(*wire.Punch)
		_, ack := body.(*wire.PunchAck)
		if (handshake.IsRequest() && !punch) || (handshake.IsResponse() && !ack) {
			return
		}
	} else {
		switch b := body.(type) {
		case *wire.Offer:
			if s.replay.Accept(f.Epoch, f.Counter) {
				s.noteDirectSignalSrc(src)
				s.onOffer(f, withObservedCandidate(&b.Exchange, src), now)
			}
			return
		case *wire.Answer:
			if s.replay.Accept(f.Epoch, f.Counter) {
				s.noteDirectSignalSrc(src)
				s.onAnswer(f, withObservedCandidate(&b.Exchange, src), now)
			}
			return
		case *wire.Solicit:
			if s.replay.Accept(f.Epoch, f.Counter) {
				s.noteDirectSignalSrc(src)
				s.onSolicit(f, now)
			}
			return
		case *wire.Refused:
			if s.replay.Accept(f.Epoch, f.Counter) {
				s.onRefused(b.Reason)
			}
			return
		}
	}
	path := n.mux.udpPath(groupIdx, src)
	if !s.acceptsPath(path, f, body) || !s.replay.Accept(f.Epoch, f.Counter) {
		return
	}
	s.dispatchPeerBody(path, f.Session, body, handshake, now)
}

func (n *Node) redeliverAsData(groupIdx int, src netip.AddrPort, b []byte, now time.Time) {
	if s := n.endpoints.Lookup(groupIdx, src); s != nil && !s.pipe.Protector().Enabled() {
		path := n.mux.udpPath(groupIdx, src)
		if s.tracker.Plan().AllowsData(path) {
			s.pipe.DeliverOne(path, b, now)
		}
	}
}

func (n *Node) onReflectionChanged(tr wire.Transport, now time.Time) {
	if tr == wire.TransportUDP {
		obs := n.hubs.Observations(now, 3*n.cfg.Tuning.Keepalive)
		a := p2p.ClassifyMapping(obs)
		prev := p2p.Mapping(n.mapping.Swap(int32(a.Value)))
		if prev != a.Value {
			n.log.Info("nat mapping classified", "behaviour", a.Value.String(),
				"confidence", p2p.Percent(a.Probability), "vantage_points", len(obs))
		}
	}
	for _, s := range n.sessions {
		switch s.State() {
		case StateSignaling:
			s.signalNow()
		case StatePunching, StateProbing, StateEstablished, StateRecovering:
			s.onLocalCandidatesChanged(now)
		}
	}
}

func (n *Node) selfCandidates(now time.Time) []wire.Candidate {
	if n.hostCandidates == nil || now.Sub(n.hostCandidatesAt) >= 30*time.Second {
		var hosts []wire.Candidate
		for _, g := range n.mux.udpGroups {
			if !g.bind.Addr.Addr().IsUnspecified() {
				hosts = append(hosts,
					wire.Candidate{Transport: wire.TransportUDP, Endpoint: g.bind.Addr, Origin: wire.OriginHost},
					wire.Candidate{Transport: wire.TransportTCP, Endpoint: g.bind.Addr, Origin: wire.OriginHost},
				)
			} else {
				for _, c := range p2p.LocalCandidates(g.bind.Addr.Port(), g.bind.Iface) {
					if g.bind.Reaches(c.Endpoint.Addr()) {
						hosts = append(hosts, c)
					}
				}
			}
		}
		n.hostCandidates = hosts
		n.hostCandidatesAt = now
	}
	reflected := n.hubs.ReflectedCandidates(n.mux.sharesTCPPort)
	cands := make([]wire.Candidate, 0, len(n.hostCandidates)+len(reflected))
	cands = append(cands, n.hostCandidates...)
	cands = append(cands, reflected...)
	return n.reachable(cands)
}

func (n *Node) reachable(cands []wire.Candidate) []wire.Candidate {
	out := cands[:0]
	for _, c := range cands {
		if !c.Transport.IsDirect() {
			continue
		}
		for _, g := range n.mux.udpGroups {
			if g.bind.Reaches(c.Endpoint.Addr()) {
				out = append(out, c)
				break
			}
		}
	}
	return out
}

func (n *Node) advertisedRelaysFor(excludePeer wire.KeyID) []wire.KeyID {
	var ids []wire.KeyID
	for id, s := range n.sessions {
		if id == excludePeer {
			continue
		}
		if s.hasDirectPath() && s.peerRelayCapable.Load() {
			ids = append(ids, id)
		}
	}
	slices.SortFunc(ids, func(a, b wire.KeyID) int { return bytes.Compare(a[:], b[:]) })
	return ids
}

func (n *Node) onUnderlayRelayUp(hopID wire.KeyID, now time.Time) {
	for id, s := range n.sessions {
		if id == hopID || !s.usesRelayHop(hopID) {
			continue
		}
		switch s.State() {
		case StateFailed:
			if err := s.beginSession(now); err == nil {
				s.signalNow()
			}
		case StateSignaling:
			s.signalNow()
		case StatePunching, StateProbing, StateEstablished, StateRecovering:
			relayed := s.fireRelayPunches(now, true)
			s.tracker.RecordAttempts(relayed)
		}
	}
}

func (n *Node) onUnderlayRelayDown(hopID wire.KeyID, now time.Time) {
	for id, s := range n.sessions {
		if id == hopID {
			continue
		}
		d := s.tracker.MarkRelayHopDown(hopID, now)
		if d.ActiveChanged || d.ActiveLost || len(d.DownPaths) > 0 {
			s.applyPath(d, now, "relay hop down")
			if d.ActiveLost && !d.ActiveChanged && !d.Recovering {
				s.log.Warn("relay hop lost and no standby path, re-establishing")
				if err := s.beginSession(now); err != nil {
					s.fail(now, err.Error())
				}
			}
		}
	}
}

func (n *Node) sendViaHubs(s *Session, body wire.Body) {
	chains := s.candidateRelayChains()
	if n.hubs.Len() > 0 || len(chains) > 0 {
		inner, err := s.seal(nil, s.sid, body)
		if err != nil {
			n.log.Error("seal inner frame", "type", body.Type(), "err", err)
			return
		}
		if n.hubs.Len() > 0 {
			n.hubs.SendRelay(s.peer.PubKey.ID(), s.sid, inner, n.mux.udpBindSpecs(), n.mux.sendGroupUDP)
		}
		for i := range min(len(chains), 2) {
			_ = n.relay.SendControl(s.peer.PubKey.ID(), chains[i], inner)
		}
	}
	if targets := s.directSignalTargets(); len(targets) > 0 {
		// Seal with an independent counter so faster Hub/Relay arrival never causes replay drop of direct NAT reflection.
		directInner, err := s.seal(nil, s.sid, body)
		if err != nil {
			n.log.Error("seal direct signal frame", "type", body.Type(), "err", err)
			return
		}
		pkt := s.pipe.Protector().SealControl(nil, directInner)
		for _, dst := range targets {
			sent := false
			for gi, g := range n.mux.udpGroups {
				if g.bind.Reaches(dst.Addr()) && s.tracker.AllowsPath(n.mux.udpPath(gi, dst)) {
					n.mux.sendGroupUDP(gi, dst, pkt)
					sent = true
				}
			}
			if !sent {
				for gi, g := range n.mux.udpGroups {
					if g.bind.Reaches(dst.Addr()) {
						n.mux.sendGroupUDP(gi, dst, pkt)
						break
					}
				}
			}
		}
	}
}
