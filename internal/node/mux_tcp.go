package node

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hyunel/natfwd/internal/p2p"
	"github.com/hyunel/natfwd/internal/transport"
	"github.com/hyunel/natfwd/internal/tunnel"
	"github.com/hyunel/natfwd/internal/wire"
)

const (
	maxTCPPathsPerSession       = 4
	maxTCPDialTargetsPerAttempt = 64
	maxTCPPendingConnections    = 128
)

type tcpEvent struct {
	peer              *tcpPeerConn
	raw               []byte
	closed            bool
	reflectionChanged bool
	result            chan tcpFrameResult
}

type tcpFrameResult uint8

const (
	tcpFrameReject tcpFrameResult = iota
	tcpFrameControl
	tcpFrameData
)

type tcpPeerConn struct {
	conn     transport.Conn
	data     transport.Writer
	dataMu   sync.Mutex
	path     wire.PathKey
	outbound bool
	expected *Session
	sid      wire.SessionID

	session   atomic.Pointer[Session]
	ctrlQ     chan []byte
	ctrlDone  chan struct{}
	ctrlClose sync.Once
}

func (p *tcpPeerConn) stopControl() {
	if p.ctrlDone != nil {
		p.ctrlClose.Do(func() { close(p.ctrlDone) })
	}
}

func (p *tcpPeerConn) writeControlLoop() {
	for {
		select {
		case frame := <-p.ctrlQ:
			if err := p.conn.WriteTo(frame, p.path.Remote); err != nil {
				p.conn.Close()
				return
			}
		case <-p.ctrlDone:
			return
		}
	}
}

type tcpAttempt struct {
	ctx         context.Context
	cancel      context.CancelFunc
	seen        map[wire.PathKey]bool
	sid         wire.SessionID
	nonce       uint64
	obfs        wire.ObfsConfig
	activeDials atomic.Int32
}

type boundTCPListener struct {
	transport.Listener
	iface string
}

// tcpPool manages peer TCP listeners, simultaneous-open hole punching, and framed peer connections.
type tcpPool struct {
	node  *Node
	bind  transport.BindSpec
	binds []transport.BindSpec
	opt   transport.Options

	ctx       context.Context
	cancel    context.CancelFunc
	listeners []boundTCPListener
	wg        sync.WaitGroup
	all       sync.Map
	peers     sync.Map

	mu       sync.RWMutex
	attempts map[*Session]*tcpAttempt
	conns    map[*Session]map[wire.PathKey]*tcpPeerConn

	dialSlots    chan struct{}
	pendingSlots chan struct{}
}

func newTCPPool(node *Node, binds []transport.BindSpec) (*tcpPool, error) {
	opt := transport.Options{
		RcvBuf:       node.cfg.Tuning.RcvBuf,
		SndBuf:       node.cfg.Tuning.SndBuf,
		Batch:        node.cfg.Tuning.Batch,
		MaxDatagram:  tunnel.MaxWireDatagram,
		StreamServer: wire.TCPServerWithKey(node.key.Public()),
	}
	var listeners []boundTCPListener
	resolved := make([]transport.BindSpec, 0, len(binds))
	for _, b := range binds {
		bOpt := opt
		bOpt.Interface = b.Iface
		bOpt.V6Only = b.Family == 6
		ls, _, err := transport.ListenTCP(b.Addr, bOpt)
		if err != nil {
			for _, l := range listeners {
				l.Close()
			}
			return nil, err
		}
		for _, l := range ls {
			listeners = append(listeners, boundTCPListener{Listener: l, iface: b.Iface})
		}
		resolved = append(resolved, transport.BindSpec{
			Addr:   netip.AddrPortFrom(b.Addr.Addr(), ls[0].LocalAddr().Port()),
			Iface:  b.Iface,
			Family: b.Family,
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &tcpPool{
		node:         node,
		bind:         resolved[0],
		binds:        resolved,
		opt:          opt,
		ctx:          ctx,
		cancel:       cancel,
		listeners:    listeners,
		attempts:     make(map[*Session]*tcpAttempt),
		conns:        make(map[*Session]map[wire.PathKey]*tcpPeerConn),
		dialSlots:    make(chan struct{}, maxTCPDialTargetsPerAttempt),
		pendingSlots: make(chan struct{}, maxTCPPendingConnections),
	}, nil
}

func (t *tcpPool) start() {
	for _, listener := range t.listeners {
		t.wg.Go(func() { t.acceptLoop(listener) })
	}
	t.node.hubs.StartTCPReflectors(t.ctx, t.binds, t.opt, t.node.cfg.Tuning.Keepalive, t.notifyReflectionChange)
}

func (t *tcpPool) close() {
	t.cancel()
	for _, listener := range t.listeners {
		listener.Close()
	}
	t.all.Range(func(key, _ any) bool {
		key.(transport.Conn).Close()
		return true
	})
	t.mu.Lock()
	for _, attempt := range t.attempts {
		attempt.cancel()
	}
	clear(t.attempts)
	t.mu.Unlock()
	t.node.hubs.CloseTCPReflectors()
	t.wg.Wait()
}

func (t *tcpPool) notifyReflectionChange() {
	select {
	case t.node.tcpCtrl <- tcpEvent{reflectionChanged: true}:
	case <-t.ctx.Done():
	}
}

func (t *tcpPool) acceptLoop(listener boundTCPListener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				t.node.log.Debug("tcp accept failed", "addr", listener.LocalAddr(), "err", err)
			}
			return
		}
		select {
		case t.pendingSlots <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		t.all.Store(conn, struct{}{})
		t.wg.Go(func() {
			defer t.all.Delete(conn)
			peer := t.newPeerConn(conn, false, nil, listener.iface)
			t.peers.Store(peer, struct{}{})
			defer t.peers.Delete(peer)
			t.servePeer(peer)
		})
	}
}

func (t *tcpPool) newPeerConn(conn transport.Conn, outbound bool, expected *Session, iface string) *tcpPeerConn {
	return &tcpPeerConn{
		conn: conn,
		data: conn.NewWriter(),
		path: wire.PathKey{
			Transport: wire.TransportTCP,
			Local:     conn.LocalAddr(),
			Remote:    conn.RemoteAddr(),
			Iface:     iface,
		}.Normalize(),
		outbound: outbound,
		expected: expected,
	}
}

func (t *tcpPool) beginAttempt(session *Session) {
	t.reset(session)
	t.mu.Lock()
	t.startAttemptLocked(session)
	t.mu.Unlock()
}

func (t *tcpPool) startAttemptLocked(session *Session) *tcpAttempt {
	if prev := t.attempts[session]; prev != nil {
		prev.cancel()
	}
	ctx, cancel := context.WithCancel(t.ctx)
	att := &tcpAttempt{
		ctx:    ctx,
		cancel: cancel,
		seen:   make(map[wire.PathKey]bool),
		sid:    session.sid,
		nonce:  session.nonce,
		obfs:   session.tcpObfs(),
	}
	t.attempts[session] = att
	return att
}

// upgradeCandidates initiates or extends background TCP dialing for missing TCP paths without disturbing established ones.
func (t *tcpPool) upgradeCandidates(session *Session, candidates []wire.Candidate) int {
	inFlightHandshake := false
	t.peers.Range(func(key, _ any) bool {
		peer := key.(*tcpPeerConn)
		if peer.session.Load() == nil && peer.expected == session {
			inFlightHandshake = true
			return false
		}
		return true
	})

	t.mu.Lock()
	att := t.attempts[session]
	if (att == nil || att.ctx.Err() != nil || att.activeDials.Load() == 0) && !inFlightHandshake {
		att = t.startAttemptLocked(session)
	}
	t.mu.Unlock()
	return t.dialCandidates(session, candidates)
}

func (t *tcpPool) dialCandidates(session *Session, candidates []wire.Candidate) int {
	checklist := session.tracker.BuildChecklist(t.binds, candidates, wire.TransportTCP)
	t.mu.Lock()
	attempt := t.attempts[session]
	if attempt == nil {
		t.mu.Unlock()
		return 0
	}
	var pairs []p2p.CandidatePair
	var paths []wire.PathKey
	existing := t.conns[session]
	for _, pair := range checklist {
		if len(attempt.seen) >= maxTCPDialTargetsPerAttempt {
			break
		}
		norm := pair.Path.Normalize()
		spec := t.findBindSpec(norm)
		if t.hasUsableConnLocked(session, existing, spec, norm.Remote) {
			continue
		}
		if attempt.seen[pair.Path] {
			continue
		}
		attempt.seen[pair.Path] = true
		pairs = append(pairs, pair)
		paths = append(paths, pair.Path)
	}
	t.mu.Unlock()

	for _, pair := range pairs {
		spec := t.findBindSpec(pair.Path)
		remote := pair.Path.Remote
		predicted := pair.Origin == wire.OriginPredicted
		attempt.activeDials.Add(1)
		t.wg.Go(func() {
			defer attempt.activeDials.Add(-1)
			t.dialCandidate(session, attempt, spec, remote, predicted)
		})
	}
	session.tracker.RecordAttempts(paths)
	return len(paths)
}

func (t *tcpPool) findBindSpec(path wire.PathKey) transport.BindSpec {
	for _, b := range t.binds {
		if b.Iface == path.Iface && b.Addr == path.Local && b.Reaches(path.Remote.Addr()) {
			return b
		}
	}
	for _, b := range t.binds {
		if b.MatchesSocket(path.Local, path.Remote, path.Iface) {
			return b
		}
	}
	return transport.BindSpec{Addr: path.Local, Iface: path.Iface}
}

func (t *tcpPool) hasUsableConnLocked(
	session *Session,
	existing map[wire.PathKey]*tcpPeerConn,
	spec transport.BindSpec,
	remote netip.AddrPort,
) bool {
	for pk, conn := range existing {
		if conn != nil && pk.Remote == remote && spec.MatchesSocket(pk.Local, pk.Remote, pk.Iface) && session.tracker.IsPathUsable(pk) {
			return true
		}
	}
	return false
}

func (t *tcpPool) dialCandidate(session *Session, attempt *tcpAttempt, local transport.BindSpec, remote netip.AddrPort, predicted bool) {
	deadline := boundedDouble(t.node.cfg.Tuning.PunchTimeout, 6*time.Second, 30*time.Second)
	if predicted {
		deadline = min(deadline, 1500*time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(attempt.ctx, deadline)
	defer cancel()

	backoff := 75 * time.Millisecond
	for {
		select {
		case t.dialSlots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		opt := t.opt
		opt.Interface = local.Iface
		opt.V6Only = local.Family == 6
		opt.StreamClient = wire.TCPClient(attempt.obfs, session.node.key.Public(), session.peer.PubKey)
		conn, err := transport.DialTCP(ctx, local.Addr, remote, opt)
		<-t.dialSlots

		if err == nil {
			t.handleDialedConn(ctx, session, attempt, local.Iface, remote, conn)
			return
		}
		if predicted || ctx.Err() != nil {
			return
		}

		timer := time.NewTimer(backoff)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return
		}
		backoff = min(350*time.Millisecond, 2*backoff)
	}
}

func (t *tcpPool) handleDialedConn(
	ctx context.Context,
	session *Session,
	attempt *tcpAttempt,
	iface string,
	remote netip.AddrPort,
	conn transport.Conn,
) {
	if ctx.Err() != nil {
		conn.Close()
		return
	}
	t.all.Store(conn, struct{}{})
	defer t.all.Delete(conn)

	peer := t.newPeerConn(conn, true, session, iface)
	if !peer.path.Valid() {
		conn.Close()
		return
	}
	select {
	case t.pendingSlots <- struct{}{}:
	default:
		conn.Close()
		return
	}
	handedOff := false
	defer func() {
		if !handedOff {
			<-t.pendingSlots
			conn.Close()
		}
	}()

	t.peers.Store(peer, struct{}{})
	defer t.peers.Delete(peer)

	frame, err := session.seal(nil, attempt.sid, &wire.Punch{Nonce: attempt.nonce})
	if err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(boundedDouble(t.node.cfg.Tuning.PunchTimeout, 5*time.Second, 30*time.Second)))
	if err := conn.WriteTo(frame, remote); err != nil {
		return
	}
	handedOff = true
	t.servePeer(peer)
}

func (t *tcpPool) servePeer(peer *tcpPeerConn) {
	pending := true
	releasePending := func() {
		if pending {
			<-t.pendingSlots
			pending = false
		}
	}
	defer func() {
		releasePending()
		peer.conn.Close()
		t.removePeer(peer)
	}()
	if !peer.path.Valid() {
		return
	}
	_ = peer.conn.SetReadDeadline(time.Now().Add(
		boundedDouble(t.node.cfg.Tuning.PunchTimeout, 5*time.Second, 30*time.Second),
	))
	packets := make([]transport.Packet, max(1, t.node.cfg.Tuning.Batch))
	var stages tunnel.StageSet
	first := true

	for {
		n, err := peer.conn.ReadBatch(packets)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				t.node.log.Debug("tcp path read failed", "endpoint", peer.path.Remote, "err", err)
			}
			return
		}
		if n == 0 {
			continue
		}
		now := time.Now()
		rxData := 0
		session := peer.session.Load()
		allowsData := session != nil && peer.sid == session.sid && session.tracker.Allows(wire.TransportTCP)

		for i := range n {
			payload := packets[i].Payload
			if first {
				if !wire.Looks(payload) {
					return
				}
				raw := append([]byte(nil), payload...)
				result := make(chan tcpFrameResult, 1)
				select {
				case t.node.tcpCtrl <- tcpEvent{peer: peer, raw: raw, result: result}:
				case <-t.ctx.Done():
					return
				}
				var res tcpFrameResult
				select {
				case res = <-result:
				case <-t.ctx.Done():
					return
				}
				if res != tcpFrameControl {
					return
				}
				first = false
				releasePending()
				_ = peer.conn.SetReadDeadline(time.Time{})
				session = peer.session.Load()
				allowsData = session != nil && peer.sid == session.sid && session.tracker.Allows(wire.TransportTCP)
				continue
			}

			if wire.Looks(payload) {
				raw := append([]byte(nil), payload...)
				select {
				case t.node.tcpCtrl <- tcpEvent{peer: peer, raw: raw}:
				case <-t.ctx.Done():
					return
				default:
				}
				continue
			}

			if session == nil || !allowsData {
				continue
			}
			if session.pipe.RoutePacket(peer.path, payload, &stages, now) {
				rxData++
			}
		}

		if rxData > 0 && session != nil {
			session.tracker.NoteDataReceived(peer.path, uint64(rxData), now)
		}
		stages.Deliver(now)
	}
}

func (t *tcpPool) registerPeer(peer *tcpPeerConn, session *Session) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	paths := t.conns[session]
	if paths == nil {
		paths = make(map[wire.PathKey]*tcpPeerConn)
		t.conns[session] = paths
	}
	if existing := paths[peer.path]; existing != nil && existing != peer {
		preferNew := (session.isOfferer() && peer.outbound) || (!session.isOfferer() && !peer.outbound)
		preferOld := (session.isOfferer() && existing.outbound) || (!session.isOfferer() && !existing.outbound)
		if preferOld || !preferNew {
			return false
		}
		paths[peer.path] = peer
		existing.stopControl()
		existing.conn.Close()
	} else {
		if len(paths) >= maxTCPPathsPerSession {
			return false
		}
		paths[peer.path] = peer
	}
	peer.sid = session.sid
	peer.ctrlQ = make(chan []byte, 32)
	peer.ctrlDone = make(chan struct{})
	peer.session.Store(session)
	t.wg.Go(peer.writeControlLoop)
	if len(paths) >= maxTCPPathsPerSession {
		if attempt := t.attempts[session]; attempt != nil {
			attempt.cancel()
			delete(t.attempts, session)
		}
	}
	return true
}

func (t *tcpPool) removePeer(peer *tcpPeerConn) {
	peer.stopControl()
	session := peer.session.Load()
	if session == nil {
		return
	}
	t.mu.Lock()
	current := t.conns[session]
	removed := current != nil && current[peer.path] == peer
	if removed {
		delete(current, peer.path)
		if len(current) == 0 {
			delete(t.conns, session)
		}
	}
	t.mu.Unlock()
	if removed {
		select {
		case t.node.tcpCtrl <- tcpEvent{peer: peer, closed: true}:
		case <-t.ctx.Done():
		}
	}
}

func (t *tcpPool) replaced(peer *tcpPeerConn, session *Session) bool {
	t.mu.RLock()
	current := t.conns[session][peer.path]
	t.mu.RUnlock()
	return current != nil && current != peer
}

func (t *tcpPool) dropPath(session *Session, path wire.PathKey) {
	t.mu.RLock()
	peer := t.conns[session][path]
	t.mu.RUnlock()
	if peer != nil {
		peer.conn.Close()
	}
}

func (t *tcpPool) reset(session *Session) {
	t.mu.Lock()
	if attempt := t.attempts[session]; attempt != nil {
		attempt.cancel()
		delete(t.attempts, session)
	}
	delete(t.conns, session)
	t.mu.Unlock()

	t.peers.Range(func(key, _ any) bool {
		peer := key.(*tcpPeerConn)
		if peer.expected == session || peer.session.Load() == session {
			peer.conn.Close()
		}
		return true
	})
}

func (t *tcpPool) sendControl(session *Session, path wire.PathKey, sid wire.SessionID, body wire.Body) error {
	frame, err := session.seal(nil, sid, body)
	if err != nil {
		return err
	}
	t.mu.RLock()
	peer := t.conns[session][path]
	t.mu.RUnlock()
	if peer == nil || peer.ctrlQ == nil {
		return net.ErrClosed
	}
	select {
	case peer.ctrlQ <- frame:
		return nil
	case <-peer.ctrlDone:
		return net.ErrClosed
	default:
		return nil
	}
}

func (t *tcpPool) writeData(session *Session, path wire.PathKey, payloads [][]byte) error {
	t.mu.RLock()
	peer := t.conns[session][path]
	t.mu.RUnlock()
	if peer == nil {
		return net.ErrClosed
	}
	peer.dataMu.Lock()
	err := peer.data.WriteBatch(payloads, path.Remote)
	peer.dataMu.Unlock()
	if err != nil {
		peer.conn.Close()
		return err
	}
	return nil
}

func (n *Node) handleTCPEvent(event tcpEvent, now time.Time) {
	if event.reflectionChanged {
		n.onReflectionChanged(wire.TransportTCP, now)
		return
	}
	if event.closed {
		session := event.peer.session.Load()
		if session == nil || event.peer.sid != session.sid || n.mux.tcp.replaced(event.peer, session) {
			return
		}
		session.pipe.OnPathDown(event.peer.path)
		decision := session.tracker.OnPathDown(event.peer.path, now)
		if decision.ActiveChanged {
			session.applyPath(decision, now, "hitless failover after tcp close")
			return
		}
		if !decision.ActiveLost {
			session.logRouteChange("tcp path closed")
			return
		}
		session.log.Warn("active tcp path closed", "endpoint", event.peer.path.Remote)
		session.applyPath(decision, now, "recovering after tcp close")
		if decision.Recovering {
			return
		}
		if err := session.beginSession(now); err != nil {
			session.fail(now, err.Error())
		}
		return
	}
	res := n.handleTCPPeerFrame(event.peer, event.raw, now)
	if event.result != nil {
		event.result <- res
		return
	}
	if res == tcpFrameReject {
		event.peer.conn.Close()
	} else if res == tcpFrameData {
		if s := event.peer.session.Load(); s != nil && event.peer.sid == s.sid && s.tracker.Allows(wire.TransportTCP) {
			s.pipe.DeliverOne(event.peer.path, event.raw, now)
		}
	}
}

func (n *Node) handleTCPPeerFrame(peer *tcpPeerConn, raw []byte, now time.Time) tcpFrameResult {
	authed := peer.session.Load() != nil
	failResult := tcpFrameReject
	if authed {
		failResult = tcpFrameData
	}
	if !wire.Looks(raw) {
		return failResult
	}
	f, err := wire.Parse(raw)
	if err != nil {
		return failResult
	}
	session := peer.session.Load()
	if session == nil {
		session = n.sessions[f.SenderID]
		if session == nil || (peer.expected != nil && peer.expected != session) {
			return tcpFrameReject
		}
	} else if f.SenderID != session.peer.PubKey.ID() {
		return failResult
	}
	if !f.Verify(&session.keys.Recv) {
		return failResult
	}
	body, err := f.Body()
	if err != nil {
		return tcpFrameReject
	}
	if !authed {
		switch body.(type) {
		case *wire.Punch, *wire.PunchAck:
		default:
			return tcpFrameReject
		}
		if !wire.MatchesStream(peer.conn.NetConn(), session.tcpObfs()) {
			return tcpFrameReject
		}
	}
	if !session.acceptsPath(peer.path, f, body) || !session.replay.Accept(f.Epoch, f.Counter) {
		return tcpFrameReject
	}
	if !authed && !n.mux.tcp.registerPeer(peer, session) {
		return tcpFrameReject
	}
	session.dispatchPeerBody(peer.path, f.Session, body, wire.Handshake{}, now)
	return tcpFrameControl
}

func boundedDouble(value, floor, ceiling time.Duration) time.Duration {
	if value >= ceiling/2 {
		return ceiling
	}
	return min(ceiling, max(floor, 2*value))
}
