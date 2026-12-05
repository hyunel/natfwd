package hub

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hyunel/natfwd/internal/p2p"
	"github.com/hyunel/natfwd/internal/transport"
	"github.com/hyunel/natfwd/internal/wire"
)

type Target struct {
	Addrs  []netip.AddrPort
	PubKey wire.PublicKey
}

type EventKind uint8

const (
	EventNone EventKind = iota
	EventReflection
	EventUnregistered
	EventRelay
)

type Event struct {
	Kind       EventKind
	HubPubKey  wire.PublicKey
	HubID      wire.KeyID
	Via        netip.AddrPort
	Observed   netip.AddrPort
	FirstReach bool
	Changed    bool
	Peer       wire.KeyID
	Session    wire.SessionID
	Inner      []byte
}

type reflection struct {
	endpoint netip.AddrPort
	at       time.Time
}

type reflectionKey struct {
	transport wire.Transport
	group     int
	via       netip.AddrPort
}

type hubLink struct {
	pub     wire.PublicKey
	id      wire.KeyID
	udpKeys *wire.Keys
	tcpKeys *wire.Keys
	addrs   []netip.AddrPort

	replay     wire.Replay
	udpCounter atomic.Uint64
	tcpCounter atomic.Uint64

	mu            sync.RWMutex
	reflections   map[reflectionKey]reflection
	tcpRegistered bool

	udpRegistered bool
	lastReply     time.Time
	nextSend      time.Time
}

func (h *hubLink) nextUDPCounter() uint64 { return h.udpCounter.Add(1) }
func (h *hubLink) nextTCPCounter() uint64 { return h.tcpCounter.Add(1) }

func (h *hubLink) handles(addr netip.AddrPort) bool {
	return slices.Contains(h.addrs, addr)
}

func (h *hubLink) recordReflection(
	tr wire.Transport,
	group int,
	via, observed netip.AddrPort,
	now time.Time,
) (ok, firstReach, changed bool) {
	if (tr != wire.TransportUDP && tr != wire.TransportTCP) ||
		!h.handles(via) || !observed.IsValid() || observed.Port() == 0 {
		return false, false, false
	}
	if tr == wire.TransportUDP {
		firstReach = !h.udpRegistered
		h.udpRegistered = true
		h.lastReply = now
	}
	key := reflectionKey{transport: tr, group: group, via: via}
	h.mu.Lock()
	if tr == wire.TransportTCP {
		firstReach = !h.tcpRegistered
		h.tcpRegistered = true
	}
	prev, seen := h.reflections[key]
	h.reflections[key] = reflection{endpoint: observed, at: now}
	h.mu.Unlock()
	return true, firstReach, !seen || prev.endpoint != observed
}

func (h *hubLink) dropReflection(tr wire.Transport, group int, via netip.AddrPort) bool {
	key := reflectionKey{transport: tr, group: group, via: via}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.reflections[key]; !ok {
		return false
	}
	delete(h.reflections, key)
	return true
}

func (h *hubLink) expireReflections(now time.Time, keepalive time.Duration) []wire.Transport {
	cutoff := now.Add(-3 * keepalive)
	h.mu.Lock()
	defer h.mu.Unlock()
	var changed []wire.Transport
	for key, reflected := range h.reflections {
		if reflected.at.Before(cutoff) {
			delete(h.reflections, key)
			if !slices.Contains(changed, key.transport) {
				changed = append(changed, key.transport)
			}
		}
	}
	slices.Sort(changed)
	return changed
}

func (h *hubLink) hasGroupUDP(group int) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for key := range h.reflections {
		if key.transport == wire.TransportUDP && key.group == group {
			return true
		}
	}
	return false
}

// Client manages a node's UDP registration/keepalive/relay links and TCP address
// reflectors against all configured hubs.
type Client struct {
	key    *wire.PrivateKey
	sealer *wire.Sealer
	log    *slog.Logger

	links []*hubLink
	byID  map[wire.KeyID]*hubLink

	tcpWG    sync.WaitGroup
	tcpConns sync.Map
}

func NewClient(key *wire.PrivateKey, sealer *wire.Sealer, targets []Target, log *slog.Logger) (*Client, error) {
	if log == nil {
		log = slog.Default()
	}
	c := &Client{
		key:    key,
		sealer: sealer,
		log:    log,
		links:  make([]*hubLink, 0, len(targets)),
		byID:   make(map[wire.KeyID]*hubLink, len(targets)),
	}
	for _, t := range targets {
		udpKeys, err := wire.Derive(key, t.PubKey, wire.PurposeHubUDP)
		if err != nil {
			return nil, fmt.Errorf("hub %s: %w", t.PubKey.Short(), err)
		}
		tcpKeys, err := wire.Derive(key, t.PubKey, wire.PurposeHubTCP)
		if err != nil {
			return nil, fmt.Errorf("hub %s: %w", t.PubKey.Short(), err)
		}
		l := &hubLink{
			pub:         t.PubKey,
			id:          t.PubKey.ID(),
			udpKeys:     udpKeys,
			tcpKeys:     tcpKeys,
			addrs:       slices.Clone(t.Addrs),
			reflections: make(map[reflectionKey]reflection, 2*len(t.Addrs)),
		}
		c.links = append(c.links, l)
		c.byID[l.id] = l
	}
	return c, nil
}

func (c *Client) Len() int { return len(c.links) }

func (c *Client) IsHub(id wire.KeyID) bool {
	_, ok := c.byID[id]
	return ok
}

func (c *Client) RestrictToBinds(binds []transport.BindSpec) error {
	for _, h := range c.links {
		h.addrs = slices.DeleteFunc(slices.Clone(h.addrs), func(a netip.AddrPort) bool {
			for _, b := range binds {
				if b.Reaches(a.Addr()) {
					return false
				}
			}
			return true
		})
		if len(h.addrs) == 0 {
			return fmt.Errorf("hub %s answers only on unreachable addresses", h.pub.Short())
		}
	}
	return nil
}

// Tick drives UDP hub registration/keepalive frames and expires stale reflections.
func (c *Client) Tick(
	now time.Time,
	keepalive time.Duration,
	wanBinds []transport.BindSpec,
	sendGroupUDP func(group int, dst netip.AddrPort, payload []byte),
) []wire.Transport {
	var expired []wire.Transport
	for _, h := range c.links {
		if now.Before(h.nextSend) {
			continue
		}
		for _, tr := range h.expireReflections(now, keepalive) {
			if !slices.Contains(expired, tr) {
				expired = append(expired, tr)
			}
		}
		if h.udpRegistered && now.Sub(h.lastReply) > keepalive+keepalive/2 {
			h.udpRegistered = false
		}
		var body wire.Body = &wire.Keepalive{}
		if !h.udpRegistered {
			body = &wire.Register{PubKey: c.key.Public()}
		}
		for _, addr := range h.addrs {
			for gi, local := range wanBinds {
				if local.Reaches(addr.Addr()) {
					out, err := c.sealer.Seal(nil, &h.udpKeys.Send, wire.SessionID{}, h.nextUDPCounter(), body)
					if err == nil {
						sendGroupUDP(gi, addr, out)
					}
				}
			}
		}
		h.nextSend = now.Add(keepalive)
	}
	return expired
}

// HandleUDP authenticates and processes an inbound frame from a configured hub.
func (c *Client) HandleUDP(group int, src netip.AddrPort, f *wire.Frame, now time.Time) (Event, bool) {
	h := c.byID[f.SenderID]
	if h == nil {
		return Event{}, false
	}
	if !f.Authentic(h.udpKeys, &h.replay) {
		return Event{}, true
	}
	body, err := f.Body()
	if err != nil {
		return Event{}, true
	}
	switch b := body.(type) {
	case wire.Reflection:
		ok, firstReach, changed := h.recordReflection(wire.TransportUDP, group, src, b.Reflected(), now)
		if !ok {
			return Event{}, true
		}
		if changed {
			c.log.Debug("reflected address", "transport", wire.TransportUDP, "group", group, "observed", b.Reflected(), "via", src)
		}
		return Event{
			Kind:       EventReflection,
			HubPubKey:  h.pub,
			HubID:      h.id,
			Via:        src,
			Observed:   b.Reflected(),
			FirstReach: firstReach,
			Changed:    changed,
		}, true
	case *wire.Unregistered:
		return Event{
			Kind:    EventUnregistered,
			HubID:   h.id,
			Peer:    b.Peer,
			Session: f.Session,
		}, true
	case *wire.Relay:
		return Event{
			Kind:  EventRelay,
			HubID: h.id,
			Peer:  b.Peer,
			Inner: b.Inner,
		}, true
	}
	return Event{}, true
}

func (c *Client) SendRelay(
	peerID wire.KeyID,
	sid wire.SessionID,
	inner []byte,
	wanBinds []transport.BindSpec,
	sendGroupUDP func(group int, dst netip.AddrPort, payload []byte),
) {
	env := &wire.Relay{Peer: peerID, Inner: inner}
	for _, h := range c.links {
		for _, addr := range h.addrs {
			for gi, local := range wanBinds {
				if local.Reaches(addr.Addr()) {
					out, err := c.sealer.Seal(nil, &h.udpKeys.Send, sid, h.nextUDPCounter(), env)
					if err == nil {
						sendGroupUDP(gi, addr, out)
					}
				}
			}
		}
	}
}

func (c *Client) HasAllUDPGroups(numGroups int) bool {
	if numGroups <= 0 {
		return false
	}
	for gi := range numGroups {
		reflected := false
		for _, h := range c.links {
			if h.hasGroupUDP(gi) {
				reflected = true
				break
			}
		}
		if !reflected {
			return false
		}
	}
	return true
}

func (c *Client) Observations(now time.Time, maxAge time.Duration) map[netip.AddrPort]netip.AddrPort {
	cutoff := now.Add(-maxAge)
	obs := make(map[netip.AddrPort]netip.AddrPort)
	bestGroup := -1
	for _, h := range c.links {
		h.mu.RLock()
		for key, r := range h.reflections {
			if key.transport == wire.TransportUDP && !r.at.Before(cutoff) {
				if bestGroup < 0 || key.group < bestGroup {
					bestGroup = key.group
				}
			}
		}
		h.mu.RUnlock()
	}
	if bestGroup < 0 {
		return obs
	}
	for _, h := range c.links {
		h.mu.RLock()
		for _, via := range h.addrs {
			if r, ok := h.reflections[reflectionKey{transport: wire.TransportUDP, group: bestGroup, via: via}]; ok && !r.at.Before(cutoff) {
				obs[via] = r.endpoint
			}
		}
		h.mu.RUnlock()
	}
	return obs
}

func (c *Client) ReflectedCandidates(sharedTCPPort func(group int) bool) []wire.Candidate {
	var direct, fallback []wire.Candidate
	for _, h := range c.links {
		h.mu.RLock()
		tcpGroupSeen := make(map[int]bool)
		for key, r := range h.reflections {
			if key.transport == wire.TransportTCP {
				tcpGroupSeen[key.group] = true
			}
			direct = append(direct, wire.Candidate{
				Transport: key.transport,
				Endpoint:  r.endpoint,
				Origin:    wire.OriginReflected,
			})
		}
		// Cone-NAT fallback: if TCP shares the WAN port on a group whose Hub TCP reflection
		// has not landed yet, reuse the UDP reflected endpoint.
		if sharedTCPPort != nil {
			for key, r := range h.reflections {
				if key.transport == wire.TransportUDP && !tcpGroupSeen[key.group] && sharedTCPPort(key.group) {
					fallback = append(fallback, wire.Candidate{
						Transport: wire.TransportTCP,
						Endpoint:  r.endpoint,
						Origin:    wire.OriginReflected,
					})
				}
			}
		}
		h.mu.RUnlock()
	}
	cmpCand := func(a, b wire.Candidate) int {
		if a.Transport != b.Transport {
			return int(a.Transport) - int(b.Transport)
		}
		return a.Endpoint.Compare(b.Endpoint)
	}
	slices.SortFunc(direct, cmpCand)
	slices.SortFunc(fallback, cmpCand)
	return append(direct, fallback...)
}

func (c *Client) AllRegisteredAbsent(absent map[wire.KeyID]bool) bool {
	for _, h := range c.links {
		if h.udpRegistered && !absent[h.id] {
			return false
		}
	}
	return true
}

// StartTCPReflectors maintains outbound TCP address reflection sessions against every
// reachable hub address and waits briefly for initial reflections before returning.
func (c *Client) StartTCPReflectors(
	ctx context.Context,
	binds []transport.BindSpec,
	opt transport.Options,
	keepalive time.Duration,
	onChanged func(),
) {
	type reflectJob struct {
		hub   *hubLink
		group int
		bind  transport.BindSpec
		via   netip.AddrPort
	}
	var jobs []reflectJob
	for _, h := range c.links {
		for _, via := range h.addrs {
			for gi, bind := range binds {
				if bind.Reaches(via.Addr()) {
					jobs = append(jobs, reflectJob{hub: h, group: gi, bind: bind, via: via})
				}
			}
		}
	}
	initial := make(chan struct{}, len(jobs))
	for _, job := range jobs {
		c.tcpWG.Go(func() {
			jobOpt := opt
			jobOpt.Interface = job.bind.Iface
			jobOpt.V6Only = job.bind.Family == 6
			c.runTCPReflector(ctx, job.hub, job.group, job.bind.Addr, job.via, jobOpt, keepalive, onChanged, initial)
		})
	}
	timer := time.NewTimer(1500 * time.Millisecond)
	defer timer.Stop()
	for range len(jobs) {
		select {
		case <-initial:
		case <-timer.C:
			return
		case <-ctx.Done():
			return
		}
	}
}

func (c *Client) CloseTCPReflectors() {
	c.tcpConns.Range(func(key, _ any) bool {
		key.(transport.Conn).Close()
		return true
	})
	c.tcpWG.Wait()
}

func (c *Client) runTCPReflector(
	ctx context.Context,
	h *hubLink,
	group int,
	local, via netip.AddrPort,
	opt transport.Options,
	keepalive time.Duration,
	onChanged func(),
	initial chan<- struct{},
) {
	first := true
	backoff := time.Second
	signalInitial := func() {
		if !first {
			return
		}
		first = false
		select {
		case initial <- struct{}{}:
		default:
		}
	}
	for {
		ready, err := c.reflectTCPOnce(ctx, h, group, local, via, opt, keepalive, onChanged, signalInitial)
		signalInitial()
		if ready && ctx.Err() == nil && h.dropReflection(wire.TransportTCP, group, via) && onChanged != nil {
			onChanged()
		}
		if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, net.ErrClosed) {
			c.log.Debug("tcp reflector unavailable", "hub", h.pub.Short(), "via", via, "err", err)
		}
		delay := backoff
		if ready {
			delay, backoff = time.Second, time.Second
		} else {
			backoff = min(30*time.Second, 2*backoff)
		}
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return
		}
	}
}

func (c *Client) reflectTCPOnce(
	ctx context.Context,
	h *hubLink,
	group int,
	local, via netip.AddrPort,
	opt transport.Options,
	keepalive time.Duration,
	onChanged func(),
	onReady func(),
) (bool, error) {
	dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	opt.StreamClient = nil
	opt.StreamServer = nil
	conn, err := transport.DialTCP(dialCtx, local, via, opt)
	cancel()
	if err != nil {
		return false, err
	}
	c.tcpConns.Store(conn, struct{}{})
	defer func() {
		c.tcpConns.Delete(conn)
		conn.Close()
	}()

	send := func(body wire.Body) error {
		out, err := c.sealer.Seal(nil, &h.tcpKeys.Send, wire.SessionID{}, h.nextTCPCounter(), body)
		if err != nil {
			return err
		}
		return conn.WriteTo(out, via)
	}
	packets := make([]transport.Packet, 1)
	readReflection := func(replay *wire.Replay) error {
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := conn.ReadBatch(packets)
		if err != nil {
			return err
		}
		if n != 1 || !wire.Looks(packets[0].Payload) {
			return wire.ErrMalformed
		}
		f, err := wire.Parse(packets[0].Payload)
		if err != nil || f.SenderID != h.id || !f.Authentic(h.tcpKeys, replay) {
			return wire.ErrMalformed
		}
		body, err := f.Body()
		if err != nil {
			return err
		}
		refl, ok := body.(wire.Reflection)
		if !ok || !refl.Reflected().IsValid() {
			return wire.ErrMalformed
		}
		if _, firstReach, changed := h.recordReflection(wire.TransportTCP, group, via, refl.Reflected(), time.Now()); firstReach || changed {
			if firstReach {
				c.log.Info("hub reachable", "transport", wire.TransportTCP,
					"hub", h.pub.Short(), "via", via, "observed", refl.Reflected())
			}
			if changed {
				c.log.Debug("reflected address", "transport", wire.TransportTCP, "group", group, "observed", refl.Reflected(), "via", via)
				if onChanged != nil {
					onChanged()
				}
			}
		}
		return nil
	}

	var replay wire.Replay
	if err := send(&wire.Register{PubKey: c.key.Public()}); err != nil {
		return false, err
	}
	if err := readReflection(&replay); err != nil {
		return false, err
	}
	onReady()
	_ = conn.SetReadDeadline(time.Time{})
	for {
		timer := time.NewTimer(keepalive)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return true, context.Canceled
		}
		if err := send(&wire.Keepalive{}); err != nil {
			return true, err
		}
		if err := readReflection(&replay); err != nil {
			return true, err
		}
		_ = conn.SetReadDeadline(time.Time{})
	}
}

// --- Standalone NAT Diagnosis ---

type DiagnoseOptions struct {
	PrivateKey *wire.PrivateKey
	WANBinds   []transport.BindSpec
	Hubs       []Target
	Wait       time.Duration
}

type diagHub struct {
	*hubLink
	reflections map[netip.AddrPort]netip.AddrPort
	probes      map[diagProbeKey]*diagProbe
	probeSID    wire.SessionID
}

type diagProbeKey struct {
	via  netip.AddrPort
	want wire.ProbeWant
}

type diagProbe struct {
	dispatched int
	landed     int
	refused    bool
	reason     wire.ProbeReason
}

const diagProbeRounds = 3

func Diagnose(opts DiagnoseOptions, observe func(p2p.Vantage)) (p2p.Diagnosis, error) {
	var d p2p.Diagnosis
	sealer := wire.NewSealer(opts.PrivateKey.Public())
	client, err := NewClient(opts.PrivateKey, sealer, opts.Hubs, slog.New(slog.DiscardHandler))
	if err != nil {
		return d, fmt.Errorf("diag: %w", err)
	}

	var selected transport.BindSpec
	if len(opts.WANBinds) > 0 {
		selected = opts.WANBinds[0]
	}
	for _, cand := range opts.WANBinds {
		if !cand.Addr.IsValid() {
			continue
		}
		reachesAny := false
		for _, h := range client.links {
			for _, a := range h.addrs {
				if cand.Reaches(a.Addr()) {
					reachesAny = true
					break
				}
			}
			if reachesAny {
				break
			}
		}
		if reachesAny {
			selected = cand
			break
		}
	}

	conn, _, err := transport.ListenUDP(selected.Addr, transport.Options{
		Interface:   selected.Iface,
		V6Only:      selected.Family == 6,
		Batch:       8,
		MaxDatagram: wire.MaxFrameSize,
	})
	if err != nil {
		return d, err
	}
	defer conn.Close()
	d.WAN = conn.LocalAddr()
	selected.Addr = d.WAN

	if err := client.RestrictToBinds([]transport.BindSpec{selected}); err != nil {
		return d, fmt.Errorf("diag: %w", err)
	}
	hubs := make([]*diagHub, len(client.links))
	hubsByID := make(map[wire.KeyID]*diagHub, len(client.links))
	for i, link := range client.links {
		dh := &diagHub{
			hubLink:     link,
			reflections: make(map[netip.AddrPort]netip.AddrPort, len(link.addrs)),
			probes:      make(map[diagProbeKey]*diagProbe),
		}
		hubs[i] = dh
		hubsByID[link.id] = dh
		d.Total += len(link.addrs)
	}
	if d.Total == 0 {
		return d, fmt.Errorf("diag: no hub addresses configured")
	}

	send := func(h *diagHub, dst netip.AddrPort, sid wire.SessionID, body wire.Body) {
		out, err := sealer.Seal(nil, &h.udpKeys.Send, sid, h.nextUDPCounter(), body)
		if err == nil {
			_ = conn.WriteTo(out, dst)
		}
	}

	collect := func(deadline time.Time, accept func(*diagHub, netip.AddrPort, *wire.Frame, wire.Body), done func() bool) {
		pkts := make([]transport.Packet, 8)
		for time.Now().Before(deadline) {
			if err := conn.SetReadDeadline(deadline); err != nil {
				return
			}
			cnt, err := conn.ReadBatch(pkts)
			if err != nil {
				return
			}
			for i := range cnt {
				f, err := wire.Parse(pkts[i].Payload)
				if err != nil {
					continue
				}
				h := hubsByID[f.SenderID]
				if h == nil || !f.Authentic(h.udpKeys, &h.replay) {
					continue
				}
				body, err := f.Body()
				if err != nil {
					continue
				}
				accept(h, pkts[i].Addr, f, body)
			}
			if done() {
				return
			}
		}
	}

	regBody := &wire.Register{PubKey: opts.PrivateKey.Public()}
	for _, h := range hubs {
		for _, addr := range h.addrs {
			send(h, addr, wire.SessionID{}, regBody)
		}
	}
	deadline := time.Now().Add(opts.Wait)
	seenTotal := 0
	collect(deadline.Add(-opts.Wait/2), func(h *diagHub, src netip.AddrPort, _ *wire.Frame, body wire.Body) {
		r, ok := body.(wire.Reflection)
		if !ok || !slices.Contains(h.addrs, src) || !r.Reflected().IsValid() {
			return
		}
		_, existed := h.reflections[src]
		h.reflections[src] = r.Reflected()
		if !existed {
			seenTotal++
			if observe != nil {
				observe(p2p.Vantage{Hub: src, Observed: r.Reflected(), Answered: true})
			}
		}
	}, func() bool { return seenTotal >= d.Total })

	var probeSID wire.SessionID
	_, _ = rand.Read(probeSID[:])
	roundDur := time.Until(deadline) / diagProbeRounds
	if roundDur > 0 && seenTotal > 0 {
		for range diagProbeRounds {
			for _, h := range hubs {
				h.probeSID = probeSID
				for via := range h.reflections {
					for _, want := range []wire.ProbeWant{wire.ProbeFromPort, wire.ProbeFromAddr} {
						k := diagProbeKey{via: via, want: want}
						if h.probes[k] == nil {
							h.probes[k] = &diagProbe{}
						}
						send(h, via, probeSID, &wire.Probe{Want: want})
					}
				}
			}
			until := time.Now().Add(roundDur)
			if until.After(deadline) {
				until = deadline
			}
			collect(until, func(h *diagHub, src netip.AddrPort, f *wire.Frame, body wire.Body) {
				switch b := body.(type) {
				case *wire.Probed:
					if f.Session != h.probeSID {
						return
					}
					var p *diagProbe
					if b.Status == wire.ProbeAlternate {
						for k, cand := range h.probes {
							if k.want == b.Want && cand.dispatched > cand.landed {
								p = cand
								break
							}
						}
					} else {
						p = h.probes[diagProbeKey{via: src, want: b.Want}]
					}
					if p == nil {
						return
					}
					switch b.Status {
					case wire.ProbeDispatched:
						p.dispatched++
					case wire.ProbeAlternate:
						p.landed++
					case wire.ProbeRefused:
						p.refused, p.reason = true, b.Reason
					}
				case wire.Reflection:
					if slices.Contains(h.addrs, src) && b.Reflected().IsValid() {
						h.reflections[src] = b.Reflected()
					}
				}
			}, func() bool { return false })
		}
	}

	obs := make(map[netip.AddrPort]netip.AddrPort)
	var filterProbes []p2p.FilterProbe
	for _, h := range hubs {
		for _, addr := range h.addrs {
			v := p2p.Vantage{Hub: addr}
			if mapped, ok := h.reflections[addr]; ok {
				v.Observed, v.Answered = mapped, true
				obs[addr] = mapped
				d.Reachable++
			}
			d.Vantages = append(d.Vantages, v)
		}
		for k, p := range h.probes {
			filterProbes = append(filterProbes, p2p.FilterProbe{
				Via: k.via, Want: k.want, Landed: p.landed,
				Dispatched: p.dispatched, Refused: p.refused, Reason: p.reason,
			})
		}
	}
	slices.SortFunc(d.Vantages, func(a, b p2p.Vantage) int {
		return cmp.Compare(a.Hub.String(), b.Hub.String())
	})
	d.Mapping = p2p.ClassifyMapping(obs)
	d.Filtering = p2p.ClassifyFiltering(filterProbes)
	return d, nil
}
