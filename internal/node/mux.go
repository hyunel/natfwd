package node

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hyunel/natfwd/internal/transport"
	"github.com/hyunel/natfwd/internal/tunnel"
	"github.com/hyunel/natfwd/internal/wire"
)

type wanGroup struct {
	bind  transport.BindSpec
	conns []transport.Conn
	turn  atomic.Uint32
}

func (g *wanGroup) conn() transport.Conn { return g.conns[0] }

func (g *wanGroup) nextWriter() transport.Writer {
	i := g.turn.Add(1) - 1
	return g.conns[int(i%uint32(len(g.conns)))].NewWriter()
}

// endpointMux owns the node's multi-WAN UDP socket groups and optional TCP peer pool.
type endpointMux struct {
	node      *Node
	mu        sync.Mutex
	wanGroups []*wanGroup
	tcp       *tcpPool
	warnedMTU bool
	wrapUDP   func(groupIdx int, c transport.Conn) transport.Conn
}

func newEndpointMux(n *Node) *endpointMux {
	return &endpointMux{node: n}
}

func (m *endpointMux) openUDP(binds []transport.BindSpec, readers int) ([]*wanGroup, transport.Result, error) {
	var groups []*wanGroup
	var firstRes transport.Result
	closeGroups := func() {
		for _, g := range groups {
			for _, c := range g.conns {
				c.Close()
			}
		}
	}
	for i, bind := range binds {
		conns, res, err := transport.ListenUDPShared(bind.Addr, transport.Options{
			RcvBuf:       m.node.cfg.Tuning.RcvBuf,
			SndBuf:       m.node.cfg.Tuning.SndBuf,
			Interface:    bind.Iface,
			V6Only:       bind.Family == 6,
			Batch:        m.node.cfg.Tuning.Batch,
			MaxDatagram:  tunnel.MaxWireDatagram,
			Readers:      readers,
			Offload:      true,
			DontFragment: true,
		})
		if err != nil {
			closeGroups()
			return nil, transport.Result{}, err
		}
		if i == 0 {
			firstRes = res
		}
		if m.wrapUDP != nil {
			for j := range conns {
				conns[j] = m.wrapUDP(i, conns[j])
			}
		}
		resolved := bind
		resolved.Addr = conns[0].LocalAddr()
		groups = append(groups, &wanGroup{
			bind:  resolved,
			conns: conns,
		})
	}
	return groups, firstRes, nil
}

func (m *endpointMux) setGroups(groups []*wanGroup) {
	m.wanGroups = groups
}

func (m *endpointMux) wanBindSpecs() []transport.BindSpec {
	out := make([]transport.BindSpec, len(m.wanGroups))
	for i, g := range m.wanGroups {
		out[i] = g.bind
	}
	return out
}

func (m *endpointMux) udpPath(groupIdx int, remote netip.AddrPort) wire.PathKey {
	g := m.wanGroups[groupIdx]
	return wire.PathKey{
		Transport: wire.TransportUDP,
		Local:     g.bind.Addr,
		Remote:    remote,
		Iface:     g.bind.Iface,
	}.Normalize()
}

func (m *endpointMux) wanGroupIndex(path wire.PathKey) int {
	if len(m.wanGroups) <= 1 {
		return 0
	}
	local := netip.AddrPortFrom(path.Local.Addr().Unmap(), path.Local.Port())
	for i, g := range m.wanGroups {
		if g.bind.Iface == path.Iface && g.bind.Addr == local && (!path.Remote.IsValid() || g.bind.Reaches(path.Remote.Addr())) {
			return i
		}
	}
	for i, g := range m.wanGroups {
		if g.bind.MatchesSocket(local, path.Remote, path.Iface) {
			return i
		}
	}
	return 0
}

func (m *endpointMux) wanWriters() []transport.Writer {
	out := make([]transport.Writer, len(m.wanGroups))
	for i, g := range m.wanGroups {
		out[i] = g.nextWriter()
	}
	return out
}

func (m *endpointMux) sendGroupUDP(group int, dst netip.AddrPort, payload []byte) {
	if group < 0 || group >= len(m.wanGroups) {
		return
	}
	if err := m.wanGroups[group].conn().WriteTo(payload, dst); err != nil {
		m.node.log.Debug("udp control write failed", "dst", dst, "err", err)
	}
}

func (m *endpointMux) sendPathUDP(path wire.PathKey, payload []byte) {
	m.sendGroupUDP(m.wanGroupIndex(path), path.Remote, payload)
}

func (m *endpointMux) sharesTCPPort(group int) bool {
	return m.tcp != nil && group < len(m.tcp.binds) && group < len(m.wanGroups) &&
		m.tcp.binds[group].Addr.Port() == m.wanGroups[group].bind.Addr.Port()
}

func (m *endpointMux) closeAll() {
	for _, g := range m.wanGroups {
		for _, c := range g.conns {
			c.Close()
		}
	}
	if m.tcp != nil {
		m.tcp.close()
	}
}

func (m *endpointMux) stats() (wan string, tcp string, oversize, rejected uint64) {
	if len(m.wanGroups) > 0 {
		wan = m.wanGroups[0].bind.String()
		if m.tcp != nil {
			tcp = m.tcp.bind.String()
		}
		for _, g := range m.wanGroups {
			for _, c := range g.conns {
				cs := c.Stats()
				oversize += cs.Oversize
				rejected += cs.Rejected
			}
		}
	}
	return wan, tcp, oversize, rejected
}

func (m *endpointMux) checkPathMTU() {
	if m.warnedMTU {
		return
	}
	for _, g := range m.wanGroups {
		for _, c := range g.conns {
			st := c.Stats()
			if st.Rejected == 0 {
				continue
			}
			m.warnedMTU = true
			m.node.log.Warn("path rejected oversized datagram; lower application MTU",
				"wire_bytes", st.RejectedSize, "payload_bytes", st.RejectedSize-tunnel.WireHeader,
				"refused", st.Rejected)
			return
		}
	}
}

func (m *endpointMux) readUDP(groupIdx int, conn transport.Conn) {
	defer m.node.wg.Done()

	pkts := make([]transport.Packet, m.node.cfg.Tuning.Batch)
	var stages tunnel.StageSet

	for {
		cnt, err := conn.ReadBatch(pkts)
		if err != nil {
			select {
			case <-m.node.done:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			m.node.log.Debug("wan read failed", "err", err)
			continue
		}
		now := time.Now()
		table := m.node.endpoints.Snapshot()

		var (
			lastAddr  netip.AddrPort
			lastSess  *Session
			lastProt  *wire.Protector
			haveLast  bool
			tally     *Session
			tallyPath wire.PathKey
			tallyN    int
		)
		for i := range cnt {
			src, b := pkts[i].Addr, pkts[i].Payload
			if !haveLast || src != lastAddr {
				lastAddr = src
				lastSess = table[tunnel.EndpointKey{Group: groupIdx, Remote: src}]
				if lastSess != nil {
					lastProt = lastSess.pipe.Protector()
				} else {
					lastProt = nil
				}
				haveLast = true
			}

			if lastSess != nil {
				kind, inner, unmasked := lastProt.OpenDataOrControl(b)
				if kind == wire.PacketKindInvalid {
					continue
				}
				if kind == wire.PacketKindControl {
					m.node.queueCtrl(groupIdx, src, inner, unmasked)
					continue
				}
				path := m.udpPath(groupIdx, src)
				if !lastSess.tracker.Plan().AllowsData(path) {
					continue
				}
				if lastSess != tally || path != tallyPath {
					if tally != nil && tallyN > 0 {
						tally.tracker.NoteDataReceived(tallyPath, uint64(tallyN), now)
					}
					tally, tallyPath, tallyN = lastSess, path, 0
				}
				if lastSess.pipe.RoutePacket(path, inner, &stages, now) {
					tallyN++
				}
				continue
			}

			if looksControlPacket(b) {
				m.node.queueCtrl(groupIdx, src, b, false)
			}
		}
		if tally != nil && tallyN > 0 {
			tally.tracker.NoteDataReceived(tallyPath, uint64(tallyN), now)
		}
		stages.Deliver(now)
	}
}

func looksControlPacket(b []byte) bool {
	return wire.Looks(b) || wire.LooksHandshake(b) ||
		(len(b) >= wire.PacketOverhead && (b[0]&0xC0) == 0x40)
}

// sessionSink binds a Session to endpointMux to satisfy tunnel.TransportSink.
type sessionSink struct {
	mux     *endpointMux
	session *Session
}

func (s sessionSink) WANWriters() []transport.Writer   { return s.mux.wanWriters() }
func (s sessionSink) WANGroupIndex(p wire.PathKey) int { return s.mux.wanGroupIndex(p) }
func (s sessionSink) WriteTCP(p wire.PathKey, b [][]byte) error {
	if s.mux.tcp == nil {
		return net.ErrClosed
	}
	return s.mux.tcp.writeData(s.session, p, b)
}

func (s sessionSink) WriteRelay(chain wire.RelayChain, b [][]byte) error {
	return s.mux.node.relay.WriteDataBatch(s.session.peer.PubKey.ID(), chain, b)
}
