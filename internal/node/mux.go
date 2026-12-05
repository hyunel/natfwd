package node

import (
	"net"
	"strings"
	"sync"

	"github.com/hyunel/natfwd/internal/transport"
	"github.com/hyunel/natfwd/internal/wire"
)

// endpointMux coordinates a node's multi-WAN UDP socket groups and optional TCP peer pool.
type endpointMux struct {
	node      *Node
	mu        sync.Mutex
	udpGroups []*udpGroup
	tcp       *tcpPool
	warnedMTU bool
	wrapUDP   func(groupIdx int, c transport.Conn) transport.Conn
}

func newEndpointMux(n *Node) *endpointMux {
	return &endpointMux{node: n}
}

func (m *endpointMux) sharesTCPPort(group int) bool {
	return m.tcp != nil && group < len(m.tcp.binds) && group < len(m.udpGroups) &&
		m.tcp.binds[group].Addr.Port() == m.udpGroups[group].bind.Addr.Port()
}

func (m *endpointMux) closeAll() {
	for _, g := range m.udpGroups {
		for _, c := range g.conns {
			c.Close()
		}
	}
	if m.tcp != nil {
		m.tcp.close()
	}
}

func (m *endpointMux) stats() (udp string, tcp string, oversize, rejected uint64) {
	if len(m.udpGroups) > 0 {
		udpLabels := make([]string, len(m.udpGroups))
		for i, g := range m.udpGroups {
			udpLabels[i] = g.bind.String()
			for _, c := range g.conns {
				cs := c.Stats()
				oversize += cs.Oversize
				rejected += cs.Rejected
			}
		}
		udp = strings.Join(udpLabels, ",")
	}
	if m.tcp != nil && len(m.tcp.binds) > 0 {
		tcpLabels := make([]string, len(m.tcp.binds))
		for i, b := range m.tcp.binds {
			tcpLabels[i] = b.String()
		}
		tcp = strings.Join(tcpLabels, ",")
	}
	return udp, tcp, oversize, rejected
}

// sessionSink binds a Session to endpointMux to satisfy tunnel.TransportSink.
type sessionSink struct {
	mux     *endpointMux
	session *Session
}

func (s sessionSink) UDPWriters() []transport.Writer   { return s.mux.udpWriters() }
func (s sessionSink) UDPGroupIndex(p wire.PathKey) int { return s.mux.udpGroupIndex(p) }
func (s sessionSink) WriteTCP(p wire.PathKey, b [][]byte) error {
	if s.mux.tcp == nil {
		return net.ErrClosed
	}
	return s.mux.tcp.writeData(s.session, p, b)
}

func (s sessionSink) WriteRelay(chain wire.RelayChain, b [][]byte) error {
	return s.mux.node.relay.WriteDataBatch(s.session.peer.PubKey.ID(), chain, b)
}
