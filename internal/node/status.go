package node

import (
	"fmt"
	"strings"
	"time"

	"github.com/hyunel/natfwd/internal/p2p"
	"github.com/hyunel/natfwd/internal/wire"
)

type PathStatus struct {
	Transport string
	Local     string
	Endpoint  string
	State     string
	Priority  int
	Weight    int
	SRTT      time.Duration
	LossRate  float64
	RxPackets uint64
	TxPackets uint64
}

type PeerStatus struct {
	Name      string
	PubKey    string
	State     string
	Schedule  string
	Transport string
	Obfuscate string
	Endpoint  string
	Rules     int
	Failure   string
	RxPackets uint64
	TxPackets uint64
	Paths     []PathStatus
}

type Status struct {
	Name           string
	PubKey         string
	UDP            string
	TCP            string
	Mapping        string
	Oversize       uint64
	Rejected       uint64
	RelayedPackets uint64
	RelayedBytes   uint64
	RelayRejected  uint64
	Peers          []PeerStatus
}

func (n *Node) formatPathEndpoint(path wire.PathKey) string {
	if path.Transport != wire.TransportRelay {
		return path.Remote.String()
	}
	var b strings.Builder
	b.WriteString("via:")
	for i, hop := range path.Relay.Slice() {
		if i > 0 {
			b.WriteString("->")
		}
		if sess := n.sessions[hop]; sess != nil && sess.peer.Name != "" {
			b.WriteString(sess.peer.Name)
		} else {
			b.WriteString(hop.Short())
		}
	}
	return b.String()
}

func (n *Node) formatPathRoute(path wire.PathKey) string {
	if path.Transport == wire.TransportRelay {
		return "relay:" + n.formatPathEndpoint(path)
	}
	if path.Local.IsValid() {
		local := path.Local.String()
		if path.Iface != "" {
			local += "@" + path.Iface
		}
		return path.Transport.String() + ":" + local + "->" + path.Remote.String()
	}
	return path.String()
}

func (n *Node) formatPlanRoutes(entries []p2p.PlanEntry) []string {
	if len(entries) == 0 {
		return nil
	}
	out := make([]string, len(entries))
	showMeta := len(entries) > 1
	for i, e := range entries {
		r := n.formatPathRoute(e.Key)
		if showMeta || e.Weight > 1 {
			r = fmt.Sprintf("%s(p%d,w%d)", r, e.Priority, e.Weight)
		}
		out[i] = r
	}
	return out
}

func (n *Node) Snapshot() Status {
	st := Status{
		Name:    n.cfg.Name,
		PubKey:  n.key.Public().String(),
		Mapping: n.Mapping().String(),
	}
	if n.relay != nil {
		st.RelayedPackets, st.RelayedBytes, st.RelayRejected = n.relay.stats()
	}
	n.lifeMu.Lock()
	st.UDP, st.TCP, st.Oversize, st.Rejected = n.mux.stats()
	n.lifeMu.Unlock()

	for _, s := range n.sessions {
		state, failure := s.status()
		rx, tx := s.tracker.DataCounters()
		ps := PeerStatus{
			Name:      s.peer.Name,
			PubKey:    s.peer.PubKey.String(),
			State:     state.String(),
			Schedule:  s.tracker.Schedule().String(),
			Rules:     s.pipe.RuleCount(),
			Failure:   failure,
			RxPackets: rx,
			TxPackets: tx,
		}
		if path, ok := s.CurrentPath(); ok {
			ps.Transport = path.Transport.String()
			ps.Endpoint = n.formatPathEndpoint(path)
			ps.Obfuscate = s.pathObfs(path.Transport).String()
		}
		for _, snap := range s.tracker.SnapshotPaths() {
			local := ""
			if snap.Path.Local.IsValid() {
				local = snap.Path.Local.String()
				if snap.Path.Iface != "" {
					local += "@" + snap.Path.Iface
				}
			}
			ps.Paths = append(ps.Paths, PathStatus{
				Transport: snap.Path.Transport.String(),
				Local:     local,
				Endpoint:  n.formatPathEndpoint(snap.Path),
				State:     snap.State.String(),
				Priority:  snap.Priority,
				Weight:    snap.Weight,
				SRTT:      snap.SRTT,
				LossRate:  snap.LossRate,
				RxPackets: snap.RxPackets,
				TxPackets: snap.TxPackets,
			})
		}
		st.Peers = append(st.Peers, ps)
	}
	return st
}
