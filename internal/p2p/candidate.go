package p2p

import (
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/hyunel/natfwd/internal/transport"
	"github.com/hyunel/natfwd/internal/wire"
)

const PredictionLimit = 256

// LocalCandidates enumerates local NIC host candidates for port, optionally scoped to ifaceName.
func LocalCandidates(port uint16, ifaceName string) []wire.Candidate {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var primary, secondary []wire.Candidate
	for _, iface := range ifaces {
		if ifaceName != "" && iface.Name != ifaceName {
			continue
		}
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		virtual := isVirtualIface(iface.Name)
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipnet.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() {
				continue
			}
			endpoint := netip.AddrPortFrom(addr, port)
			pair := []wire.Candidate{
				{Transport: wire.TransportUDP, Endpoint: endpoint, Origin: wire.OriginHost},
				{Transport: wire.TransportTCP, Endpoint: endpoint, Origin: wire.OriginHost},
			}
			if virtual {
				secondary = append(secondary, pair...)
			} else {
				primary = append(primary, pair...)
			}
		}
	}
	return append(primary, secondary...)
}

func isVirtualIface(name string) bool {
	lower := strings.ToLower(name)
	for _, pat := range []string{"vethernet", "wsl", "docker", "br-", "veth", "virbr", "vbox", "vmware", "tailscale", "utun"} {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	return false
}

// SelectCandidates deduplicates and orders candidates (interleaved reflected WAN endpoints first,
// followed by a LAN host floor, then any remaining reflected/host endpoints) without artificial count caps.
func SelectCandidates(in []wire.Candidate, allows func(wire.Transport) bool) []wire.Candidate {
	type candidateKey struct {
		transport wire.Transport
		endpoint  netip.AddrPort
	}
	seen := make(map[candidateKey]struct{}, len(in))
	var reflUDP, reflTCP, hostUDP, hostTCP []wire.Candidate
	for _, c := range in {
		c = c.Normalize()
		if !c.Valid() || !allows(c.Transport) {
			continue
		}
		if c.Origin != wire.OriginHost && c.Origin != wire.OriginReflected {
			continue
		}
		key := candidateKey{transport: c.Transport, endpoint: c.Endpoint}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		switch {
		case c.Origin == wire.OriginReflected && c.Transport == wire.TransportUDP:
			reflUDP = append(reflUDP, c)
		case c.Origin == wire.OriginReflected:
			reflTCP = append(reflTCP, c)
		case c.Transport == wire.TransportUDP:
			hostUDP = append(hostUDP, c)
		default:
			hostTCP = append(hostTCP, c)
		}
	}

	total := len(seen)
	out := make([]wire.Candidate, 0, total)
	out, rU, rT := appendInterleavedStep(out, reflUDP, reflTCP, 0, 0, 8)
	out, hU, hT := appendInterleavedStep(out, hostUDP, hostTCP, 0, 0, len(out)+4)
	out, _, _ = appendInterleavedStep(out, reflUDP, reflTCP, rU, rT, total)
	out, _, _ = appendInterleavedStep(out, hostUDP, hostTCP, hU, hT, total)
	return out
}

func appendInterleavedStep(dst, a, b []wire.Candidate, i, j, limit int) ([]wire.Candidate, int, int) {
	for len(dst) < limit && (i < len(a) || j < len(b)) {
		if i < len(a) {
			dst = append(dst, a[i])
			i++
		}
		if len(dst) < limit && j < len(b) {
			dst = append(dst, b[j])
			j++
		}
	}
	return dst, i, j
}

// PredictCandidates guesses next ports for endpoint-dependent NATs within each (transport, host).
func PredictCandidates(peer []wire.Candidate, budget int) []wire.Candidate {
	if budget <= 0 {
		return nil
	}
	type allocation struct {
		transport wire.Transport
		host      netip.Addr
	}
	byHost := make(map[allocation][]uint16)
	for _, c := range peer {
		if c.Origin != wire.OriginReflected || !c.Valid() {
			continue
		}
		key := allocation{transport: c.Transport, host: c.Endpoint.Addr().Unmap()}
		byHost[key] = append(byHost[key], c.Endpoint.Port())
	}
	if len(byHost) == 0 {
		return nil
	}

	hosts := make([]allocation, 0, len(byHost))
	for host := range byHost {
		hosts = append(hosts, host)
	}
	slices.SortFunc(hosts, func(a, b allocation) int {
		if a.transport != b.transport {
			return int(a.transport) - int(b.transport)
		}
		return a.host.Compare(b.host)
	})

	var out []wire.Candidate
	for i, host := range hosts {
		ports := byHost[host]
		slices.Sort(ports)
		ports = slices.Compact(ports)
		stride := inferStride(ports)
		base := int(ports[len(ports)-1])
		quota := (budget - len(out) + len(hosts) - i - 1) / (len(hosts) - i)

		seen := make(map[uint16]bool, len(ports)+quota)
		for _, p := range ports {
			seen[p] = true
		}
		added := 0
		addPort := func(p int) bool {
			if added >= quota {
				return false
			}
			for p > 65535 {
				p = 1024 + (p - 65536)
			}
			for p < 1024 {
				p = 65536 - (1024 - p)
			}
			u := uint16(p)
			if seen[u] {
				return true
			}
			seen[u] = true
			out = append(out, wire.Candidate{
				Transport: host.transport,
				Endpoint:  netip.AddrPortFrom(host.host, u),
				Origin:    wire.OriginPredicted,
			})
			added++
			return true
		}

		for k := 1; added < quota; k++ {
			if !addPort(base + stride*k) {
				break
			}
			if stride > 1 && k <= 16 {
				if !addPort(base + k) {
					break
				}
			}
			if k <= 8 {
				if !addPort(int(ports[0]) - stride*k) {
					break
				}
			}
		}
	}
	return out
}

func inferStride(ports []uint16) int {
	if len(ports) < 2 {
		return 1
	}
	best := int(ports[1]) - int(ports[0])
	for i := 2; i < len(ports); i++ {
		if d := int(ports[i]) - int(ports[i-1]); d > 0 && d < best {
			best = d
		}
	}
	if best <= 0 || best > 16 {
		return 1
	}
	return best
}

// --- RFC 8445 ICE Candidate Pair Checklist ---

type CandidatePair struct {
	Path     wire.PathKey
	Origin   wire.Origin
	Priority uint64
}

func iceTypePref(o wire.Origin) uint32 {
	switch o {
	case wire.OriginHost:
		return 126
	case wire.OriginPeerReflexive:
		return 110
	case wire.OriginReflected:
		return 100
	case wire.OriginPredicted:
		return 50
	default:
		return 10
	}
}

func PairPriority(role Role, localPref, remotePref uint32) uint64 {
	g, d := uint64(localPref), uint64(remotePref)
	if role == Follower {
		g, d = d, g
	}
	lo, hi := min(g, d), max(g, d)
	tie := uint64(0)
	if g > d {
		tie = 1
	}
	return (lo << 32) + (hi << 1) + tie
}

func (t *Tracker) candidatePriority(tr wire.Transport, origin wire.Origin, localIdx int) uint32 {
	tBonus := uint32(max(0, 4-t.transportRank(tr))) << 20
	oPref := iceTypePref(origin) << 12
	lPref := uint32(max(0, 255-localIdx))
	return tBonus | oPref | lPref
}

// BuildChecklist builds a deduplicated, RFC 8445 priority-ordered checklist of candidate pairs.
func (t *Tracker) BuildChecklist(
	locals []transport.BindSpec,
	remotes []wire.Candidate,
	tr wire.Transport,
) []CandidatePair {
	if !t.Allows(tr) {
		return nil
	}
	seen := make(map[wire.PathKey]struct{}, len(locals)*len(remotes))
	out := make([]CandidatePair, 0, len(locals)*len(remotes))
	for ri, c := range remotes {
		c = c.Normalize()
		if c.Transport != tr || !c.Valid() {
			continue
		}
		rBase := t.candidatePriority(tr, c.Origin, ri)
		for li, local := range locals {
			if !local.Addr.IsValid() || !local.Reaches(c.Endpoint.Addr()) {
				continue
			}
			pk := wire.PathKey{
				Transport: tr,
				Local:     local.Addr,
				Remote:    c.Endpoint,
				Iface:     local.Iface,
			}.Normalize()
			if !t.pathAllowed(pk) {
				continue
			}
			if _, dup := seen[pk]; dup {
				continue
			}
			seen[pk] = struct{}{}
			prio, _, _ := t.pathPriorityWeight(pk)
			tierBonus := uint32(max(0, 16-prio)) << 8
			lPref := t.candidatePriority(tr, wire.OriginHost, li) | tierBonus
			rPref := rBase | tierBonus
			out = append(out, CandidatePair{
				Path:     pk,
				Origin:   c.Origin,
				Priority: PairPriority(t.role, lPref, rPref),
			})
		}
	}
	slices.SortFunc(out, func(a, b CandidatePair) int {
		if a.Priority != b.Priority {
			if a.Priority > b.Priority {
				return -1
			}
			return 1
		}
		if t.pathLess(a.Path, b.Path) {
			return -1
		}
		return 1
	})
	return out
}

func randomChallenge() uint64 {
	var b [8]byte
	for {
		_, _ = rand.Read(b[:])
		if v := binary.BigEndian.Uint64(b[:]); v != 0 {
			return v
		}
	}
}
