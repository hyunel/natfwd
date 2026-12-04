package p2p

import (
	"math"
	"net/netip"
	"slices"

	"github.com/hyunel/natfwd/internal/wire"
)

const (
	DefaultRedundantPaths = 2
	peerReflexiveRelayPri = 256
)

// PathRule defines outbound priority tier, weight, optional local WAN bind filter,
// and optional relay chain (empty Relay with TransportRelay matches wildcard "*").
type PathRule struct {
	Transport wire.Transport
	Bind      netip.AddrPort
	Relay     wire.RelayChain
	Priority  uint8
	Weight    uint8
}

type transportPolicy struct {
	transports     []wire.Transport
	weights        map[wire.Transport]uint8
	schedule       wire.ScheduleMode
	redundantPaths int
	rules          []PathRule
	allowedDirect  map[wire.Transport]bool
	allowPeerRelay bool
}

func defaultRulesFor(transports []wire.Transport) []PathRule {
	trs := normalizeTransports(transports)
	rules := make([]PathRule, len(trs))
	for i, tr := range trs {
		rules[i] = PathRule{Transport: tr, Weight: 1}
	}
	return rules
}

func newRulePolicy(rules []PathRule, schedule wire.ScheduleMode, redundantPaths int, allowPeerRelay bool) *transportPolicy {
	if !schedule.Valid() {
		schedule = wire.ScheduleFailover
	}
	if redundantPaths < DefaultRedundantPaths {
		redundantPaths = DefaultRedundantPaths
	}

	norm := make([]PathRule, 0, len(rules))
	weights := make(map[wire.Transport]uint8, 3)
	allowedDirect := make(map[wire.Transport]bool, 2)

	for i, r := range rules {
		if !r.Transport.Valid() {
			continue
		}
		if r.Bind.IsValid() {
			r.Bind = netip.AddrPortFrom(r.Bind.Addr().Unmap(), r.Bind.Port())
		}
		if r.Transport == wire.TransportRelay {
			r.Bind = netip.AddrPort{}
			if r.Relay.Len > 0 {
				r.Relay = r.Relay.Normalize()
				if !r.Relay.Valid() {
					continue
				}
			} else {
				r.Relay = wire.RelayChain{}
			}
		} else {
			r.Relay = wire.RelayChain{}
			allowedDirect[r.Transport] = true
		}
		if r.Priority == 0 {
			switch {
			case schedule == wire.ScheduleFailover:
				r.Priority = uint8(min(i+1, 255))
			case r.Transport == wire.TransportRelay:
				r.Priority = 2
			default:
				r.Priority = 1
			}
		}
		if r.Weight == 0 {
			r.Weight = 1
		}
		if weights[r.Transport] == 0 {
			weights[r.Transport] = r.Weight
		}
		norm = append(norm, r)
	}

	if len(norm) == 0 {
		return newRulePolicy(defaultRulesFor(nil), schedule, redundantPaths, allowPeerRelay)
	}

	// Order unique transports by best (lowest) rule priority, then declaration order.
	type trBest struct {
		tr   wire.Transport
		prio int
		idx  int
	}
	var trs []trBest
	seenTr := make(map[wire.Transport]int, 3)
	for i, r := range norm {
		if pos, ok := seenTr[r.Transport]; ok {
			if int(r.Priority) < trs[pos].prio {
				trs[pos].prio = int(r.Priority)
			}
			continue
		}
		seenTr[r.Transport] = len(trs)
		trs = append(trs, trBest{tr: r.Transport, prio: int(r.Priority), idx: i})
	}
	slices.SortFunc(trs, func(a, b trBest) int {
		if a.prio != b.prio {
			return a.prio - b.prio
		}
		return a.idx - b.idx
	})
	transports := make([]wire.Transport, len(trs))
	for i, item := range trs {
		transports[i] = item.tr
	}

	return &transportPolicy{
		transports:     transports,
		weights:        weights,
		schedule:       schedule,
		redundantPaths: redundantPaths,
		rules:          norm,
		allowedDirect:  allowedDirect,
		allowPeerRelay: allowPeerRelay,
	}
}

func (p *transportPolicy) cloneWithDirectFilter(remote []wire.Transport) (*transportPolicy, bool) {
	remoteSet := make(map[wire.Transport]bool, len(remote))
	for _, tr := range remote {
		remoteSet[tr] = true
	}
	allowedDirect := make(map[wire.Transport]bool, 2)
	for tr := range p.allowedDirect {
		if remoteSet[tr] {
			allowedDirect[tr] = true
		}
	}
	hasRelayRule := false
	for _, r := range p.rules {
		if r.Transport == wire.TransportRelay {
			hasRelayRule = true
			break
		}
	}
	allowPeerRelay := p.allowPeerRelay || remoteSet[wire.TransportRelay]
	if len(allowedDirect) == 0 && !hasRelayRule && !allowPeerRelay {
		return nil, false
	}

	var transports []wire.Transport
	for _, tr := range p.transports {
		if tr == wire.TransportRelay || allowedDirect[tr] {
			transports = append(transports, tr)
		}
	}
	if allowPeerRelay && !slices.Contains(transports, wire.TransportRelay) {
		transports = append(transports, wire.TransportRelay)
	}

	cp := *p
	cp.transports = transports
	cp.allowedDirect = allowedDirect
	cp.allowPeerRelay = allowPeerRelay
	return &cp, true
}

func (p *transportPolicy) weightOf(t wire.Transport) int {
	if p == nil {
		return 1
	}
	if w := p.weights[t]; w > 0 {
		return int(w)
	}
	return 1
}

func (p *transportPolicy) bestDirectPriority() (int, bool) {
	if p == nil {
		return 0, false
	}
	best := math.MaxInt
	for _, r := range p.rules {
		if r.Transport.IsDirect() && p.allowedDirect[r.Transport] && int(r.Priority) < best {
			best = int(r.Priority)
		}
	}
	return best, best != math.MaxInt
}

func (p *transportPolicy) matchPath(pk wire.PathKey) (prio int, weight int, ok bool) {
	if p == nil || !pk.Valid() {
		return 0, 0, false
	}

	if pk.Transport.IsDirect() {
		if !p.allowedDirect[pk.Transport] {
			return 0, 0, false
		}
		bestSpecPrio, bestSpecWeight, foundSpec := 0, 0, false
		bestWildPrio, bestWildWeight, foundWild := 0, 0, false
		for _, r := range p.rules {
			if r.Transport != pk.Transport {
				continue
			}
			if r.Bind.IsValid() {
				if !pk.Local.IsValid() {
					if !foundWild || int(r.Priority) < bestWildPrio {
						bestWildPrio, bestWildWeight, foundWild = int(r.Priority), int(r.Weight), true
					}
					continue
				}
				matched := false
				if r.Bind.Port() == 0 {
					matched = pk.Local.Addr() == r.Bind.Addr()
				} else {
					matched = pk.Local == r.Bind
				}
				if matched && (!foundSpec || int(r.Priority) < bestSpecPrio) {
					bestSpecPrio, bestSpecWeight, foundSpec = int(r.Priority), int(r.Weight), true
				}
			} else if !foundWild || int(r.Priority) < bestWildPrio {
				bestWildPrio, bestWildWeight, foundWild = int(r.Priority), int(r.Weight), true
			}
		}
		if foundSpec {
			return bestSpecPrio, bestSpecWeight, true
		}
		if foundWild {
			return bestWildPrio, bestWildWeight, true
		}
		return 0, 0, false
	}

	if pk.Transport == wire.TransportRelay {
		bestExactPrio, bestExactWeight, foundExact := 0, 0, false
		bestWildPrio, bestWildWeight, foundWild := 0, 0, false
		for _, r := range p.rules {
			if r.Transport != wire.TransportRelay {
				continue
			}
			if r.Relay.Len > 0 {
				if r.Relay == pk.Relay && (!foundExact || int(r.Priority) < bestExactPrio) {
					bestExactPrio, bestExactWeight, foundExact = int(r.Priority), int(r.Weight), true
				}
			} else if !foundWild || int(r.Priority) < bestWildPrio {
				bestWildPrio, bestWildWeight, foundWild = int(r.Priority), int(r.Weight), true
			}
		}
		if foundExact {
			return bestExactPrio, bestExactWeight, true
		}
		if foundWild {
			return bestWildPrio, bestWildWeight, true
		}
		if p.allowPeerRelay {
			return peerReflexiveRelayPri, 1, true
		}
	}
	return 0, 0, false
}

func (t *Tracker) Allows(tr wire.Transport) bool {
	return slices.Contains(t.policy.Load().transports, tr)
}

func (t *Tracker) Schedule() wire.ScheduleMode {
	return t.policy.Load().schedule
}

func (t *Tracker) RedundantPaths() int {
	return t.policy.Load().redundantPaths
}

// RelaySubordinate reports whether an allowed direct transport rule has strictly higher priority than chain.
func (t *Tracker) RelaySubordinate(chain wire.RelayChain) bool {
	pol := t.policy.Load()
	directPrio, okDirect := pol.bestDirectPriority()
	if !okDirect {
		return false
	}
	relayPrio, _, okRelay := pol.matchPath(wire.RelayPath(chain))
	if !okRelay {
		return true
	}
	return relayPrio > directPrio
}

// SetPathRules configures sovereign per-path priority tiers, weights, bind filters, and relay chains.
func (t *Tracker) SetPathRules(rules []PathRule, schedule wire.ScheduleMode, redundantPaths int, allowPeerRelay bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.localPolicy = newRulePolicy(rules, schedule, redundantPaths, allowPeerRelay)
	t.policy.Store(t.localPolicy)
	if t.primary.Valid() {
		t.rebuildPlanLocked()
	}
}

// RestrictRemoteTransports intersects direct transports with the remote peer's Offer/Answer
// while preserving local outbound schedule, priorities, weights, and relay rules.
func (t *Tracker) RestrictRemoteTransports(remote []wire.Transport) ([]wire.Transport, bool) {
	if !validTransports(remote) {
		return nil, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	pol, ok := t.localPolicy.cloneWithDirectFilter(remote)
	if !ok {
		return nil, false
	}
	t.policy.Store(pol)
	if t.primary.Valid() {
		t.rebuildPlanLocked()
	}
	return slices.Clone(pol.transports), true
}

func (t *Tracker) NormalizeCandidates(in []wire.Candidate) []wire.Candidate {
	out := in[:0]
	type candidateKey struct {
		transport wire.Transport
		endpoint  netip.AddrPort
	}
	pol := t.policy.Load()
	rankOf := func(tr wire.Transport) int {
		for i, c := range pol.transports {
			if c == tr {
				return i
			}
		}
		return len(pol.transports) + int(tr)
	}
	index := make(map[candidateKey]int, len(in))
	for _, c := range in {
		c = c.Normalize()
		if !c.Valid() || !pol.allowedDirect[c.Transport] {
			continue
		}
		key := candidateKey{transport: c.Transport, endpoint: c.Endpoint}
		if i, ok := index[key]; ok {
			if iceTypePref(c.Origin) > iceTypePref(out[i].Origin) {
				out[i].Origin = c.Origin
			}
			continue
		}
		index[key] = len(out)
		out = append(out, c)
	}
	slices.SortStableFunc(out, func(a, b wire.Candidate) int {
		return rankOf(a.Transport) - rankOf(b.Transport)
	})
	clear(in[len(out):])
	return out
}

func normalizeTransports(in []wire.Transport) []wire.Transport {
	if len(in) == 0 {
		return []wire.Transport{wire.TransportUDP, wire.TransportTCP}
	}
	out := make([]wire.Transport, 0, len(in))
	seen := make(map[wire.Transport]bool, len(in))
	for _, tr := range in {
		if !tr.Valid() || seen[tr] {
			continue
		}
		seen[tr] = true
		out = append(out, tr)
	}
	if len(out) == 0 {
		return []wire.Transport{wire.TransportUDP, wire.TransportTCP}
	}
	return out
}

func validTransports(in []wire.Transport) bool {
	if len(in) == 0 {
		return false
	}
	seen := make(map[wire.Transport]bool, len(in))
	for _, tr := range in {
		if !tr.Valid() || seen[tr] {
			return false
		}
		seen[tr] = true
	}
	return true
}

func (t *Tracker) transportRank(tr wire.Transport) int {
	transports := t.policy.Load().transports
	for rank, c := range transports {
		if c == tr {
			return rank
		}
	}
	return len(transports) + int(tr)
}

func (t *Tracker) prefers(a, b wire.Transport) bool {
	return t.transportRank(a) < t.transportRank(b)
}

func (t *Tracker) pathPriorityWeight(pk wire.PathKey) (prio int, weight int, ok bool) {
	return t.policy.Load().matchPath(pk)
}

func (t *Tracker) strictlyHigherTier(a, b wire.PathKey) bool {
	pa, _, oka := t.pathPriorityWeight(a)
	pb, _, okb := t.pathPriorityWeight(b)
	if !oka {
		return false
	}
	if !okb {
		return true
	}
	return pa < pb
}

func (t *Tracker) prefersPath(a, b wire.PathKey) bool {
	pa, _, oka := t.pathPriorityWeight(a)
	pb, _, okb := t.pathPriorityWeight(b)
	if !oka {
		return false
	}
	if !okb {
		return true
	}
	if pa != pb {
		return pa < pb
	}
	return t.prefers(a.Transport, b.Transport)
}
