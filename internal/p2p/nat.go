package p2p

import (
	"net/netip"

	"github.com/hyunel/natfwd/internal/wire"
)

// --- NAT Mapping Classification ---

type Mapping int

const (
	MappingUnknown Mapping = iota
	MappingEndpointIndependent
	MappingAddressDependent
	MappingAddressAndPortDependent
)

func (m Mapping) String() string {
	switch m {
	case MappingEndpointIndependent:
		return "endpoint-independent"
	case MappingAddressDependent:
		return "address-dependent"
	case MappingAddressAndPortDependent:
		return "address-and-port-dependent"
	default:
		return "unknown"
	}
}

func (m Mapping) Punchable() bool {
	return m == MappingEndpointIndependent || m == MappingUnknown
}

func ClassifyMapping(obs map[netip.AddrPort]netip.AddrPort) Assessment[Mapping] {
	var best Assessment[Mapping]
	family := make(map[netip.AddrPort]netip.AddrPort, len(obs))
	for _, want6 := range [...]bool{false, true} {
		clear(family)
		for dst, mapped := range obs {
			if !dst.IsValid() || !mapped.IsValid() {
				continue
			}
			uDst := netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
			uMap := netip.AddrPortFrom(mapped.Addr().Unmap(), mapped.Port())
			if !uDst.Addr().Is4() == want6 {
				family[uDst] = uMap
			}
		}
		if len(family) == 0 {
			continue
		}
		a := classifyFamily(family)
		if best.Value == MappingUnknown || preferMapping(a, best) {
			best = a
		}
	}
	if best.Value == MappingUnknown {
		return estimated(MappingEndpointIndependent, priorIndependentNoEvidence,
			"no hub answered, so nothing was observed about this NAT at all")
	}
	return best
}

func preferMapping(cand, cur Assessment[Mapping]) bool {
	if cand.Value == cur.Value {
		return cand.Probability > cur.Probability
	}
	// Do not let an unverified single-vantage guess override a measured result.
	if cur.Certain() && cand.Probability <= priorIndependentNoEvidence {
		return false
	}
	return cand.Value < cur.Value
}

type hostEvidence struct {
	mapping netip.AddrPort
	ports   int
}

func classifyFamily(obs map[netip.AddrPort]netip.AddrPort) Assessment[Mapping] {
	byHost := make(map[netip.Addr]hostEvidence, len(obs))
	for destination, mapping := range obs {
		host := destination.Addr().Unmap()
		h, seen := byHost[host]
		if seen && h.mapping != mapping {
			return measured(MappingAddressAndPortDependent)
		}
		h.mapping = mapping
		h.ports++
		byHost[host] = h
	}

	var first netip.AddrPort
	sameEverywhere, portEvidence := true, false
	for _, h := range byHost {
		if !first.IsValid() {
			first = h.mapping
		} else if h.mapping != first {
			sameEverywhere = false
		}
		portEvidence = portEvidence || h.ports > 1
	}
	addressEvidence := len(byHost) > 1

	if !sameEverywhere {
		if portEvidence {
			return measured(MappingAddressDependent)
		}
		return estimated(MappingAddressAndPortDependent, priorPortDependentNoPortEvidence,
			"the mapping differs per hub address, but no address answered on two ports")
	}

	switch {
	case addressEvidence && portEvidence:
		return measured(MappingEndpointIndependent)
	case addressEvidence:
		return estimated(MappingEndpointIndependent, priorIndependentNoPortEvidence,
			"every hub address saw the same mapping, but none answered on two ports")
	case portEvidence:
		return estimated(MappingEndpointIndependent, priorIndependentNoAddressEvidence,
			"one hub address saw the same mapping on two ports, but no second address answered")
	default:
		return estimated(MappingEndpointIndependent, priorIndependentNoEvidence,
			"only one vantage point answered")
	}
}

// --- NAT Filtering Classification ---

type Filtering int

const (
	FilteringUnknown Filtering = iota
	FilteringEndpointIndependent
	FilteringAddressDependent
	FilteringAddressAndPortDependent
)

func (f Filtering) String() string {
	switch f {
	case FilteringEndpointIndependent:
		return "endpoint-independent"
	case FilteringAddressDependent:
		return "address-dependent"
	case FilteringAddressAndPortDependent:
		return "address-and-port-dependent"
	default:
		return "unknown"
	}
}

type FilterProbe struct {
	Via                netip.AddrPort
	Want               wire.ProbeWant
	Landed, Dispatched int
	Refused            bool
	Reason             wire.ProbeReason
}

type probeVerdict int

const (
	probeSilent probeVerdict = iota
	probeRefusedByHub
	probeBlocked
	probePassed
)

func (p FilterProbe) outcome() (probeVerdict, int) {
	switch {
	case p.Landed > 0:
		return probePassed, p.Landed
	case p.Refused:
		return probeRefusedByHub, 0
	case p.Dispatched > 0:
		return probeBlocked, p.Dispatched
	default:
		return probeSilent, 0
	}
}

type filteringEvidence struct {
	port, addr             probeVerdict
	portRounds, addrRounds int
	addrReason             wire.ProbeReason
}

func ClassifyFiltering(probes []FilterProbe) Assessment[Filtering] {
	var best Assessment[Filtering]
	for _, want6 := range [...]bool{false, true} {
		ev, ok := gatherFiltering(probes, want6)
		if !ok {
			continue
		}
		a := ev.assess()
		if best.Value == FilteringUnknown || preferFiltering(a, best) {
			best = a
		}
	}
	if best.Value == FilteringUnknown {
		return estimated(FilteringAddressAndPortDependent, priorFilterPortDependentNoProbes,
			"no hub answered a filtering probe")
	}
	return best
}

func preferFiltering(cand, cur Assessment[Filtering]) bool {
	if cand.Value == cur.Value {
		return cand.Probability > cur.Probability
	}
	if cur.Certain() && cand.Probability <= priorFilterPortDependentNoProbes {
		return false
	}
	return cand.Value < cur.Value
}

func gatherFiltering(probes []FilterProbe, want6 bool) (filteringEvidence, bool) {
	var ev filteringEvidence
	seen := false
	for _, p := range probes {
		if !p.Via.IsValid() || p.Via.Addr().Unmap().Is4() == want6 {
			continue
		}
		seen = true
		verdict, rounds := p.outcome()
		switch p.Want {
		case wire.ProbeFromPort:
			if verdict > ev.port {
				ev.port, ev.portRounds = verdict, rounds
			} else if verdict == ev.port {
				ev.portRounds += rounds
			}
		case wire.ProbeFromAddr:
			if verdict > ev.addr {
				ev.addr, ev.addrRounds = verdict, rounds
			} else if verdict == ev.addr {
				ev.addrRounds += rounds
			}
			if verdict == probeRefusedByHub && ev.addrReason == wire.ProbeReasonNone {
				ev.addrReason = p.Reason
			}
		}
	}
	return ev, seen
}

func (ev filteringEvidence) assess() Assessment[Filtering] {
	switch {
	case ev.addr == probePassed:
		return measured(FilteringEndpointIndependent)
	case ev.port == probeBlocked:
		return estimated(FilteringAddressAndPortDependent, blocked(ev.portRounds),
			"probes from an unused port were dispatched and never arrived")
	case ev.port == probePassed && ev.addr == probeBlocked:
		return estimated(FilteringAddressDependent, blocked(ev.addrRounds),
			"unused-port probe passed while unused-address probes never arrived")
	case ev.port == probePassed:
		return estimated(FilteringAddressDependent, priorFilterAddressDependent,
			refusalBasis(ev.addrReason))
	default:
		return estimated(FilteringAddressAndPortDependent, priorFilterPortDependentNoProbes,
			"the hub did not answer the filtering probes")
	}
}

func refusalBasis(reason wire.ProbeReason) string {
	switch reason {
	case wire.ProbeReasonNoSpareAddr:
		return "an unused port got through, but this node already used every hub address"
	case wire.ProbeReasonNoSpareSocket:
		return "an unused port got through, but the hub has no unadvertised socket on a second address"
	default:
		return "an unused port got through, but no unused-address probe completed"
	}
}

// --- Diagnosis Report ---

type Vantage struct {
	Hub      netip.AddrPort
	Observed netip.AddrPort
	Answered bool
}

type Diagnosis struct {
	WAN       netip.AddrPort
	Mapping   Assessment[Mapping]
	Filtering Assessment[Filtering]
	Vantages  []Vantage
	Reachable int
	Total     int
}

func (d Diagnosis) Verdict() string {
	if d.Reachable == 0 {
		return "no hub answered - check hub addresses, keys, and UDP reachability"
	}
	var mapping string
	switch d.Mapping.Value {
	case MappingEndpointIndependent:
		mapping = "one mapping serves every destination, so the hub-reported address is directly usable"
	case MappingAddressDependent:
		mapping = "mapping changes per destination host, so a peer needs prediction unless it is cone"
	case MappingAddressAndPortDependent:
		mapping = "mapping changes per destination host and port, so direct paths need a cone peer or port prediction"
	default:
		mapping = "mapping behaviour could not be narrowed down"
	}
	var filtering string
	switch d.Filtering.Value {
	case FilteringEndpointIndependent:
		filtering = "any host may reach an open mapping"
	case FilteringAddressDependent:
		filtering = "reaching the peer's address once admits replies from any port"
	case FilteringAddressAndPortDependent:
		filtering = "only the exact endpoint sent to is admitted, requiring simultaneous punching"
	default:
		filtering = "filtering behaviour could not be narrowed down"
	}
	return mapping + "; " + filtering
}
