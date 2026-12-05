package p2p_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/hyunel/natfwd/internal/p2p"
	"github.com/hyunel/natfwd/internal/transport"
	"github.com/hyunel/natfwd/internal/wire"
)

func TestClassifyMappingAndDualStack(t *testing.T) {
	obs := map[netip.AddrPort]netip.AddrPort{
		netip.MustParseAddrPort("203.0.113.10:10000"): netip.MustParseAddrPort("198.51.100.1:40001"),
		netip.MustParseAddrPort("203.0.113.10:10001"): netip.MustParseAddrPort("198.51.100.1:40002"),
		netip.MustParseAddrPort("[2001:db8::1]:10000"): netip.MustParseAddrPort("[2001:db8::2]:40001"),
	}
	a := p2p.ClassifyMapping(obs)
	if a.Value != p2p.MappingAddressAndPortDependent || !a.Certain() {
		t.Fatalf("got %s (certain=%v), want measured symmetric", a, a.Certain())
	}

	obs2 := map[netip.AddrPort]netip.AddrPort{
		netip.MustParseAddrPort("[::ffff:203.0.113.10]:10000"): netip.MustParseAddrPort("198.51.100.1:40001"),
		netip.MustParseAddrPort("203.0.113.10:10001"):          netip.MustParseAddrPort("[::ffff:198.51.100.1]:40001"),
		netip.MustParseAddrPort("203.0.113.11:10000"):          netip.MustParseAddrPort("198.51.100.1:40001"),
	}
	a2 := p2p.ClassifyMapping(obs2)
	if a2.Value != p2p.MappingEndpointIndependent || !a2.Certain() {
		t.Fatalf("got %s, want measured endpoint-independent", a2)
	}
}

func TestClassifyFilteringConfidence(t *testing.T) {
	probes := []p2p.FilterProbe{
		{Via: netip.MustParseAddrPort("203.0.113.10:10000"), Want: wire.ProbeFromPort, Landed: 1, Dispatched: 1},
		{Via: netip.MustParseAddrPort("203.0.113.10:10000"), Want: wire.ProbeFromAddr, Dispatched: 20},
	}
	a := p2p.ClassifyFiltering(probes)
	if a.Value != p2p.FilteringAddressDependent {
		t.Fatalf("got %s, want address-dependent", a.Value)
	}
	if a.Certain() {
		t.Fatalf("blocked filtering must remain estimated, got p=%v", a.Probability)
	}
}

func TestPredictCandidatesNoisyAndWraparound(t *testing.T) {
	host := netip.MustParseAddr("198.51.100.1")
	cands := []wire.Candidate{
		{Transport: wire.TransportUDP, Origin: wire.OriginReflected, Endpoint: netip.AddrPortFrom(host, 65532)},
		{Transport: wire.TransportUDP, Origin: wire.OriginReflected, Endpoint: netip.AddrPortFrom(host, 65532)},
		{Transport: wire.TransportUDP, Origin: wire.OriginReflected, Endpoint: netip.AddrPortFrom(host, 65534)},
	}
	preds := p2p.PredictCandidates(cands, 32)
	if len(preds) != 32 {
		t.Fatalf("got %d predictions, want 32", len(preds))
	}
	wrapped := false
	for _, p := range preds {
		if p.Endpoint.Port() == 1024 || p.Endpoint.Port() == 1025 {
			wrapped = true
		}
	}
	if !wrapped {
		t.Fatalf("expected wraparound near 1024 in %v", preds)
	}
}

func TestControllerDoesNotDowngradeUDPOnFollowerTCPPing(t *testing.T) {
	tr := p2p.NewTracker(p2p.Controller, wire.TransportUDP, wire.TransportTCP)
	now := time.Now()

	udp := wire.UDPWithLocal(netip.MustParseAddrPort("10.0.0.1:5000"), netip.MustParseAddrPort("10.0.0.2:5000"))
	tcp := wire.PathKey{Transport: wire.TransportTCP, Local: netip.MustParseAddrPort("10.0.0.1:5000"), Remote: netip.MustParseAddrPort("10.0.0.2:5000")}

	d := tr.OnHandshake(udp, now)
	if !d.ActiveChanged || d.Current != udp {
		t.Fatalf("expected UDP active, got %+v", d)
	}

	d2 := tr.OnPathPing(tcp, p2p.ProbeCheck, now.Add(10*time.Millisecond))
	if d2.Probe != nil {
		d3 := tr.OnPathPong(tcp, d2.Probe.Token, now.Add(20*time.Millisecond))
		if d3.ActiveChanged && d3.Current == tcp {
			t.Fatal("controller downgraded preferred UDP to TCP on routine ProbeCheck")
		}
	}
	cur, ok := tr.Current()
	if !ok || cur != udp {
		t.Fatalf("active path = %+v, want UDP", cur)
	}
}

func TestHitlessWarmStandbyFailoverAndParallelRecovery(t *testing.T) {
	tr := p2p.NewTracker(p2p.Controller, wire.TransportUDP, wire.TransportTCP)
	now := time.Now()

	p1 := wire.UDPWithLocal(netip.MustParseAddrPort("10.0.1.1:5000"), netip.MustParseAddrPort("10.0.1.2:5000"))
	p2 := wire.UDPWithLocal(netip.MustParseAddrPort("10.0.2.1:5001"), netip.MustParseAddrPort("10.0.2.2:5001"))

	tr.OnHandshake(p1, now)
	d2 := tr.OnHandshake(p2, now.Add(5*time.Millisecond))
	if d2.Probe != nil {
		tr.OnPathPong(p2, d2.Probe.Token, now.Add(15*time.Millisecond))
	}

	df := tr.OnPathDown(p1, now.Add(100*time.Millisecond))
	if !df.ActiveChanged || df.Current != p2 || df.Recovering {
		t.Fatalf("expected instant hitless failover to p2, got %+v", df)
	}
	if cur, ok := tr.Current(); !ok || cur != p2 {
		t.Fatalf("current = %+v, want p2", cur)
	}
}

func TestMultipathSchedulingModes(t *testing.T) {
	p1 := wire.UDPWithLocal(netip.MustParseAddrPort("10.0.1.1:5000"), netip.MustParseAddrPort("10.0.1.2:5000"))
	p2 := wire.UDPWithLocal(netip.MustParseAddrPort("10.0.2.1:5001"), netip.MustParseAddrPort("10.0.2.2:5001"))
	now := time.Now()

	t.Run("lowest-latency", func(t *testing.T) {
		tr := p2p.NewTracker(p2p.Controller)
		tr.SetPathRules([]p2p.PathRule{{Transport: wire.TransportUDP}}, wire.ScheduleLowestLatency, 2, false)
		d1 := tr.OnHandshake(p1, now)
		tr.OnPathPong(p1, d1.Probe.Token, now.Add(80*time.Millisecond))
		d2 := tr.OnHandshake(p2, now.Add(100*time.Millisecond))
		tr.OnPathPong(p2, d2.Probe.Token, now.Add(102*time.Millisecond))

		_, probes := tr.TickMaintenance(now.Add(3*time.Second), 1*time.Second, 2*time.Second)
		for _, pr := range probes {
			if pr.Path == p2 {
				d := tr.OnPathPong(p2, pr.Token, now.Add(3*time.Second+2*time.Millisecond))
				if !d.ActiveChanged || d.Current != p2 {
					t.Fatalf("expected lowest-latency switch to p2, got %+v", d)
				}
			}
		}
	})

	t.Run("per-flow-and-redundant", func(t *testing.T) {
		tr := p2p.NewTracker(p2p.Controller)
		tr.SetPathRules([]p2p.PathRule{{Transport: wire.TransportUDP}}, wire.SchedulePerFlow, 2, false)
		tr.OnHandshake(p1, now)
		d2 := tr.OnHandshake(p2, now.Add(time.Millisecond))
		if len(tr.Plan().Active) != 1 || !tr.Plan().AllowsData(p2) {
			t.Fatalf("unconfirmed secondary path should be RX-allowed only: active=%d allows=%v", len(tr.Plan().Active), tr.Plan().AllowsData(p2))
		}
		tr.OnPathPong(p2, d2.Probe.Token, now.Add(3*time.Millisecond))

		plan := tr.Plan()
		seen := map[wire.PathKey]int{}
		for f := uint16(0); f < 64; f++ {
			k, ok := plan.Pick(f)
			if !ok {
				t.Fatal("Pick failed")
			}
			if k2, _ := plan.Pick(f); k2 != k {
				t.Fatalf("flow %d not sticky", f)
			}
			seen[k]++
		}
		if seen[p1] == 0 || seen[p2] == 0 {
			t.Fatalf("per-flow did not distribute across both paths: %v", seen)
		}
		var dup [2]wire.PathKey
		got := plan.PickRedundant(dup[:0])
		if len(got) != 2 {
			t.Fatalf("PickRedundant returned %d paths, want 2", len(got))
		}
	})
}

func TestUnvalidatedProbingPathNeverPromotedToStandby(t *testing.T) {
	tr := p2p.NewTracker(p2p.Follower, wire.TransportUDP, wire.TransportTCP)
	now := time.Now()

	deadUDP := wire.UDPWithLocal(netip.MustParseAddrPort("10.20.1.2:42001"), netip.MustParseAddrPort("10.10.1.2:41001"))
	tcp := wire.PathKey{Transport: wire.TransportTCP, Local: netip.MustParseAddrPort("10.20.1.2:42001"), Remote: netip.MustParseAddrPort("198.51.100.11:41001")}

	tr.RecordAttempts([]wire.PathKey{deadUDP})
	tr.OnHandshake(tcp, now.Add(10*time.Millisecond))

	d := tr.OnPathDown(tcp, now.Add(time.Second))
	if d.ActiveChanged || d.Current == deadUDP {
		t.Fatalf("failed over to unvalidated path: %+v", d)
	}
	if !d.ActiveLost || d.Recovering {
		t.Fatalf("expected ActiveLost without recovery on dead candidate, got %+v", d)
	}
}

func TestICEChecklistAndPeerReflexiveDiscovery(t *testing.T) {
	tr := p2p.NewTracker(p2p.Controller, wire.TransportUDP, wire.TransportTCP)
	now := time.Now()

	locals := []netip.AddrPort{
		netip.MustParseAddrPort("10.0.1.2:40001"),
		netip.MustParseAddrPort("10.0.2.2:40002"),
	}
	remotes := []wire.Candidate{
		{Transport: wire.TransportUDP, Origin: wire.OriginReflected, Endpoint: netip.MustParseAddrPort("198.51.100.2:42000")},
		{Transport: wire.TransportUDP, Origin: wire.OriginHost, Endpoint: netip.MustParseAddrPort("10.20.1.2:42000")},
		{Transport: wire.TransportUDP, Origin: wire.OriginPredicted, Endpoint: netip.MustParseAddrPort("198.51.100.2:42001")},
	}
	tr.SetKnownCandidates(remotes, nil)

	list := tr.BuildChecklist(transport.BindAddrs(locals...), remotes, wire.TransportUDP)
	if len(list) != 6 {
		t.Fatalf("checklist len = %d, want 6", len(list))
	}
	if list[0].Origin != wire.OriginHost || list[len(list)-1].Origin != wire.OriginPredicted {
		t.Fatalf("unexpected ICE priority order: first=%v last=%v", list[0].Origin, list[len(list)-1].Origin)
	}

	prflx := wire.UDPWithLocal(locals[0], netip.MustParseAddrPort("198.51.100.99:55555"))
	d := tr.OnHandshake(prflx, now)
	if !d.ActiveChanged || d.Probe == nil || d.Probe.Token < 1000 {
		t.Fatalf("expected prflx active with random 64-bit challenge token, got %+v", d)
	}
	snaps := tr.SnapshotPaths()
	if len(snaps) != 1 || snaps[0].Origin != wire.OriginPeerReflexive {
		t.Fatalf("expected OriginPeerReflexive snapshot, got %+v", snaps)
	}
}

func TestDedupWindowAndWrap(t *testing.T) {
	var d p2p.Dedup
	if !d.Accept(65534) || d.Accept(65534) {
		t.Fatal("first accept or duplicate reject failed")
	}
	if !d.Accept(65535) || !d.Accept(0) || !d.Accept(1) {
		t.Fatal("uint16 wraparound failed")
	}
	if d.Accept(65535) || d.Accept(0) {
		t.Fatal("duplicate after wrap accepted")
	}
	if !d.Accept(65533) || d.Accept(65533) {
		t.Fatal("in-window out-of-order failed")
	}
	// Within 4032-packet RFC 6479 window: 1 - 537 (mod 65536) = 65000, and 1 - 4000 (mod 65536) = 61537.
	if !d.Accept(65000) || d.Accept(65000) {
		t.Fatal("537-behind out-of-order within 4032 window failed")
	}
	if !d.Accept(61537) || d.Accept(61537) {
		t.Fatal("4000-behind out-of-order within 4032 window failed")
	}
	// Beyond 4032-packet window: 1 - 5537 (mod 65536) = 60000 -> must be rejected.
	if d.Accept(60000) {
		t.Fatal("stale sequence beyond 4032-packet window accepted")
	}
}

func TestMultipathProbeLossDegradationAndQuarantine(t *testing.T) {
	tr := p2p.NewTracker(p2p.Controller)
	tr.SetPathRules([]p2p.PathRule{{Transport: wire.TransportUDP}}, wire.SchedulePerFlow, 2, false)
	now := time.Now()
	p1 := wire.UDPWithLocal(netip.MustParseAddrPort("10.0.1.1:5000"), netip.MustParseAddrPort("10.0.1.2:5000"))
	p2 := wire.UDPWithLocal(netip.MustParseAddrPort("10.0.2.1:5001"), netip.MustParseAddrPort("10.0.2.2:5001"))

	d1 := tr.OnHandshake(p1, now)
	tr.OnPathPong(p1, d1.Probe.Token, now.Add(10*time.Millisecond))
	d2 := tr.OnHandshake(p2, now.Add(15*time.Millisecond))
	tr.OnPathPong(p2, d2.Probe.Token, now.Add(25*time.Millisecond))
	if len(tr.Plan().Active) != 2 {
		t.Fatalf("want 2 active paths, got %d", len(tr.Plan().Active))
	}

	// Simulate p2 losing 3 consecutive heartbeat probes while p1 answers all probes.
	cur := now.Add(3 * time.Second)
	for miss := 1; miss <= 3; miss++ {
		_, probes := tr.TickMaintenance(cur, 1*time.Second, 3*time.Second)
		for _, pr := range probes {
			if pr.Path == p1 {
				tr.OnPathPong(p1, pr.Token, cur.Add(10*time.Millisecond))
			}
			// Drop p2's pong!
		}
		// Advance past 4*SRTT (minProbeTimeout = 500ms) so p2's probe times out.
		cur = cur.Add(600 * time.Millisecond)
		tr.TickMaintenance(cur, 1*time.Second, 3*time.Second)

		snaps := tr.SnapshotPaths()
		var p2State p2p.PathState
		for _, s := range snaps {
			if s.Path == p2 {
				p2State = s.State
			}
		}
		switch miss {
		case 1:
			if p2State != p2p.PathActive {
				t.Fatalf("after 1 miss p2 state = %s, want active", p2State)
			}
		case 2:
			if p2State != p2p.PathDegraded {
				t.Fatalf("after 2 misses p2 state = %s, want degraded", p2State)
			}
			if len(tr.Plan().Active) != 1 || tr.Plan().Active[0].Key != p1 {
				t.Fatalf("degraded p2 must be excluded from multi-active plan: %+v", tr.Plan().Active)
			}
		case 3:
			if p2State != p2p.PathUnavailable {
				t.Fatalf("after 3 misses p2 state = %s, want unavailable", p2State)
			}
		}
		cur = cur.Add(2 * time.Second)
	}
}

func TestMultipathLatencyJitterHysteresisAndHoldDown(t *testing.T) {
	tr := p2p.NewTracker(p2p.Controller)
	tr.SetPathRules([]p2p.PathRule{{Transport: wire.TransportUDP}}, wire.ScheduleLowestLatency, 2, false)
	now := time.Now()
	p1 := wire.UDPWithLocal(netip.MustParseAddrPort("10.0.1.1:5000"), netip.MustParseAddrPort("10.0.1.2:5000"))
	p2 := wire.UDPWithLocal(netip.MustParseAddrPort("10.0.2.1:5001"), netip.MustParseAddrPort("10.0.2.2:5001"))

	d1 := tr.OnHandshake(p1, now)
	tr.OnPathPong(p1, d1.Probe.Token, now.Add(40*time.Millisecond))
	d2 := tr.OnHandshake(p2, now.Add(50*time.Millisecond))
	tr.OnPathPong(p2, d2.Probe.Token, now.Add(88*time.Millisecond)) // 38ms vs 40ms -> within 5ms/15% hysteresis

	// 1. After hold-down (2.5s), small latency difference (38ms vs 40ms) MUST NOT trigger switch.
	t1 := now.Add(2500 * time.Millisecond)
	_, probes := tr.TickMaintenance(t1, 1*time.Second, 3*time.Second)
	for _, pr := range probes {
		rtt := 40 * time.Millisecond
		if pr.Path == p2 {
			rtt = 38 * time.Millisecond
		}
		if d := tr.OnPathPong(pr.Path, pr.Token, t1.Add(rtt)); d.ActiveChanged {
			t.Fatalf("hysteresis failed: switched on tiny 2ms difference: %+v", d)
		}
	}

	// 2. Inject heavy jitter on p1 (alternating 15ms / 150ms) while p2 stays flat at 20ms.
	cur := t1.Add(2500 * time.Millisecond)
	switched := false
	var switchedAt time.Time
	for round := range 6 {
		_, probes = tr.TickMaintenance(cur, 1*time.Second, 3*time.Second)
		for _, pr := range probes {
			rtt := 20 * time.Millisecond
			if pr.Path == p1 {
				if round%2 == 0 {
					rtt = 150 * time.Millisecond
				} else {
					rtt = 15 * time.Millisecond
				}
			}
			if d := tr.OnPathPong(pr.Path, pr.Token, cur.Add(rtt)); d.ActiveChanged && d.Current == p2 {
				switched = true
				switchedAt = cur.Add(rtt)
			}
		}
		if switched {
			break
		}
		cur = cur.Add(2200 * time.Millisecond)
	}
	if !switched {
		t.Fatal("expected lowest-latency mode to migrate away from high-jitter p1 to stable p2")
	}

	// 3. Immediately after switching to p2 (inside 2s hold-down), even a 1ms p1 must NOT steal primary back.
	inHoldDown := switchedAt.Add(500 * time.Millisecond)
	tr.ScheduleHeartbeat(inHoldDown)
	_, probes = tr.TickMaintenance(inHoldDown, 500*time.Millisecond, 3*time.Second)
	for _, pr := range probes {
		if pr.Path == p1 {
			if d := tr.OnPathPong(p1, pr.Token, inHoldDown.Add(time.Millisecond)); d.ActiveChanged {
				t.Fatalf("hold-down violated: switched immediately back to p1: %+v", d)
			}
		}
	}
}

func TestMultipathTotalBlackoutParallelRecoveryAndTimeout(t *testing.T) {
	p1 := wire.UDPWithLocal(netip.MustParseAddrPort("10.0.1.1:5000"), netip.MustParseAddrPort("10.0.1.2:5000"))
	p2 := wire.UDPWithLocal(netip.MustParseAddrPort("10.0.2.1:5001"), netip.MustParseAddrPort("10.0.2.2:5001"))

	t.Run("recovers-via-parallel-probe", func(t *testing.T) {
		tr := p2p.NewTracker(p2p.Controller, wire.TransportUDP)
		now := time.Now()
		tr.OnHandshake(p1, now)
		d2 := tr.OnHandshake(p2, now.Add(time.Millisecond))
		tr.OnPathPong(p2, d2.Probe.Token, now.Add(2*time.Millisecond))

		// Let p2 go stale (>2*keepalive), while p1 dies due to silence (>3*keepalive).
		tDown := now.Add(4 * time.Second)
		dec, probes := tr.TickMaintenance(tDown, 1*time.Second, 2*time.Second)
		if !dec.ActiveLost || !dec.Recovering || len(probes) == 0 {
			t.Fatalf("expected parallel recovery probes on stale standby, got dec=%+v probes=%d", dec, len(probes))
		}
		// p2 answers recovery probe -> restores established seamlessly (BecameEstablished=false).
		recDec := tr.OnPathPong(p2, probes[0].Token, tDown.Add(20*time.Millisecond))
		if !recDec.ActiveChanged || recDec.Current != p2 || recDec.BecameEstablished {
			t.Fatalf("unexpected recovery decision: %+v", recDec)
		}
	})

	t.Run("recovery-timeout-signals-reestablish", func(t *testing.T) {
		tr := p2p.NewTracker(p2p.Controller, wire.TransportUDP)
		now := time.Now()
		tr.OnHandshake(p1, now)
		d2 := tr.OnHandshake(p2, now.Add(time.Millisecond))
		tr.OnPathPong(p2, d2.Probe.Token, now.Add(2*time.Millisecond))

		tDown := now.Add(4 * time.Second)
		dec, _ := tr.TickMaintenance(tDown, 1*time.Second, 1*time.Second)
		if !dec.Recovering {
			t.Fatalf("expected Recovering=true, got %+v", dec)
		}
		// Mid-recovery tick emits retry probe.
		_, retryProbes := tr.TickMaintenance(tDown.Add(300*time.Millisecond), 1*time.Second, 1*time.Second)
		if len(retryProbes) == 0 {
			t.Fatal("expected periodic recovery probe retry")
		}
		// Past recoveryTimeout -> ActiveLost with Recovering=false.
		endDec, _ := tr.TickMaintenance(tDown.Add(1100*time.Millisecond), 1*time.Second, 1*time.Second)
		if !endDec.ActiveLost || endDec.Recovering {
			t.Fatalf("expected final ActiveLost after recovery timeout, got %+v", endDec)
		}
	})
}

func TestMultipathControllerNominationRetriesAndFollowerConvergence(t *testing.T) {
	ctrl := p2p.NewTracker(p2p.Controller, wire.TransportUDP, wire.TransportTCP)
	foll := p2p.NewTracker(p2p.Follower, wire.TransportUDP, wire.TransportTCP)
	now := time.Now()

	pUDP := wire.UDPWithLocal(netip.MustParseAddrPort("10.0.1.1:5000"), netip.MustParseAddrPort("10.0.1.2:5000"))
	pTCP := wire.PathKey{Transport: wire.TransportTCP, Local: netip.MustParseAddrPort("10.0.1.1:5000"), Remote: netip.MustParseAddrPort("10.0.1.2:5000")}

	d := ctrl.OnHandshake(pUDP, now)
	if d.Probe == nil || d.Probe.Mode != p2p.ProbeNominate {
		t.Fatalf("controller must emit initial nomination probe: %+v", d)
	}
	ctrl.ScheduleHeartbeat(now.Add(15 * time.Second))
	// If nomination is lost, controller retries every 250ms up to 3 times.
	retries := 0
	for step := 1; step <= 5; step++ {
		_, ps := ctrl.TickMaintenance(now.Add(time.Duration(step)*260*time.Millisecond), 15*time.Second, 3*time.Second)
		for _, pr := range ps {
			if pr.Mode == p2p.ProbeNominate {
				retries++
			}
		}
	}
	if retries != 3 {
		t.Fatalf("controller nomination retries = %d, want 3", retries)
	}

	// Follower starts on TCP, then switches immediately upon Controller's ProbeNominate on UDP.
	foll.OnHandshake(pTCP, now)
	fd := foll.OnPathPing(pUDP, p2p.ProbeNominate, now.Add(50*time.Millisecond))
	if !fd.ActiveChanged || fd.Current != pUDP {
		t.Fatalf("follower did not adopt controller-nominated path: %+v", fd)
	}
}

func TestMultipathWeightedDistributionAndDefaultRelayTier(t *testing.T) {
	kR, _ := wire.GenerateKey()
	cR, _ := wire.NewRelayChain(kR.Public().ID())
	tr := p2p.NewTracker(p2p.Controller)
	// Without explicit Priority, direct transports default to Tier 1 while Relay defaults to Tier 2 (standby).
	tr.SetPathRules([]p2p.PathRule{
		{Transport: wire.TransportUDP, Weight: 3},
		{Transport: wire.TransportTCP, Weight: 1},
		{Transport: wire.TransportRelay, Relay: cR, Weight: 5},
	}, wire.ScheduleWeighted, 2, true)
	eff, ok := tr.RestrictRemoteTransports([]wire.Transport{wire.TransportUDP, wire.TransportTCP})
	if !ok || len(eff) < 2 || !tr.RelaySubordinate(cR) {
		t.Fatalf("RestrictRemoteTransports = (%v, %v), RelaySubordinate=%v", eff, ok, tr.RelaySubordinate(cR))
	}

	now := time.Now()
	pUDP := wire.UDPWithLocal(netip.MustParseAddrPort("10.0.1.1:5000"), netip.MustParseAddrPort("10.0.1.2:5000"))
	pTCP := wire.PathKey{Transport: wire.TransportTCP, Local: netip.MustParseAddrPort("10.0.1.1:5000"), Remote: netip.MustParseAddrPort("10.0.1.2:5000")}
	pRel := wire.RelayPath(cR)
	tr.OnHandshake(pUDP, now)
	d2 := tr.OnHandshake(pTCP, now.Add(time.Millisecond))
	tr.OnPathPong(pTCP, d2.Probe.Token, now.Add(2*time.Millisecond))
	d3 := tr.OnHandshake(pRel, now.Add(3*time.Millisecond))
	tr.OnPathPong(pRel, d3.Probe.Token, now.Add(4*time.Millisecond))

	plan := tr.Plan()
	counts := map[wire.PathKey]int{}
	for i := range 400 {
		k, ok := plan.Pick(uint16(i))
		if !ok {
			t.Fatal("weighted Pick failed")
		}
		counts[k]++
	}
	// UDP:TCP = 3:1 (300:100), and Relay receives 0 outbound packets while Tier-1 direct paths are healthy!
	if counts[pUDP] != 300 || counts[pTCP] != 100 || counts[pRel] != 0 {
		t.Fatalf("weighted counts = UDP:%d TCP:%d Relay:%d, want 300:100:0", counts[pUDP], counts[pTCP], counts[pRel])
	}
}

func TestNATFilteringAndCandidateSelectionEdgeCases(t *testing.T) {
	// Endpoint-independent filtering (unused address passed).
	ei := p2p.ClassifyFiltering([]p2p.FilterProbe{
		{Via: netip.MustParseAddrPort("203.0.113.10:10000"), Want: wire.ProbeFromAddr, Landed: 1, Dispatched: 1},
	})
	if ei.Value != p2p.FilteringEndpointIndependent || !ei.Certain() {
		t.Fatalf("got %s, want measured endpoint-independent filtering", ei)
	}

	// Address-dependent mapping (differs by host, same across two ports of same host).
	ad := p2p.ClassifyMapping(map[netip.AddrPort]netip.AddrPort{
		netip.MustParseAddrPort("203.0.113.10:10000"): netip.MustParseAddrPort("198.51.100.1:40001"),
		netip.MustParseAddrPort("203.0.113.10:10001"): netip.MustParseAddrPort("198.51.100.1:40001"),
		netip.MustParseAddrPort("203.0.113.11:10000"): netip.MustParseAddrPort("198.51.100.1:40002"),
	})
	if ad.Value != p2p.MappingAddressDependent || !ad.Certain() {
		t.Fatalf("got %s, want measured address-dependent mapping", ad)
	}

	// SelectCandidates reserves slots for reflected WAN endpoints even with many host IPs.
	var raw []wire.Candidate
	for i := range 20 {
		raw = append(raw, wire.Candidate{
			Transport: wire.TransportUDP,
			Origin:    wire.OriginHost,
			Endpoint:  netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)}), 5000),
		})
	}
	for i := range 4 {
		raw = append(raw, wire.Candidate{
			Transport: wire.TransportUDP,
			Origin:    wire.OriginReflected,
			Endpoint:  netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}), 5000),
		})
	}
	selected := p2p.SelectCandidates(raw, func(wire.Transport) bool { return true })
	if len(selected) != 24 {
		t.Fatalf("selected len = %d, want all 24 preserved without artificial cap", len(selected))
	}
	// First 4 items must be the 4 reflected WAN endpoints!
	for i := range 4 {
		if selected[i].Origin != wire.OriginReflected {
			t.Fatalf("selected[%d].Origin = %v, want OriginReflected prioritized first", i, selected[i].Origin)
		}
	}

	// Dual-WAN + UDP/TCP reflected candidates (8 total) must all survive even alongside 8 LAN host candidates.
	var mixed []wire.Candidate
	for i := range 4 {
		ip := netip.AddrFrom4([4]byte{192, 168, byte(i), 10})
		mixed = append(mixed,
			wire.Candidate{Transport: wire.TransportUDP, Origin: wire.OriginHost, Endpoint: netip.AddrPortFrom(ip, 5000)},
			wire.Candidate{Transport: wire.TransportTCP, Origin: wire.OriginHost, Endpoint: netip.AddrPortFrom(ip, 5000)},
		)
	}
	for i := range 4 {
		ip := netip.AddrFrom4([4]byte{203, 0, 113, byte(10 + i)})
		mixed = append(mixed,
			wire.Candidate{Transport: wire.TransportUDP, Origin: wire.OriginReflected, Endpoint: netip.AddrPortFrom(ip, 40000+uint16(i))},
			wire.Candidate{Transport: wire.TransportTCP, Origin: wire.OriginReflected, Endpoint: netip.AddrPortFrom(ip, 40000+uint16(i))},
		)
	}
	selMixed := p2p.SelectCandidates(mixed, func(wire.Transport) bool { return true })
	reflUDP, reflTCP := 0, 0
	for _, c := range selMixed {
		if c.Origin == wire.OriginReflected {
			if c.Transport == wire.TransportUDP {
				reflUDP++
			} else {
				reflTCP++
			}
		}
	}
	if reflUDP != 4 || reflTCP != 4 {
		t.Fatalf("expected all 4 UDP + 4 TCP reflected candidates preserved, got UDP=%d TCP=%d", reflUDP, reflTCP)
	}
}

func TestTieredMultipathPriorityWeightBindAndRedundant(t *testing.T) {
	now := time.Now()
	wan0 := netip.MustParseAddrPort("10.0.1.1:5000")
	wan1 := netip.MustParseAddrPort("10.0.2.1:5001")
	wan2 := netip.MustParseAddrPort("10.0.3.1:5002") // not bound in rules -> must be filtered out
	rem := netip.MustParseAddrPort("198.51.100.2:5000")

	k1, _ := wire.GenerateKey()
	k2, _ := wire.GenerateKey()
	k3, _ := wire.GenerateKey()
	cR1, _ := wire.NewRelayChain(k1.Public().ID())
	cR1R2, _ := wire.NewRelayChain(k1.Public().ID(), k2.Public().ID())
	cR3, _ := wire.NewRelayChain(k3.Public().ID())

	pWan0 := wire.UDPWithLocal(wan0, rem)
	pWan1 := wire.UDPWithLocal(wan1, rem)
	pWan2 := wire.UDPWithLocal(wan2, rem)
	pR1 := wire.RelayPath(cR1)
	pR1R2 := wire.RelayPath(cR1R2)
	pR3 := wire.RelayPath(cR3)

	t.Run("tiered-weighted-and-cascade-failover", func(t *testing.T) {
		tr := p2p.NewTracker(p2p.Controller)
		tr.SetPathRules([]p2p.PathRule{
			{Transport: wire.TransportUDP, Bind: transport.BindAddr(wan0), Priority: 1, Weight: 3},
			{Transport: wire.TransportUDP, Bind: transport.BindAddr(wan1), Priority: 1, Weight: 1},
			{Transport: wire.TransportRelay, Relay: cR1R2, Priority: 2, Weight: 1},
			{Transport: wire.TransportRelay, Relay: cR3, Priority: 3, Weight: 1},
		}, wire.ScheduleWeighted, 2, true)

		// BuildChecklist must exclude unbound wan2 while keeping wan0 and wan1.
		chk := tr.BuildChecklist(transport.BindAddrs(wan0, wan1, wan2), []wire.Candidate{
			{Transport: wire.TransportUDP, Origin: wire.OriginReflected, Endpoint: rem},
		}, wire.TransportUDP)
		if len(chk) != 2 {
			t.Fatalf("checklist len = %d, want 2 (wan2 excluded)", len(chk))
		}
		if d := tr.OnHandshake(pWan2, now); d.Validated {
			t.Fatal("unbound wan2 should be rejected")
		}

		// Bring up Tier 2 relay FIRST, then Tier 1 wan0 + wan1 -> Tier 1 must preempt Tier 2!
		dR12 := tr.OnHandshake(pR1R2, now)
		if !dR12.ActiveChanged || dR12.Current != pR1R2 {
			t.Fatalf("expected initial adopt of pR1R2, got %+v", dR12)
		}
		tr.OnPathPong(pR1R2, dR12.Probe.Token, now.Add(5*time.Millisecond))

		dR3 := tr.OnHandshake(pR3, now.Add(6*time.Millisecond))
		tr.OnPathPong(pR3, dR3.Probe.Token, now.Add(10*time.Millisecond))

		dW0 := tr.OnHandshake(pWan0, now.Add(20*time.Millisecond))
		dProm := tr.OnPathPong(pWan0, dW0.Probe.Token, now.Add(25*time.Millisecond))
		if !dProm.ActiveChanged || dProm.Current != pWan0 {
			t.Fatalf("expected Tier 1 wan0 to preempt Tier 2 relay, got %+v", dProm)
		}
		dW1 := tr.OnHandshake(pWan1, now.Add(30*time.Millisecond))
		tr.OnPathPong(pWan1, dW1.Probe.Token, now.Add(35*time.Millisecond))

		// Verify ONLY Tier 1 (wan0:3, wan1:1) receives outbound weighted traffic while relays stay warm standby.
		plan := tr.Plan()
		if len(plan.Active) != 2 {
			t.Fatalf("expected 2 Tier-1 active paths, got %+v", plan.Active)
		}
		if !plan.AllowsData(pR1R2) || !plan.AllowsData(pR3) {
			t.Fatal("warm-standby relay tiers must still allow RX data")
		}
		counts := map[wire.PathKey]int{}
		for i := range 400 {
			k, _ := plan.Pick(uint16(i))
			counts[k]++
		}
		if counts[pWan0] != 300 || counts[pWan1] != 100 || counts[pR1R2] != 0 {
			t.Fatalf("unexpected tiered weights: %v", counts)
		}

		// Cut both Tier 1 WANs -> instant promotion of Tier 2 (pR1R2)!
		tr.OnPathDown(pWan0, now.Add(100*time.Millisecond))
		df := tr.OnPathDown(pWan1, now.Add(101*time.Millisecond))
		if !df.ActiveChanged || df.Current != pR1R2 {
			t.Fatalf("expected failover to Tier 2 pR1R2, got %+v", df)
		}

		// A final-hop NACK on 1-hop [r1] (edge r1->target dead) must NOT kill 2-hop [r1, r2] (edge r1->r2->target)!
		if dIgnore := tr.MarkRelayDown(cR1, true, now.Add(115*time.Millisecond)); dIgnore.ActiveChanged {
			t.Fatalf("final-hop NACK on [r1] must not tear down [r1, r2]: %+v", dIgnore)
		}

		// Simulate intermediate ChanRelayNack prefix [r1, r2] -> instant cascade failover to Tier 3 (pR3)!
		dn := tr.MarkRelayDown(cR1R2, false, now.Add(120*time.Millisecond))
		if !dn.ActiveChanged || dn.Current != pR3 {
			t.Fatalf("expected cascade failover to Tier 3 pR3 on NACK, got %+v", dn)
		}
	})

	t.Run("cross-tier-redundant-3-paths-and-sovereign-follower", func(t *testing.T) {
		tr := p2p.NewTracker(p2p.Controller)
		tr.SetPathRules([]p2p.PathRule{
			{Transport: wire.TransportUDP, Bind: transport.BindAddr(wan0), Priority: 1, Weight: 1},
			{Transport: wire.TransportUDP, Bind: transport.BindAddr(wan1), Priority: 1, Weight: 1},
			{Transport: wire.TransportRelay, Relay: cR1, Priority: 2, Weight: 1},
			{Transport: wire.TransportRelay, Relay: cR3, Priority: 3, Weight: 1},
		}, wire.ScheduleRedundant, 3, true)

		for i, pk := range []wire.PathKey{pWan0, pWan1, pR1, pR3} {
			t0 := now.Add(time.Duration(i*5) * time.Millisecond)
			d := tr.OnHandshake(pk, t0)
			if d.Probe != nil {
				tr.OnPathPong(pk, d.Probe.Token, t0.Add(2*time.Millisecond))
			}
		}
		var dup [8]wire.PathKey
		got := tr.Plan().PickRedundant(dup[:0])
		if len(got) != 3 {
			t.Fatalf("PickRedundant len = %d, want 3", len(got))
		}
		// Drop wan0 -> Tier 3 pR3 automatically steps in so 3x redundancy is preserved!
		tr.OnPathDown(pWan0, now.Add(50*time.Millisecond))
		got2 := tr.Plan().PickRedundant(dup[:0])
		if len(got2) != 3 {
			t.Fatalf("after wan0 down PickRedundant len = %d, want 3 (%+v)", len(got2), got2)
		}

		// Sovereign Follower: configured with Relay Priority 1 and UDP Priority 2 -> Controller nominating UDP must NOT override Follower's Priority 1 Relay!
		foll := p2p.NewTracker(p2p.Follower)
		foll.SetPathRules([]p2p.PathRule{
			{Transport: wire.TransportRelay, Relay: cR1, Priority: 1, Weight: 1},
			{Transport: wire.TransportUDP, Priority: 2, Weight: 1},
		}, wire.ScheduleFailover, 2, true)
		foll.OnHandshake(pR1, now)
		fd := foll.OnPathPing(pWan0, p2p.ProbeNominate, now.Add(10*time.Millisecond))
		if fd.ActiveChanged || foll.Plan().Primary != pR1 {
			t.Fatalf("sovereign follower downgraded Tier 1 relay on controller's Tier 2 UDP nomination: %+v", fd)
		}
	})
}

func TestUnifiedBindInterfaceAndFamilyRouting(t *testing.T) {
	now := time.Now()
	unspec := netip.MustParseAddrPort("[::]:45000")
	remV4 := netip.MustParseAddrPort("198.51.100.20:45000")
	remV6 := netip.MustParseAddrPort("[2001:db8::20]:45000")

	t.Run("ipv6-preferred-over-ipv4-on-single-wildcard-socket", func(t *testing.T) {
		tr := p2p.NewTracker(p2p.Controller)
		tr.SetPathRules([]p2p.PathRule{
			{Transport: wire.TransportUDP, Bind: transport.BindSpec{Family: 6}, Priority: 1, Weight: 1},
			{Transport: wire.TransportUDP, Bind: transport.BindSpec{Family: 4}, Priority: 2, Weight: 1},
		}, wire.ScheduleFailover, 2, false)

		pV4 := wire.UDPWithLocal(unspec, remV4)
		pV6 := wire.UDPWithLocal(unspec, remV6)

		// Checklist must place IPv6 (Tier 1) ahead of IPv4 (Tier 2) even when both share OriginReflected and [::]:45000!
		chk := tr.BuildChecklist(transport.BindAddrs(unspec), []wire.Candidate{
			{Transport: wire.TransportUDP, Origin: wire.OriginReflected, Endpoint: remV4},
			{Transport: wire.TransportUDP, Origin: wire.OriginReflected, Endpoint: remV6},
		}, wire.TransportUDP)
		if len(chk) != 2 || chk[0].Path != pV6 || chk[1].Path != pV4 {
			t.Fatalf("unexpected family checklist order: %+v", chk)
		}

		// Bring up IPv4 first -> immediately active; then IPv6 arrives -> preempts IPv4 to Tier 1!
		d4 := tr.OnHandshake(pV4, now)
		if !d4.ActiveChanged || d4.Current != pV4 {
			t.Fatalf("expected initial IPv4 active, got %+v", d4)
		}
		tr.OnPathPong(pV4, d4.Probe.Token, now.Add(5*time.Millisecond))

		d6 := tr.OnHandshake(pV6, now.Add(10*time.Millisecond))
		dProm := tr.OnPathPong(pV6, d6.Probe.Token, now.Add(12*time.Millisecond))
		if !dProm.ActiveChanged || dProm.Current != pV6 {
			t.Fatalf("expected Tier 1 IPv6 to preempt Tier 2 IPv4, got %+v", dProm)
		}

		// Drop IPv6 -> instant hitless failover to warm-standby IPv4!
		df := tr.OnPathDown(pV6, now.Add(50*time.Millisecond))
		if !df.ActiveChanged || df.Current != pV4 {
			t.Fatalf("expected instant failover to IPv4, got %+v", df)
		}
	})

	t.Run("interface-and-family-specificity-and-weighted-ifaces", func(t *testing.T) {
		tr := p2p.NewTracker(p2p.Controller)
		tr.SetPathRules([]p2p.PathRule{
			{Transport: wire.TransportUDP, Bind: transport.BindSpec{Iface: "eth0", Family: 6}, Priority: 1, Weight: 1},
			{Transport: wire.TransportUDP, Bind: transport.BindSpec{Iface: "eth0"}, Priority: 2, Weight: 3},
			{Transport: wire.TransportUDP, Bind: transport.BindSpec{Iface: "eth1"}, Priority: 2, Weight: 1},
		}, wire.ScheduleWeighted, 2, false)

		pEth0V6 := wire.PathKey{Transport: wire.TransportUDP, Local: unspec, Remote: remV6, Iface: "eth0"}.Normalize()
		pEth0V4 := wire.PathKey{Transport: wire.TransportUDP, Local: unspec, Remote: remV4, Iface: "eth0"}.Normalize()
		pEth1V4 := wire.PathKey{Transport: wire.TransportUDP, Local: unspec, Remote: remV4, Iface: "eth1"}.Normalize()
		pEth2V4 := wire.PathKey{Transport: wire.TransportUDP, Local: unspec, Remote: remV4, Iface: "eth2"}.Normalize()

		if tr.AllowsPath(pEth2V4) {
			t.Fatal("unconfigured eth2 must be rejected")
		}

		// Establish Tier-2 eth0/v4 + eth1/v4 -> weighted 3:1 split across identical [::]:45000 ports distinguished by Iface!
		d0 := tr.OnHandshake(pEth0V4, now)
		tr.OnPathPong(pEth0V4, d0.Probe.Token, now.Add(2*time.Millisecond))
		d1 := tr.OnHandshake(pEth1V4, now.Add(3*time.Millisecond))
		tr.OnPathPong(pEth1V4, d1.Probe.Token, now.Add(5*time.Millisecond))

		counts := map[wire.PathKey]int{}
		for i := range 400 {
			k, ok := tr.Plan().Pick(uint16(i))
			if !ok {
				t.Fatal("Pick failed")
			}
			counts[k]++
		}
		if counts[pEth0V4] != 300 || counts[pEth1V4] != 100 {
			t.Fatalf("weighted interface counts = eth0:%d eth1:%d, want 300:100", counts[pEth0V4], counts[pEth1V4])
		}

		// Bring up eth0/ipv6 (more specific rule -> Tier 1!) -> preempts Tier 2!
		d6 := tr.OnHandshake(pEth0V6, now.Add(10*time.Millisecond))
		dp := tr.OnPathPong(pEth0V6, d6.Probe.Token, now.Add(12*time.Millisecond))
		if !dp.ActiveChanged || dp.Current != pEth0V6 || len(tr.Plan().Active) != 1 {
			t.Fatalf("expected Tier 1 eth0/ipv6 to preempt Tier 2, got %+v active=%+v", dp, tr.Plan().Active)
		}
	})
}
