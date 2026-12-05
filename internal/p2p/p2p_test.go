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
		if got := plan.PickRedundant(dup[:0]); len(got) != 2 {
			t.Fatalf("PickRedundant returned %d paths, want 2", len(got))
		}
	})
}

func TestTieredMultipathPriorityWeightBindAndRedundant(t *testing.T) {
	now := time.Now()
	wan0 := netip.MustParseAddrPort("10.0.1.1:5000")
	wan1 := netip.MustParseAddrPort("10.0.2.1:5001")
	wan2 := netip.MustParseAddrPort("10.0.3.1:5002")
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

		chk := tr.BuildChecklist(transport.BindAddrs(wan0, wan1, wan2), []wire.Candidate{
			{Transport: wire.TransportUDP, Origin: wire.OriginReflected, Endpoint: rem},
		}, wire.TransportUDP)
		if len(chk) != 2 {
			t.Fatalf("checklist len = %d, want 2 (wan2 excluded)", len(chk))
		}
		if d := tr.OnHandshake(pWan2, now); d.Validated {
			t.Fatal("unbound wan2 should be rejected")
		}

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

		tr.OnPathDown(pWan0, now.Add(100*time.Millisecond))
		df := tr.OnPathDown(pWan1, now.Add(101*time.Millisecond))
		if !df.ActiveChanged || df.Current != pR1R2 {
			t.Fatalf("expected failover to Tier 2 pR1R2, got %+v", df)
		}

		if dIgnore := tr.MarkRelayDown(cR1, true, now.Add(115*time.Millisecond)); dIgnore.ActiveChanged {
			t.Fatalf("final-hop NACK on [r1] must not tear down [r1, r2]: %+v", dIgnore)
		}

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
		if got := tr.Plan().PickRedundant(dup[:0]); len(got) != 3 {
			t.Fatalf("PickRedundant len = %d, want 3", len(got))
		}
		tr.OnPathDown(pWan0, now.Add(50*time.Millisecond))
		if got2 := tr.Plan().PickRedundant(dup[:0]); len(got2) != 3 {
			t.Fatalf("after wan0 down PickRedundant len = %d, want 3 (%+v)", len(got2), got2)
		}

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

		chk := tr.BuildChecklist(transport.BindAddrs(unspec), []wire.Candidate{
			{Transport: wire.TransportUDP, Origin: wire.OriginReflected, Endpoint: remV4},
			{Transport: wire.TransportUDP, Origin: wire.OriginReflected, Endpoint: remV6},
		}, wire.TransportUDP)
		if len(chk) != 2 || chk[0].Path != pV6 || chk[1].Path != pV4 {
			t.Fatalf("unexpected family checklist order: %+v", chk)
		}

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

		d6 := tr.OnHandshake(pEth0V6, now.Add(10*time.Millisecond))
		dp := tr.OnPathPong(pEth0V6, d6.Probe.Token, now.Add(12*time.Millisecond))
		if !dp.ActiveChanged || dp.Current != pEth0V6 || len(tr.Plan().Active) != 1 {
			t.Fatalf("expected Tier 1 eth0/ipv6 to preempt Tier 2, got %+v active=%+v", dp, tr.Plan().Active)
		}
	})
}

func TestTCPUnderlaySilenceTimeoutFailover(t *testing.T) {
	now := time.Now()
	tr := p2p.NewTracker(p2p.Controller)
	tr.SetPathRules([]p2p.PathRule{
		{Transport: wire.TransportUDP, Bind: transport.BindSpec{Family: 6}, Priority: 1, Weight: 1},
		{Transport: wire.TransportUDP, Bind: transport.BindSpec{Family: 4}, Priority: 2, Weight: 1},
		{Transport: wire.TransportTCP, Bind: transport.BindSpec{Family: 6}, Priority: 1, Weight: 1},
		{Transport: wire.TransportTCP, Bind: transport.BindSpec{Family: 4}, Priority: 2, Weight: 1},
	}, wire.ScheduleFailover, 2, false)

	unspec := netip.MustParseAddrPort("[::]:45000")
	remV6 := netip.MustParseAddrPort("[2001:db8::20]:45000")
	remV4 := netip.MustParseAddrPort("198.51.100.20:45000")
	udpV4 := wire.UDPWithLocal(unspec, remV4)
	tcpV6 := wire.PathKey{Transport: wire.TransportTCP, Local: unspec, Remote: remV6}
	tcpV4 := wire.PathKey{Transport: wire.TransportTCP, Local: unspec, Remote: remV4}

	// UDP v4 is primary while TCP v6 (Tier 1) and TCP v4 (Tier 2) are both established for native TCP forwarding.
	d0 := tr.OnHandshake(udpV4, now)
	tr.OnPathPong(udpV4, d0.Probe.Token, now.Add(2*time.Millisecond))
	d6 := tr.OnHandshake(tcpV6, now.Add(3*time.Millisecond))
	tr.OnPathPong(tcpV6, d6.Probe.Token, now.Add(5*time.Millisecond))
	d4 := tr.OnHandshake(tcpV4, now.Add(6*time.Millisecond))
	tr.OnPathPong(tcpV4, d4.Probe.Token, now.Add(8*time.Millisecond))

	if got, ok := tr.Plan().PickTCP(1); !ok || got != tcpV6 {
		t.Fatalf("initial TCP route = %v, want %v", got, tcpV6)
	}

	// Keep UDP v4 and TCP v4 alive, while TCP v6 goes silently blackholed past 3*keepalive.
	keepalive := 500 * time.Millisecond
	t1 := now.Add(1600 * time.Millisecond)
	tr.NoteDataReceived(udpV4, 1, t1)
	tr.NoteDataReceived(tcpV4, 1, t1)
	dec, _ := tr.TickMaintenance(t1, keepalive, 2*time.Second)

	if !dec.Validated || len(dec.DownPaths) == 0 || dec.DownPaths[0] != tcpV6 {
		t.Fatalf("expected silent TCP v6 evicted in DownPaths, got %+v", dec)
	}
	if got, ok := tr.Plan().PickTCP(1); !ok || got != tcpV4 {
		t.Fatalf("post-silence TCP route = %v, want %v", got, tcpV4)
	}
}
