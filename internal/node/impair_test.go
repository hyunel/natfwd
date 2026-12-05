package node

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hyunel/natfwd/internal/hub"
	"github.com/hyunel/natfwd/internal/transport"
	"github.com/hyunel/natfwd/internal/tunnel"
	"github.com/hyunel/natfwd/internal/wire"
)

// --- Programmable Real-Socket Network Impairment Harness ---

type linkProfile struct {
	Down    bool
	LossPct float64
	Delay   time.Duration
	Jitter  time.Duration
}

type netImpairment struct {
	mu       sync.RWMutex
	profiles map[int]linkProfile
	exempt   map[netip.AddrPort]bool // Hub addresses exempted from peer-link impairment
}

func newNetImpairment(exemptAddrs ...netip.AddrPort) *netImpairment {
	ex := make(map[netip.AddrPort]bool, len(exemptAddrs))
	for _, a := range exemptAddrs {
		ex[netip.AddrPortFrom(a.Addr().Unmap(), a.Port())] = true
	}
	return &netImpairment{
		profiles: make(map[int]linkProfile),
		exempt:   ex,
	}
}

func (ni *netImpairment) Set(groupIdx int, p linkProfile) {
	ni.mu.Lock()
	ni.profiles[groupIdx] = p
	ni.mu.Unlock()
}

func (ni *netImpairment) get(groupIdx int) linkProfile {
	ni.mu.RLock()
	p := ni.profiles[groupIdx]
	ni.mu.RUnlock()
	return p
}

func (ni *netImpairment) isExempt(ap netip.AddrPort) bool {
	if !ap.IsValid() {
		return false
	}
	return ni.exempt[netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())]
}

func (ni *netImpairment) wrap(groupIdx int, c transport.Conn) transport.Conn {
	return newSimConn(c, func(dst netip.AddrPort) (drop bool, delay time.Duration) {
		if ni.isExempt(dst) {
			return false, 0
		}
		prof := ni.get(groupIdx)
		if prof.Down || (prof.LossPct > 0 && rand.Float64()*100 < prof.LossPct) {
			return true, 0
		}
		d := prof.Delay
		if prof.Jitter > 0 {
			d += time.Duration(rand.Int64N(int64(2*prof.Jitter)+1)) - prof.Jitter
			if d < 0 {
				d = 0
			}
		}
		return false, d
	}, func(src netip.AddrPort) bool {
		return !ni.get(groupIdx).Down || ni.isExempt(src)
	})
}

// simConn is a shared programmable UDP impairment/topology wrapper used across node tests.
type simConn struct {
	transport.Conn
	txPolicy  func(dst netip.AddrPort) (drop bool, delay time.Duration)
	rxAllow   func(src netip.AddrPort) bool
	closeOnce sync.Once
	closed    chan struct{}
	txMu      sync.Mutex
	wg        sync.WaitGroup
}

func newSimConn(c transport.Conn, txPolicy func(netip.AddrPort) (bool, time.Duration), rxAllow func(netip.AddrPort) bool) *simConn {
	return &simConn{
		Conn:     c,
		txPolicy: txPolicy,
		rxAllow:  rxAllow,
		closed:   make(chan struct{}),
	}
}

func (c *simConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	err := c.Conn.Close()
	c.wg.Wait()
	return err
}

func (c *simConn) sendOne(payload []byte, src netip.Addr, dst netip.AddrPort) error {
	drop, delay := c.txPolicy(dst)
	if drop {
		return nil
	}
	if delay <= 0 {
		c.txMu.Lock()
		err := c.Conn.WriteFrom(payload, src, dst)
		c.txMu.Unlock()
		return err
	}
	cp := slices.Clone(payload)
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
			c.txMu.Lock()
			_ = c.Conn.WriteFrom(cp, src, dst)
			c.txMu.Unlock()
		case <-c.closed:
		}
	}()
	return nil
}

func (c *simConn) WriteTo(payload []byte, dst netip.AddrPort) error {
	return c.sendOne(payload, netip.Addr{}, dst)
}

func (c *simConn) WriteFrom(payload []byte, src netip.Addr, dst netip.AddrPort) error {
	return c.sendOne(payload, src, dst)
}

func (c *simConn) NewWriter() transport.Writer {
	return &simWriter{conn: c}
}

func (c *simConn) ReadBatch(packets []transport.Packet) (int, error) {
	for {
		n, err := c.Conn.ReadBatch(packets)
		if err != nil || c.rxAllow == nil {
			return n, err
		}
		kept := 0
		for i := range n {
			if c.rxAllow(packets[i].Addr) {
				packets[kept] = packets[i]
				kept++
			}
		}
		if kept > 0 {
			return kept, nil
		}
	}
}

type simWriter struct{ conn *simConn }

func (w *simWriter) Push(payload []byte, dst netip.AddrPort) error {
	return w.conn.sendOne(payload, netip.Addr{}, dst)
}
func (w *simWriter) Flush() error { return nil }
func (w *simWriter) WriteTo(payload []byte, dst netip.AddrPort) error {
	return w.conn.sendOne(payload, netip.Addr{}, dst)
}
func (w *simWriter) WriteBatch(payloads [][]byte, dst netip.AddrPort) error {
	for _, p := range payloads {
		if err := w.conn.sendOne(p, netip.Addr{}, dst); err != nil {
			return err
		}
	}
	return nil
}

// --- Test Helpers ---

func discardLog() *slog.Logger { return slog.New(slog.DiscardHandler) }

func startHubInPkg(t *testing.T, binds int) (*hub.Hub, *wire.PrivateKey, []netip.AddrPort) {
	t.Helper()
	hk, err := wire.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	addrs := make([]netip.AddrPort, binds)
	for i := range binds {
		addrs[i] = netip.MustParseAddrPort("127.0.0.1:0")
	}
	h, err := hub.New(&hub.Config{
		Binds:        addrs,
		PrivateKey:   hk,
		MaxSessions:  128,
		RateLimitPPS: 10000,
		SessionTTL:   30 * time.Second,
	}, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	errc := make(chan error, 1)
	go func() { errc <- h.Run() }()
	t.Cleanup(func() {
		h.Close()
		<-errc
	})
	<-h.Ready()
	return h, hk, h.Addrs()
}

func startEchoInPkg(t *testing.T) (netip.AddrPort, func()) {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).AddrPort(), func() { pc.Close() }
}

func freeUDPInPkg(t *testing.T) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	ap := pc.LocalAddr().(*net.UDPAddr).AddrPort()
	pc.Close()
	return ap
}

func startImpairedPair(
	t *testing.T,
	hubs []hub.Target,
	pathsA, pathsB []PathConfig,
	sched wire.ScheduleMode,
	wanCountA, wanCountB int,
	tuning Tuning,
	echoTarget netip.AddrPort,
	impairA *netImpairment,
) (*Node, *Node, netip.AddrPort) {
	t.Helper()
	kA, _ := wire.GenerateKey()
	kB, _ := wire.GenerateKey()
	// Make Node A deterministically the Controller (smaller pubkey) so tests know who drives switches.
	if string(kA.Public().String()) > string(kB.Public().String()) {
		kA, kB = kB, kA
	}
	listenA := freeUDPInPkg(t)

	bindsA := make([]transport.BindSpec, wanCountA)
	for i := range bindsA {
		bindsA[i] = transport.BindAddr(netip.MustParseAddrPort("127.0.0.1:0"))
	}
	bindsB := make([]transport.BindSpec, wanCountB)
	for i := range bindsB {
		bindsB[i] = transport.BindAddr(netip.MustParseAddrPort("127.0.0.1:0"))
	}

	cfgA := &Config{
		Name: "node-a", PrivateKey: kA, Hubs: hubs,
		WANBinds: bindsA, Tuning: tuning,
		Peers: []PeerConfig{{
			Name: "node-b", PubKey: kB.Public(), Multipath: sched, Paths: pathsA,
			Forwards: []ForwardConfig{{Name: "echo", Listen: listenA, Target: echoTarget}},
			Allow:    tunnel.AllowAny(),
		}},
	}
	cfgB := &Config{
		Name: "node-b", PrivateKey: kB, Hubs: hubs,
		WANBinds: bindsB, Tuning: tuning,
		Peers: []PeerConfig{{
			Name: "node-a", PubKey: kA.Public(), Multipath: sched, Paths: pathsB,
			Allow: tunnel.AllowAny(),
		}},
	}

	nA, err := New(cfgA, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	if impairA != nil {
		nA.mux.wrapUDP = impairA.wrap
	}
	nB, err := New(cfgB, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	errA, errB := make(chan error, 1), make(chan error, 1)
	go func() { errA <- nA.Run() }()
	go func() { errB <- nB.Run() }()
	t.Cleanup(func() {
		nA.Close()
		nB.Close()
		<-errA
		<-errB
	})
	<-nA.Ready()
	<-nB.Ready()
	return nA, nB, listenA
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for: %s", timeout, desc)
}

func sendEchoAndVerify(t *testing.T, listen netip.AddrPort, count int) {
	t.Helper()
	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(listen))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	buf := make([]byte, 1024)
	for i := range count {
		msg := fmt.Sprintf("echo-verify-%04d", i)
		if _, err := conn.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("echo pkt %d failed: %v", i, err)
		}
		if string(buf[:n]) != msg {
			t.Fatalf("echo pkt %d mismatch: got %q want %q", i, buf[:n], msg)
		}
	}
}

func activeGroupOf(n *Node) (int, bool) {
	st := n.Snapshot()
	if len(st.Peers) == 0 || st.Peers[0].State != "established" {
		return -1, false
	}
	for _, p := range st.Peers[0].Paths {
		if p.State == "active" && p.Transport == "udp" {
			for i, a := range n.WANAddrs() {
				if a.String() == p.Local {
					return i, true
				}
			}
		}
	}
	return -1, false
}

// --- A. Multipath Real-Socket Network Impairment Tests ---

func TestImpair_FailoverHitlessOnLinkOutage(t *testing.T) {
	_, hk, hubAddrs := startHubInPkg(t, 2)
	echoAddr, stopEcho := startEchoInPkg(t)
	defer stopEcho()

	impair := newNetImpairment(hubAddrs...)
	tuning := Tuning{Batch: 16, Readers: 1, RcvBuf: 1 << 20, SndBuf: 1 << 20, Keepalive: 400 * time.Millisecond, PunchTimeout: 1500 * time.Millisecond}
	paths := []PathConfig{{Transport: wire.TransportUDP, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}, Weight: 1}}

	nA, nB, listenA := startImpairedPair(t, []hub.Target{{Addrs: hubAddrs, PubKey: hk.Public()}},
		paths, paths, wire.ScheduleFailover, 2, 1, tuning, echoAddr, impair)

	waitUntil(t, 6*time.Second, "dual-WAN established with standby", func() bool {
		stA, stB := nA.Snapshot(), nB.Snapshot()
		return len(stA.Peers) > 0 && stA.Peers[0].State == "established" && len(stA.Peers[0].Paths) >= 2 &&
			len(stB.Peers) > 0 && stB.Peers[0].State == "established"
	})
	sendEchoAndVerify(t, listenA, 10)

	primary, ok := activeGroupOf(nA)
	if !ok {
		t.Fatalf("could not determine primary WAN group: %+v", nA.Snapshot().Peers[0].Paths)
	}
	standby := 1 - primary

	// 1. Cut primary WAN link completely (100% blackhole).
	impair.Set(primary, linkProfile{Down: true})

	waitUntil(t, 5*time.Second, "hitless failover to standby WAN", func() bool {
		g, ok := activeGroupOf(nA)
		return ok && g == standby
	})
	// Traffic must work immediately on standby without session failure!
	sendEchoAndVerify(t, listenA, 20)

	// 2. Restore original WAN link -> post-quarantine re-probe rejoins it as warm standby -> cut standby -> reverse failover!
	impair.Set(primary, linkProfile{Down: false})
	waitUntil(t, 6*time.Second, "restored WAN rejoins as standby", func() bool {
		wantLocal := nA.WANAddrs()[primary].String()
		for _, p := range nA.Snapshot().Peers[0].Paths {
			if p.Local == wantLocal && (p.State == "standby" || p.State == "active") {
				return true
			}
		}
		return false
	})
	impair.Set(standby, linkProfile{Down: true})
	waitUntil(t, 5*time.Second, "reverse hitless failover back to restored primary WAN", func() bool {
		g, ok := activeGroupOf(nA)
		return ok && g == primary
	})
	sendEchoAndVerify(t, listenA, 15)
}

func TestImpair_LowestLatencyMigrationAndFluctuation(t *testing.T) {
	_, hk, hubAddrs := startHubInPkg(t, 2)
	echoAddr, stopEcho := startEchoInPkg(t)
	defer stopEcho()

	impair := newNetImpairment(hubAddrs...)
	// Start: WAN0 fast (4ms), WAN1 slow (75ms).
	impair.Set(0, linkProfile{Delay: 4 * time.Millisecond})
	impair.Set(1, linkProfile{Delay: 75 * time.Millisecond})

	tuning := Tuning{Batch: 16, Readers: 1, RcvBuf: 1 << 20, SndBuf: 1 << 20, Keepalive: 400 * time.Millisecond, PunchTimeout: 1500 * time.Millisecond}
	paths := []PathConfig{{Transport: wire.TransportUDP, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}, Weight: 1}}

	nA, nB, listenA := startImpairedPair(t, []hub.Target{{Addrs: hubAddrs, PubKey: hk.Public()}},
		paths, paths, wire.ScheduleLowestLatency, 2, 1, tuning, echoAddr, impair)

	waitUntil(t, 8*time.Second, "lowest-latency converges on fast WAN0", func() bool {
		stA, stB := nA.Snapshot(), nB.Snapshot()
		if len(stB.Peers) == 0 || stB.Peers[0].State != "established" || len(stA.Peers[0].Paths) < 2 {
			return false
		}
		g, ok := activeGroupOf(nA)
		return ok && g == 0
	})
	sendEchoAndVerify(t, listenA, 10)

	// Flip network conditions: degrade WAN0 with high latency + heavy jitter + 25% loss; make WAN1 fast & clean!
	impair.Set(0, linkProfile{Delay: 90 * time.Millisecond, Jitter: 25 * time.Millisecond, LossPct: 25})
	impair.Set(1, linkProfile{Delay: 3 * time.Millisecond})

	waitUntil(t, 8*time.Second, "lowest-latency migrates from degraded WAN0 to clean WAN1", func() bool {
		g, ok := activeGroupOf(nA)
		return ok && g == 1
	})
	sendEchoAndVerify(t, listenA, 20)
}

func TestImpair_RedundantSurvivesHeavyLossJitterAndBlackout(t *testing.T) {
	_, hk, hubAddrs := startHubInPkg(t, 2)
	echoAddr, stopEcho := startEchoInPkg(t)
	defer stopEcho()

	impair := newNetImpairment(hubAddrs...)
	tuning := Tuning{Batch: 16, Readers: 1, RcvBuf: 1 << 20, SndBuf: 1 << 20, Keepalive: 500 * time.Millisecond, PunchTimeout: 1500 * time.Millisecond}
	paths := []PathConfig{{Transport: wire.TransportUDP, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}, Weight: 1}}

	nA, nB, listenA := startImpairedPair(t, []hub.Target{{Addrs: hubAddrs, PubKey: hk.Public()}},
		paths, paths, wire.ScheduleRedundant, 2, 1, tuning, echoAddr, impair)

	waitUntil(t, 6*time.Second, "redundant mode has 2 active paths", func() bool {
		stA, stB := nA.Snapshot(), nB.Snapshot()
		if len(stA.Peers) == 0 || len(stB.Peers) == 0 || stB.Peers[0].State != "established" {
			return false
		}
		active := 0
		for _, p := range stA.Peers[0].Paths {
			if p.State == "active" {
				active++
			}
		}
		return active >= 2
	})

	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(listenA))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Phase 1: Alternating complete link blackouts mid-stream -> 100% delivery, 0 duplicates!
	t.Run("alternating-link-blackout-zero-loss", func(t *testing.T) {
		impair.Set(0, linkProfile{Down: true})
		impair.Set(1, linkProfile{Delay: 5 * time.Millisecond})
		var buf [64]byte
		for seq := uint32(1); seq <= 30; seq++ {
			binary.BigEndian.PutUint32(buf[:4], seq)
			_, _ = conn.Write(buf[:16])
			_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
			n, err := conn.Read(buf[:])
			if err != nil || n != 16 || binary.BigEndian.Uint32(buf[:4]) != seq {
				t.Fatalf("phase1 seq %d failed: n=%d err=%v", seq, n, err)
			}
		}
		// Restore WAN0, wait briefly, then verify zero duplicates while both are live with asymmetric jitter!
		impair.Set(0, linkProfile{Delay: 15 * time.Millisecond, Jitter: 10 * time.Millisecond})
		impair.Set(1, linkProfile{Delay: 5 * time.Millisecond, Jitter: 3 * time.Millisecond})
		time.Sleep(100 * time.Millisecond)

		for seq := uint32(31); seq <= 80; seq++ {
			binary.BigEndian.PutUint32(buf[:4], seq)
			_, _ = conn.Write(buf[:16])
			_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
			n, err := conn.Read(buf[:])
			if err != nil || n != 16 || binary.BigEndian.Uint32(buf[:4]) != seq {
				t.Fatalf("phase1-jitter seq %d failed: n=%d err=%v", seq, n, err)
			}
		}
		// Ensure NO stray duplicate arrived after the burst.
		_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		if n, err := conn.Read(buf[:]); err == nil && n > 0 {
			t.Fatalf("unexpected duplicate packet received under jitter (len=%d)", n)
		}
	})

	// Phase 2: Simultaneous heavy loss (30% on BOTH paths + ±10ms jitter) -> high delivery, 0 duplicates!
	t.Run("dual-path-heavy-loss-and-reordering", func(t *testing.T) {
		impair.Set(0, linkProfile{LossPct: 30, Delay: 12 * time.Millisecond, Jitter: 10 * time.Millisecond})
		impair.Set(1, linkProfile{LossPct: 30, Delay: 12 * time.Millisecond, Jitter: 10 * time.Millisecond})

		const total = 100
		seen := make(map[uint32]int, total)
		doneRx := make(chan struct{})
		var dupes atomic.Int64
		go func() {
			defer close(doneRx)
			var rbuf [64]byte
			for {
				_ = conn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
				n, err := conn.Read(rbuf[:])
				if err != nil {
					return
				}
				if n == 16 {
					seq := binary.BigEndian.Uint32(rbuf[:4])
					seen[seq]++
					if seen[seq] > 1 {
						dupes.Add(1)
					}
				}
			}
		}()

		var wbuf [16]byte
		for seq := uint32(101); seq <= 100+total; seq++ {
			binary.BigEndian.PutUint32(wbuf[:4], seq)
			_, _ = conn.Write(wbuf[:])
			time.Sleep(4 * time.Millisecond)
		}
		<-doneRx

		if dupes.Load() != 0 {
			t.Fatalf("received %d duplicate packets in redundant mode under loss+reordering", dupes.Load())
		}
		// Single-path 30% loss on A->B yields ~70% delivery; dual redundant yields 1 - 0.3^2 = 91%.
		if len(seen) < 80 {
			t.Fatalf("redundant survival too low under 30%%+30%% loss: got %d/%d", len(seen), total)
		}
		t.Logf("Redundant survival under 30%%+30%% loss & ±10ms jitter: %d/%d delivered, 0 duplicates", len(seen), total)
	})
}

func TestImpair_WeightedDistributionAndLinkCut(t *testing.T) {
	_, hk, hubAddrs := startHubInPkg(t, 2)
	echoAddr, stopEcho := startEchoInPkg(t)
	defer stopEcho()

	impair := newNetImpairment(hubAddrs...)
	tuning := Tuning{Batch: 16, Readers: 1, RcvBuf: 1 << 20, SndBuf: 1 << 20, Keepalive: 400 * time.Millisecond, PunchTimeout: 1500 * time.Millisecond}
	paths := []PathConfig{
		{Transport: wire.TransportUDP, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}, Weight: 3},
		{Transport: wire.TransportTCP, Obfs: wire.ObfsConfig{Mode: wire.ObfsTLS, Host: "w.example.com:443"}, Weight: 1},
	}

	nA, nB, listenA := startImpairedPair(t, []hub.Target{{Addrs: hubAddrs, PubKey: hk.Public()}},
		paths, paths, wire.ScheduleWeighted, 1, 1, tuning, echoAddr, impair)

	waitUntil(t, 6*time.Second, "weighted mode has active UDP + TCP paths", func() bool {
		stA, stB := nA.Snapshot(), nB.Snapshot()
		if len(stA.Peers) == 0 || len(stB.Peers) == 0 || stB.Peers[0].State != "established" {
			return false
		}
		active := 0
		for _, p := range stA.Peers[0].Paths {
			if p.State == "active" {
				active++
			}
		}
		return active >= 2
	})

	sendEchoAndVerify(t, listenA, 80)
	var udpTx, tcpTx uint64
	for _, p := range nA.Snapshot().Peers[0].Paths {
		if p.Transport == "udp" {
			udpTx += p.TxPackets
		} else if p.Transport == "tcp" {
			tcpTx += p.TxPackets
		}
	}
	if udpTx == 0 || tcpTx == 0 || udpTx <= tcpTx {
		t.Fatalf("unexpected 3:1 weighted distribution: udp=%d tcp=%d", udpTx, tcpTx)
	}

	// Cut UDP completely -> weighted must drain cleanly onto surviving TCP+TLS path!
	impair.Set(0, linkProfile{Down: true})
	waitUntil(t, 5*time.Second, "failover to TCP+TLS after UDP cut", func() bool {
		return nA.Snapshot().Peers[0].Transport == "tcp"
	})
	sendEchoAndVerify(t, listenA, 20)
}

func TestImpair_PerFlowStickyAndOutage(t *testing.T) {
	_, hk, hubAddrs := startHubInPkg(t, 2)
	echoAddr, stopEcho := startEchoInPkg(t)
	defer stopEcho()

	impair := newNetImpairment(hubAddrs...)
	tuning := Tuning{Batch: 16, Readers: 1, RcvBuf: 1 << 20, SndBuf: 1 << 20, Keepalive: 400 * time.Millisecond, PunchTimeout: 1500 * time.Millisecond}
	paths := []PathConfig{{Transport: wire.TransportUDP, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}, Weight: 1}}

	nA, nB, listenA := startImpairedPair(t, []hub.Target{{Addrs: hubAddrs, PubKey: hk.Public()}},
		paths, paths, wire.SchedulePerFlow, 2, 1, tuning, echoAddr, impair)

	waitUntil(t, 6*time.Second, "per-flow has 2 active paths", func() bool {
		stA, stB := nA.Snapshot(), nB.Snapshot()
		if len(stA.Peers) == 0 || len(stB.Peers) == 0 || stB.Peers[0].State != "established" {
			return false
		}
		active := 0
		for _, p := range stA.Peers[0].Paths {
			if p.State == "active" {
				active++
			}
		}
		return active >= 2
	})

	// Open 8 independent flows across both paths.
	conns := make([]*net.UDPConn, 8)
	for i := range conns {
		c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(listenA))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		conns[i] = c
	}
	probeAll := func(tag string) {
		buf := make([]byte, 128)
		for i, c := range conns {
			msg := fmt.Sprintf("%s-flow-%d", tag, i)
			_, _ = c.Write([]byte(msg))
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, err := c.Read(buf)
			if err != nil || string(buf[:n]) != msg {
				t.Fatalf("flow %d (%s) failed: got=%q err=%v", i, tag, buf[:n], err)
			}
		}
	}
	probeAll("before-cut")

	used := 0
	for _, p := range nA.Snapshot().Peers[0].Paths {
		if p.TxPackets > 0 {
			used++
		}
	}
	if used < 2 {
		t.Fatalf("per-flow did not spread 8 flows across 2 paths: %+v", nA.Snapshot().Peers[0].Paths)
	}

	// Cut WAN0 -> wait for both Controller and Follower to drop dead WAN0 from active per-flow plan,
	// then verify ALL 8 flows survive on WAN1!
	impair.Set(0, linkProfile{Down: true})
	activeCount := func(n *Node) int {
		active := 0
		for _, p := range n.Snapshot().Peers[0].Paths {
			if p.State == "active" {
				active++
			}
		}
		return active
	}
	waitUntil(t, 5*time.Second, "both peers remove dead WAN0 from active per-flow plan", func() bool {
		return activeCount(nA) == 1 && activeCount(nB) == 1
	})
	probeAll("after-cut")
}

func TestImpair_PathFlappingStability(t *testing.T) {
	_, hk, hubAddrs := startHubInPkg(t, 2)
	echoAddr, stopEcho := startEchoInPkg(t)
	defer stopEcho()

	impair := newNetImpairment(hubAddrs...)
	tuning := Tuning{Batch: 16, Readers: 1, RcvBuf: 1 << 20, SndBuf: 1 << 20, Keepalive: 350 * time.Millisecond, PunchTimeout: 1500 * time.Millisecond}
	paths := []PathConfig{{Transport: wire.TransportUDP, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}, Weight: 1}}

	nA, nB, listenA := startImpairedPair(t, []hub.Target{{Addrs: hubAddrs, PubKey: hk.Public()}},
		paths, paths, wire.ScheduleFailover, 2, 1, tuning, echoAddr, impair)

	waitUntil(t, 6*time.Second, "dual-WAN established for flapping test", func() bool {
		return len(nA.Snapshot().Peers) > 0 && nA.Snapshot().Peers[0].State == "established" &&
			len(nA.Snapshot().Peers[0].Paths) >= 2 && nB.Snapshot().Peers[0].State == "established"
	})

	// Rapidly flap WAN0 up/down 3 times while WAN1 stays healthy.
	stopFlap := make(chan struct{})
	var flapWG sync.WaitGroup
	flapWG.Add(1)
	go func() {
		defer flapWG.Done()
		for range 3 {
			impair.Set(0, linkProfile{Down: true})
			select {
			case <-time.After(700 * time.Millisecond):
			case <-stopFlap:
				return
			}
			impair.Set(0, linkProfile{Down: false, Delay: 10 * time.Millisecond})
			select {
			case <-time.After(250 * time.Millisecond):
			case <-stopFlap:
				return
			}
		}
		impair.Set(0, linkProfile{Down: true})
	}()

	// Wait for failover off flapping WAN0 to settle on clean WAN1, then verify stable forwarding.
	flapWG.Wait()
	close(stopFlap)

	waitUntil(t, 5*time.Second, "session settles on clean WAN1 after WAN0 flapping", func() bool {
		g, ok := activeGroupOf(nA)
		return ok && g == 1 && nB.Snapshot().Peers[0].State == "established"
	})
	sendEchoAndVerify(t, listenA, 20)
}

func TestImpair_TotalBlackoutAndReestablish(t *testing.T) {
	_, hk, hubAddrs := startHubInPkg(t, 2)
	echoAddr, stopEcho := startEchoInPkg(t)
	defer stopEcho()

	impair := newNetImpairment(hubAddrs...)
	tuning := Tuning{Batch: 16, Readers: 1, RcvBuf: 1 << 20, SndBuf: 1 << 20, Keepalive: 300 * time.Millisecond, PunchTimeout: 1 * time.Second}
	paths := []PathConfig{{Transport: wire.TransportUDP, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}, Weight: 1}}

	nA, nB, listenA := startImpairedPair(t, []hub.Target{{Addrs: hubAddrs, PubKey: hk.Public()}},
		paths, paths, wire.ScheduleFailover, 1, 1, tuning, echoAddr, impair)

	waitUntil(t, 5*time.Second, "initial establish", func() bool {
		return nA.Snapshot().Peers[0].State == "established" && nB.Snapshot().Peers[0].State == "established"
	})
	sendEchoAndVerify(t, listenA, 5)

	// Cut the ONLY path completely until silence/probe timeout tears it down.
	impair.Set(0, linkProfile{Down: true})
	waitUntil(t, 5*time.Second, "session detects total blackout", func() bool {
		st := nA.Snapshot().Peers[0].State
		return st != "established"
	})

	// Restore network -> must automatically re-establish via Hub and resume forwarding!
	impair.Set(0, linkProfile{Down: false})
	waitUntil(t, 8*time.Second, "session re-established after blackout", func() bool {
		return nA.Snapshot().Peers[0].State == "established" && nB.Snapshot().Peers[0].State == "established"
	})
	sendEchoAndVerify(t, listenA, 15)
}

func TestImpair_UDPBlockedTCPFallbackAndAutoUDPRecovery(t *testing.T) {
	prev := udpRecoveryInterval
	udpRecoveryInterval = 500 * time.Millisecond
	t.Cleanup(func() { udpRecoveryInterval = prev })

	_, hk, hubAddrs := startHubInPkg(t, 2)
	echoAddr, stopEcho := startEchoInPkg(t)
	defer stopEcho()

	impair := newNetImpairment(hubAddrs...)
	// Block 100% of peer-to-peer UDP (Hub UDP remains reachable for signaling).
	impair.Set(0, linkProfile{Down: true})

	tuning := Tuning{Batch: 16, Readers: 1, RcvBuf: 1 << 20, SndBuf: 1 << 20, Keepalive: 400 * time.Millisecond, PunchTimeout: 1500 * time.Millisecond}
	paths := []PathConfig{
		{Transport: wire.TransportUDP, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}, Weight: 2},
		{Transport: wire.TransportTCP, Obfs: wire.ObfsConfig{Mode: wire.ObfsTLS, Host: "rec.example.com:443"}, Weight: 1},
	}

	nA, nB, listenA := startImpairedPair(t, []hub.Target{{Addrs: hubAddrs, PubKey: hk.Public()}},
		paths, paths, wire.ScheduleFailover, 1, 1, tuning, echoAddr, impair)

	// 1. Must establish over TCP+TLS fallback while UDP is blocked.
	waitUntil(t, 6*time.Second, "TCP+TLS fallback established", func() bool {
		stA, stB := nA.Snapshot(), nB.Snapshot()
		return len(stA.Peers) > 0 && stA.Peers[0].State == "established" && stA.Peers[0].Transport == "tcp" &&
			stA.Peers[0].Obfuscate == "tls" && len(stB.Peers) > 0 && stB.Peers[0].State == "established"
	})
	sendEchoAndVerify(t, listenA, 15)

	// 2. Lift UDP block -> automatic background UDP recovery must upgrade active transport to UDP+STUN!
	impair.Set(0, linkProfile{Down: false})
	waitUntil(t, 6*time.Second, "automatic background UDP recovery upgrades TCP->UDP", func() bool {
		stA := nA.Snapshot().Peers[0]
		return stA.State == "established" && stA.Transport == "udp" && stA.Obfuscate == "stun"
	})
	sendEchoAndVerify(t, listenA, 15)
}

func TestImpair_TCPDropHitlessFailover(t *testing.T) {
	_, hk, hubAddrs := startHubInPkg(t, 2)
	echoAddr, stopEcho := startEchoInPkg(t)
	defer stopEcho()

	tuning := Tuning{Batch: 16, Readers: 1, RcvBuf: 1 << 20, SndBuf: 1 << 20, Keepalive: 500 * time.Millisecond, PunchTimeout: 1500 * time.Millisecond}
	// Prefer TCP first, UDP second as warm standby.
	paths := []PathConfig{
		{Transport: wire.TransportTCP, Obfs: wire.ObfsConfig{Mode: wire.ObfsTLS, Host: "rst.example.com:443"}, Weight: 2},
		{Transport: wire.TransportUDP, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}, Weight: 1},
	}

	nA, nB, listenA := startImpairedPair(t, []hub.Target{{Addrs: hubAddrs, PubKey: hk.Public()}},
		paths, paths, wire.ScheduleFailover, 1, 1, tuning, echoAddr, nil)

	waitUntil(t, 6*time.Second, "TCP primary + UDP warm standby ready", func() bool {
		stA, stB := nA.Snapshot(), nB.Snapshot()
		if len(stA.Peers) == 0 || len(stB.Peers) == 0 || stB.Peers[0].State != "established" {
			return false
		}
		return stA.Peers[0].Transport == "tcp" && len(stA.Peers[0].Paths) >= 2
	})
	sendEchoAndVerify(t, listenA, 10)

	// Forcibly kill active TCP socket on Node A (simulates TCP RST / NAT state eviction).
	nA.mux.tcp.mu.RLock()
	var toClose []transport.Conn
	for _, m := range nA.mux.tcp.conns {
		for _, peer := range m {
			toClose = append(toClose, peer.conn)
		}
	}
	nA.mux.tcp.mu.RUnlock()
	for _, c := range toClose {
		c.Close()
	}

	waitUntil(t, 3*time.Second, "instant hitless failover from dropped TCP to UDP standby", func() bool {
		stA := nA.Snapshot().Peers[0]
		return stA.State == "established" && stA.Transport == "udp"
	})
	sendEchoAndVerify(t, listenA, 20)
}

// --- B. Complete Feature Coverage (ACL, Bidirectional Rules, TCP Bench, Multi-Hub, Peer Restart) ---

func TestFeature_ACLRefusalAndPartialForwarding(t *testing.T) {
	_, hk, hubAddrs := startHubInPkg(t, 1)
	echoAllowed, stop1 := startEchoInPkg(t)
	defer stop1()
	echoDenied, stop2 := startEchoInPkg(t)
	defer stop2()

	kA, _ := wire.GenerateKey()
	kB, _ := wire.GenerateKey()
	listenOK := freeUDPInPkg(t)
	listenBad := freeUDPInPkg(t)

	aclB, err := tunnel.ParseACL([]string{echoAllowed.String()})
	if err != nil {
		t.Fatal(err)
	}
	tuning := Tuning{Batch: 16, Readers: 1, RcvBuf: 1 << 20, SndBuf: 1 << 20, Keepalive: 1 * time.Second, PunchTimeout: 2 * time.Second}
	paths := []PathConfig{{Transport: wire.TransportUDP, Weight: 1}}
	bind := transport.BindAddrs(netip.MustParseAddrPort("127.0.0.1:0"))
	hubs := []hub.Target{{Addrs: hubAddrs, PubKey: hk.Public()}}

	nA, err := New(&Config{
		Name: "a", PrivateKey: kA, Hubs: hubs, WANBinds: bind, Tuning: tuning,
		Peers: []PeerConfig{{
			Name: "b", PubKey: kB.Public(), Paths: paths, Allow: tunnel.AllowAny(),
			Forwards: []ForwardConfig{
				{Name: "ok-rule", Listen: listenOK, Target: echoAllowed},
				{Name: "bad-rule", Listen: listenBad, Target: echoDenied},
			},
		}},
	}, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	nB, err := New(&Config{
		Name: "b", PrivateKey: kB, Hubs: hubs, WANBinds: bind, Tuning: tuning,
		Peers: []PeerConfig{{Name: "a", PubKey: kA.Public(), Paths: paths, Allow: aclB}},
	}, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	errA, errB := make(chan error, 1), make(chan error, 1)
	go func() { errA <- nA.Run() }()
	go func() { errB <- nB.Run() }()
	t.Cleanup(func() { nA.Close(); nB.Close(); <-errA; <-errB })
	<-nA.Ready()
	<-nB.Ready()

	waitUntil(t, 6*time.Second, "established and ACL refusal delivered", func() bool {
		stA, stB := nA.Snapshot(), nB.Snapshot()
		return len(stA.Peers) > 0 && stA.Peers[0].State == "established" &&
			len(stB.Peers) > 0 && stB.Peers[0].State == "established" && stB.Peers[0].Rules == 1
	})

	// Allowed rule must forward cleanly.
	sendEchoAndVerify(t, listenOK, 10)

	// Denied rule must NOT forward.
	cBad, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(listenBad))
	if err != nil {
		t.Fatal(err)
	}
	defer cBad.Close()
	_, _ = cBad.Write([]byte("should-not-pass"))
	_ = cBad.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	var buf [64]byte
	if n, err := cBad.Read(buf[:]); err == nil && n > 0 {
		t.Fatalf("ACL bypass: forbidden rule forwarded %q", buf[:n])
	}
}

func TestFeature_BidirectionalMultiRuleAndTCPBench(t *testing.T) {
	_, hk, hubAddrs := startHubInPkg(t, 1)
	echoForA, stop1 := startEchoInPkg(t)
	defer stop1()
	echoForB, stop2 := startEchoInPkg(t)
	defer stop2()

	kA, _ := wire.GenerateKey()
	kB, _ := wire.GenerateKey()
	listenA := freeUDPInPkg(t)
	listenB := freeUDPInPkg(t)

	tuning := Tuning{Batch: 16, Readers: 1, RcvBuf: 1 << 20, SndBuf: 1 << 20, Keepalive: 1 * time.Second, PunchTimeout: 2 * time.Second}
	paths := []PathConfig{{Transport: wire.TransportTCP, Obfs: wire.ObfsConfig{Mode: wire.ObfsTLS, Host: "bi.example.com:443"}, Weight: 1}}
	bind := transport.BindAddrs(netip.MustParseAddrPort("127.0.0.1:0"))
	hubs := []hub.Target{{Addrs: hubAddrs, PubKey: hk.Public()}}

	nA, err := New(&Config{
		Name: "a", PrivateKey: kA, Hubs: hubs, WANBinds: bind, Tuning: tuning,
		Peers: []PeerConfig{{
			Name: "b", PubKey: kB.Public(), Paths: paths, Allow: tunnel.AllowAny(),
			Forwards: []ForwardConfig{{Name: "a-to-b", Listen: listenA, Target: echoForA}},
		}},
	}, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	nB, err := New(&Config{
		Name: "b", PrivateKey: kB, Hubs: hubs, WANBinds: bind, Tuning: tuning,
		Peers: []PeerConfig{{
			Name: "a", PubKey: kA.Public(), Paths: paths, Allow: tunnel.AllowAny(),
			Forwards: []ForwardConfig{{Name: "b-to-a", Listen: listenB, Target: echoForB}},
		}},
	}, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	errA, errB := make(chan error, 1), make(chan error, 1)
	go func() { errA <- nA.Run() }()
	go func() { errB <- nB.Run() }()
	var stopAOnce sync.Once
	stopA := func() {
		stopAOnce.Do(func() {
			nA.Close()
			<-errA
		})
	}
	t.Cleanup(func() {
		stopA()
		nB.Close()
		<-errB
	})
	<-nA.Ready()
	<-nB.Ready()

	waitUntil(t, 6*time.Second, "bidirectional TCP+TLS established", func() bool {
		stA, stB := nA.Snapshot().Peers[0], nB.Snapshot().Peers[0]
		return stA.State == "established" && stB.State == "established" && stA.Rules == 2 && stB.Rules == 2
	})

	// Simultaneous bidirectional forwarding!
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); sendEchoAndVerify(t, listenA, 20) }()
	go func() { defer wg.Done(); sendEchoAndVerify(t, listenB, 20) }()
	wg.Wait()

	// Run built-in bench over TCP+TLS data plane (verifies bench works over TCP too!).
	stopA()
	rep, err := RunBench(&Config{
		Name: "a-bench", PrivateKey: kA, Hubs: hubs, WANBinds: bind, Tuning: tuning,
		Peers: []PeerConfig{{Name: "b", PubKey: kB.Public(), Paths: paths, Allow: tunnel.AllowAny()}},
	}, discardLog(), "b", BenchOptions{Duration: 350 * time.Millisecond, DatagramSize: 1000}, nil)
	if err != nil {
		t.Fatalf("TCP+TLS bench failed: %v", err)
	}
	if rep.PingRecv == 0 || rep.UploadMbps <= 0 || rep.DownloadMbps <= 0 {
		t.Fatalf("unexpected TCP+TLS bench report: %+v", rep)
	}
	t.Logf("Bench (TCP+TLS over data plane): rtt_avg=%s up=%.1f Mbps down=%.1f Mbps",
		rep.RTTAvg, rep.UploadMbps, rep.DownloadMbps)
}

func TestFeature_MultiHubFailoverAndPeerRestart(t *testing.T) {
	h1, hk1, addrs1 := startHubInPkg(t, 1)
	_, hk2, addrs2 := startHubInPkg(t, 1)
	echoAddr, stopEcho := startEchoInPkg(t)
	defer stopEcho()

	// Stop hub1 before nodes even start -> nodes must establish cleanly through hub2!
	h1.Close()

	kA, _ := wire.GenerateKey()
	kB, _ := wire.GenerateKey()
	listenA := freeUDPInPkg(t)
	tuning := Tuning{Batch: 16, Readers: 1, RcvBuf: 1 << 20, SndBuf: 1 << 20, Keepalive: 400 * time.Millisecond, PunchTimeout: 1500 * time.Millisecond}
	paths := []PathConfig{{Transport: wire.TransportUDP, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}, Weight: 1}}
	bind := transport.BindAddrs(netip.MustParseAddrPort("127.0.0.1:0"))
	hubs := []hub.Target{
		{Addrs: addrs1, PubKey: hk1.Public()},
		{Addrs: addrs2, PubKey: hk2.Public()},
	}

	nA, err := New(&Config{
		Name: "a", PrivateKey: kA, Hubs: hubs, WANBinds: bind, Tuning: tuning,
		Peers: []PeerConfig{{
			Name: "b", PubKey: kB.Public(), Paths: paths, Allow: tunnel.AllowAny(),
			Forwards: []ForwardConfig{{Name: "echo", Listen: listenA, Target: echoAddr}},
		}},
	}, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	errA := make(chan error, 1)
	go func() { errA <- nA.Run() }()
	t.Cleanup(func() { nA.Close(); <-errA })
	<-nA.Ready()

	startB := func() (*Node, chan error) {
		nB, err := New(&Config{
			Name: "b", PrivateKey: kB, Hubs: hubs, WANBinds: bind, Tuning: tuning,
			Peers: []PeerConfig{{Name: "a", PubKey: kA.Public(), Paths: paths, Allow: tunnel.AllowAny()}},
		}, discardLog())
		if err != nil {
			t.Fatal(err)
		}
		errB := make(chan error, 1)
		go func() { errB <- nB.Run() }()
		<-nB.Ready()
		return nB, errB
	}

	nB1, errB1 := startB()
	waitUntil(t, 6*time.Second, "established via surviving hub2", func() bool {
		return nA.Snapshot().Peers[0].State == "established" && nB1.Snapshot().Peers[0].State == "established"
	})
	sendEchoAndVerify(t, listenA, 10)

	// Kill Node B completely and start a brand-new Node B instance (new epoch + new UDP port).
	nB1.Close()
	<-errB1

	nB2, errB2 := startB()
	defer func() { nB2.Close(); <-errB2 }()

	wantNewB := nB2.WANAddrs()[0].String()
	waitUntil(t, 8*time.Second, "re-established cleanly with restarted Node B", func() bool {
		stA, stB := nA.Snapshot().Peers[0], nB2.Snapshot().Peers[0]
		return stA.State == "established" && stB.State == "established" && stA.Endpoint == wantNewB
	})
	sendEchoAndVerify(t, listenA, 15)
}

func TestImpair_AsymmetricDualWANHubRelayAndRedundantHighSkew(t *testing.T) {
	_, hk, hubAddrs := startHubInPkg(t, 2)
	echoAddr, stopEcho := startEchoInPkg(t)
	defer stopEcho()

	// 1. Dual-WAN Node A where WAN1 is outbound-only (RX blackholed even from Hub!) while WAN0 is healthy:
	// Hub active-route fanout must still deliver Answer to WAN0 so session establishes cleanly.
	kA, _ := wire.GenerateKey()
	kB, _ := wire.GenerateKey()
	if string(kA.Public().String()) > string(kB.Public().String()) {
		kA, kB = kB, kA
	}
	listenA := freeUDPInPkg(t)
	tuning := Tuning{Batch: 16, Readers: 1, RcvBuf: 1 << 20, SndBuf: 1 << 20, Keepalive: 400 * time.Millisecond, PunchTimeout: 1500 * time.Millisecond}
	paths := []PathConfig{{Transport: wire.TransportUDP, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}, Weight: 1}}
	binds2 := transport.BindAddrs(netip.MustParseAddrPort("127.0.0.1:0"), netip.MustParseAddrPort("127.0.0.1:0"))
	binds1 := transport.BindAddrs(netip.MustParseAddrPort("127.0.0.1:0"))
	hubs := []hub.Target{{Addrs: hubAddrs, PubKey: hk.Public()}}

	nA, err := New(&Config{
		Name: "asym-a", PrivateKey: kA, Hubs: hubs, WANBinds: binds2, Tuning: tuning,
		Peers: []PeerConfig{{
			Name: "asym-b", PubKey: kB.Public(), Multipath: wire.ScheduleRedundant, Paths: paths,
			Forwards: []ForwardConfig{{Name: "echo", Listen: listenA, Target: echoAddr}},
			Allow:    tunnel.AllowAny(),
		}},
	}, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	rxDropWAN1 := atomic.Bool{}
	rxDropWAN1.Store(true)
	impair := newNetImpairment(hubAddrs...)
	nA.mux.wrapUDP = func(groupIdx int, c transport.Conn) transport.Conn {
		wrapped := impair.wrap(groupIdx, c)
		if groupIdx == 1 {
			return &conditionalRxDropConn{Conn: wrapped, drop: &rxDropWAN1}
		}
		return wrapped
	}

	nB, err := New(&Config{
		Name: "asym-b", PrivateKey: kB, Hubs: hubs, WANBinds: binds1, Tuning: tuning,
		Peers: []PeerConfig{{Name: "asym-a", PubKey: kA.Public(), Multipath: wire.ScheduleRedundant, Paths: paths, Allow: tunnel.AllowAny()}},
	}, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	errA, errB := make(chan error, 1), make(chan error, 1)
	go func() { errA <- nA.Run() }()
	go func() { errB <- nB.Run() }()
	t.Cleanup(func() { nA.Close(); nB.Close(); <-errA; <-errB })
	<-nA.Ready()
	<-nB.Ready()

	waitUntil(t, 5*time.Second, "established despite RX-blackholed WAN1", func() bool {
		return nA.Snapshot().Peers[0].State == "established" && nB.Snapshot().Peers[0].State == "established"
	})
	sendEchoAndVerify(t, listenA, 10)

	// 2. Lift WAN1 RX block, inject 65ms delay on WAN1 and 5ms + 15% loss on WAN0, and burst 400 packets
	// (>256 old dedup window!) to verify 4032-packet RFC 6479 ring recovers slow-path packets without loss or duplicates.
	rxDropWAN1.Store(false)
	impair.Set(0, linkProfile{Delay: 5 * time.Millisecond, LossPct: 15})
	impair.Set(1, linkProfile{Delay: 65 * time.Millisecond, LossPct: 0})
	waitUntil(t, 5*time.Second, "both WANs active in redundant mode", func() bool {
		active := 0
		for _, p := range nA.Snapshot().Peers[0].Paths {
			if p.State == "active" {
				active++
			}
		}
		return active >= 2
	})

	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(listenA))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	const burst = 400
	seen := make(map[uint32]int, burst)
	doneRx := make(chan struct{})
	go func() {
		defer close(doneRx)
		var rbuf [64]byte
		for {
			_ = conn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
			n, err := conn.Read(rbuf[:])
			if err != nil {
				return
			}
			if n == 16 {
				seen[binary.BigEndian.Uint32(rbuf[:4])]++
			}
		}
	}()
	var wbuf [16]byte
	for seq := uint32(1); seq <= burst; seq++ {
		binary.BigEndian.PutUint32(wbuf[:4], seq)
		_, _ = conn.Write(wbuf[:])
		time.Sleep(150 * time.Microsecond)
	}
	<-doneRx
	for seq, cnt := range seen {
		if cnt > 1 {
			t.Fatalf("duplicate packet seq=%d count=%d", seq, cnt)
		}
	}
	if len(seen) < burst-5 {
		t.Fatalf("high-skew redundant burst delivered %d/%d, expected ~100%% via 0%%-loss slow WAN1", len(seen), burst)
	}
}

func TestImpair_FailedStateAutoRetryAndSingleHubRestart(t *testing.T) {
	prevRetry := retryAfterFailure
	retryAfterFailure = 400 * time.Millisecond
	t.Cleanup(func() { retryAfterFailure = prevRetry })

	hk, err := wire.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	startHubAt := func(binds []netip.AddrPort) (*hub.Hub, func()) {
		h, err := hub.New(&hub.Config{
			Binds:        binds,
			PrivateKey:   hk,
			MaxSessions:  128,
			RateLimitPPS: 10000,
			SessionTTL:   30 * time.Second,
		}, discardLog())
		if err != nil {
			t.Fatal(err)
		}
		errc := make(chan error, 1)
		go func() { errc <- h.Run() }()
		var once sync.Once
		stop := func() {
			once.Do(func() {
				h.Close()
				<-errc
			})
		}
		t.Cleanup(stop)
		<-h.Ready()
		return h, stop
	}

	h1, stopH1 := startHubAt([]netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:0"), netip.MustParseAddrPort("127.0.0.1:0")})
	hubAddrs := h1.Addrs()
	echoAddr, stopEcho := startEchoInPkg(t)
	defer stopEcho()

	// 1. Block 100% of direct punches from the very start while Hub signaling succeeds ->
	// both peers must exhaust punching/probing and enter StateFailed ("failed").
	impair := newNetImpairment(hubAddrs...)
	impair.Set(0, linkProfile{Down: true})

	tuning := Tuning{Batch: 16, Readers: 1, RcvBuf: 1 << 20, SndBuf: 1 << 20, Keepalive: 250 * time.Millisecond, PunchTimeout: 450 * time.Millisecond}
	paths := []PathConfig{{Transport: wire.TransportUDP, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}, Weight: 1}}

	nA, nB, listenA := startImpairedPair(t, []hub.Target{{Addrs: hubAddrs, PubKey: hk.Public()}},
		paths, paths, wire.ScheduleFailover, 1, 1, tuning, echoAddr, impair)

	waitUntil(t, 5*time.Second, "both peers exhaust punches and enter failed state", func() bool {
		return nA.Snapshot().Peers[0].State == "failed" && nB.Snapshot().Peers[0].State == "failed"
	})

	// Unblock peer traffic -> scheduled retryAfterFailure must automatically recover from StateFailed!
	impair.Set(0, linkProfile{Down: false})
	waitUntil(t, 6*time.Second, "automatic retry recovers from failed state to established", func() bool {
		return nA.Snapshot().Peers[0].State == "established" && nB.Snapshot().Peers[0].State == "established"
	})
	sendEchoAndVerify(t, listenA, 15)

	// 2. Crash the ONLY Hub AND sever the P2P link until session drops; then restart a brand-new Hub
	// with an empty registry on the exact same addresses and verify automatic re-registration & reconnect!
	stopH1()
	impair.Set(0, linkProfile{Down: true})
	waitUntil(t, 5*time.Second, "session drops while single Hub is offline", func() bool {
		return nA.Snapshot().Peers[0].State != "established" && nB.Snapshot().Peers[0].State != "established"
	})

	h2, _ := startHubAt(hubAddrs)
	impair.Set(0, linkProfile{Down: false})

	waitUntil(t, 8*time.Second, "nodes re-register on restarted Hub and re-establish session", func() bool {
		return h2.Snapshot().Registered == 2 &&
			nA.Snapshot().Peers[0].State == "established" &&
			nB.Snapshot().Peers[0].State == "established"
	})
	sendEchoAndVerify(t, listenA, 15)
}

type conditionalRxDropConn struct {
	transport.Conn
	drop *atomic.Bool
}

func (c *conditionalRxDropConn) ReadBatch(packets []transport.Packet) (int, error) {
	for {
		n, err := c.Conn.ReadBatch(packets)
		if err != nil || !c.drop.Load() {
			return n, err
		}
	}
}
