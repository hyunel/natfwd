package node

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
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
	return startImpairedPairWithLog(t, hubs, pathsA, pathsB, sched, wanCountA, wanCountB, tuning, echoTarget, impairA, discardLog())
}

func startImpairedPairWithLog(
	t *testing.T,
	hubs []hub.Target,
	pathsA, pathsB []PathConfig,
	sched wire.ScheduleMode,
	wanCountA, wanCountB int,
	tuning Tuning,
	echoTarget netip.AddrPort,
	impairA *netImpairment,
	logA *slog.Logger,
) (*Node, *Node, netip.AddrPort) {
	t.Helper()
	kA, _ := wire.GenerateKey()
	kB, _ := wire.GenerateKey()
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

	nA, err := New(cfgA, logA)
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

	var logBuf bytes.Buffer
	var logMu sync.Mutex
	captureLog := slog.New(slog.NewTextHandler(&syncWriter{mu: &logMu, buf: &logBuf}, &slog.HandlerOptions{Level: slog.LevelInfo}))

	nA, nB, listenA := startImpairedPairWithLog(t, []hub.Target{{Addrs: hubAddrs, PubKey: hk.Public()}},
		paths, paths, wire.ScheduleFailover, 2, 1, tuning, echoAddr, impair, captureLog)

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

	impair.Set(primary, linkProfile{Down: true})
	waitUntil(t, 5*time.Second, "hitless failover to standby WAN", func() bool {
		g, ok := activeGroupOf(nA)
		return ok && g == standby
	})
	sendEchoAndVerify(t, listenA, 20)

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

	logMu.Lock()
	logged := logBuf.String()
	logMu.Unlock()
	if !strings.Contains(logged, `msg=established`) || !strings.Contains(logged, `msg="route changed"`) || !strings.Contains(logged, `routes=`) {
		t.Fatalf("expected established and route changed logs with active routes, got:\n%s", logged)
	}
}

type syncWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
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

func TestImpair_UDPBlockedTCPFallbackAndAutoUDPRecovery(t *testing.T) {
	prev := pathRecoveryInterval
	pathRecoveryInterval = 500 * time.Millisecond
	t.Cleanup(func() { pathRecoveryInterval = prev })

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

func TestImpair_FailedAutoRetryBlackoutAndBye(t *testing.T) {
	prevRetry := retryAfterFailure
	retryAfterFailure = 350 * time.Millisecond
	t.Cleanup(func() { retryAfterFailure = prevRetry })

	_, hk, hubAddrs := startHubInPkg(t, 2)
	echoAddr, stopEcho := startEchoInPkg(t)
	defer stopEcho()

	impair := newNetImpairment(hubAddrs...)
	impair.Set(0, linkProfile{Down: true})

	var logBuf bytes.Buffer
	var logMu sync.Mutex
	captureLog := slog.New(slog.NewTextHandler(&syncWriter{mu: &logMu, buf: &logBuf}, &slog.HandlerOptions{Level: slog.LevelInfo}))

	tuning := Tuning{Batch: 16, Readers: 1, RcvBuf: 1 << 20, SndBuf: 1 << 20, Keepalive: 250 * time.Millisecond, PunchTimeout: 450 * time.Millisecond}
	paths := []PathConfig{{Transport: wire.TransportUDP, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}, Weight: 1}}

	nA, nB, listenA := startImpairedPairWithLog(t, []hub.Target{{Addrs: hubAddrs, PubKey: hk.Public()}},
		paths, paths, wire.ScheduleFailover, 1, 1, tuning, echoAddr, impair, captureLog)

	// 1. Initial direct block -> both exhaust punching and reach StateFailed.
	waitUntil(t, 5*time.Second, "peers enter failed state", func() bool {
		return nA.Snapshot().Peers[0].State == "failed" && nB.Snapshot().Peers[0].State == "failed"
	})

	// 2. Lift block -> automatic retry recovers from StateFailed to established.
	impair.Set(0, linkProfile{Down: false})
	waitUntil(t, 5*time.Second, "auto-retry recovers from failed state", func() bool {
		return nA.Snapshot().Peers[0].State == "established" && nB.Snapshot().Peers[0].State == "established"
	})
	sendEchoAndVerify(t, listenA, 10)

	// 3. Total blackout -> route cleared and drops out of established -> restore -> re-establishes.
	impair.Set(0, linkProfile{Down: true})
	waitUntil(t, 5*time.Second, "blackout clears active route", func() bool {
		return nA.Snapshot().Peers[0].State != "established"
	})
	impair.Set(0, linkProfile{Down: false})
	waitUntil(t, 6*time.Second, "re-established after blackout", func() bool {
		return nA.Snapshot().Peers[0].State == "established" && nB.Snapshot().Peers[0].State == "established"
	})
	sendEchoAndVerify(t, listenA, 10)

	// 4. Graceful Bye from peer B -> peer A immediately leaves established and logs route cleared.
	nB.Close()
	waitUntil(t, 2*time.Second, "peer A drops established on graceful Bye", func() bool {
		return nA.Snapshot().Peers[0].State != "established"
	})

	logMu.Lock()
	logged := logBuf.String()
	logMu.Unlock()
	if !strings.Contains(logged, `msg="route cleared"`) || !strings.Contains(logged, `why="peer bye"`) {
		t.Fatalf("expected route cleared and peer bye logs, got:\n%s", logged)
	}
}
