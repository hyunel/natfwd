package node

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hyunel/natfwd/internal/hub"
	"github.com/hyunel/natfwd/internal/tunnel"
	"github.com/hyunel/natfwd/internal/wire"
)

func TestNodeConfigPrecedenceMultipathAndTLS(t *testing.T) {
	dir := t.TempDir()
	k1, _ := wire.GenerateKey()
	k2, _ := wire.GenerateKey()
	hubKey, _ := wire.GenerateKey()
	peerKey, _ := wire.GenerateKey()

	keyFile := filepath.Join(dir, "override.key")
	if err := os.WriteFile(keyFile, []byte(k2.Encode()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tomlPath := filepath.Join(dir, "node.toml")
	doc := `
[node]
name = "a"
key = "` + k1.Encode() + `"

[wan]
binds = ["127.0.0.1:0", "[::1]:0"]

[[hub]]
addrs = ["127.0.0.1:10000"]
pubkey = "` + hubKey.Public().String() + `"

[[peer]]
name = "b"
pubkey = "` + peerKey.Public().String() + `"
multipath = "redundant"
paths = [
  { transport = "udp", obfuscate = "stun", weight = 3 },
  { transport = "tcp", obfuscate = "tls", host = "edge.example.com:443", weight = 1 },
]
  [[peer.forward]]
  name = "f1"
  listen = "127.0.0.1:0"
  target = "127.0.0.1:5000"

[tuning]
rcvbuf = "8mb"
sndbuf = "4MiB"
`
	if err := os.WriteFile(tomlPath, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadConfig(tomlPath, Overrides{KeyFile: keyFile})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PrivateKey.Public() != k2.Public() {
		t.Fatal("--key-file did not override TOML inline key")
	}
	if len(cfg.WANBinds) != 2 {
		t.Fatalf("expected 2 WAN binds, got %d", len(cfg.WANBinds))
	}
	if cfg.Peers[0].Multipath != wire.ScheduleRedundant {
		t.Fatalf("multipath = %s, want redundant", cfg.Peers[0].Multipath)
	}
	tcpPath, ok := cfg.Peers[0].Path(wire.TransportTCP)
	if !ok || tcpPath.Obfs.Mode != wire.ObfsTLS || tcpPath.Obfs.Host != "edge.example.com:443" {
		t.Fatalf("unexpected TCP path: %+v", tcpPath)
	}
	if cfg.Tuning.RcvBuf != 8<<20 || cfg.Tuning.SndBuf != 4<<20 {
		t.Fatalf("ParseSize mismatch: rcv=%d snd=%d", cfg.Tuning.RcvBuf, cfg.Tuning.SndBuf)
	}
}

func waitEstablished(t *testing.T, n *Node, timeout time.Duration) PeerStatus {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st := n.Snapshot()
		if len(st.Peers) > 0 && st.Peers[0].State == "established" {
			return st.Peers[0]
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("node %s did not establish within %s: %+v", n.Snapshot().Name, timeout, n.Snapshot().Peers)
	return PeerStatus{}
}

func startNodePair(
	t *testing.T,
	hubPub wire.PublicKey,
	hubAddrs []netip.AddrPort,
	pathsA, pathsB []PathConfig,
	schedA, schedB wire.ScheduleMode,
	wanBindsA, wanBindsB []netip.AddrPort,
	echoTarget netip.AddrPort,
) (*Node, *Node, netip.AddrPort) {
	t.Helper()
	kA, _ := wire.GenerateKey()
	kB, _ := wire.GenerateKey()
	listenA := freeUDPInPkg(t)
	allowAll := tunnel.AllowAny()
	tuning := Tuning{
		Batch:        32,
		Readers:      1,
		RcvBuf:       1 << 20,
		SndBuf:       1 << 20,
		Keepalive:    1 * time.Second,
		PunchTimeout: 2 * time.Second,
	}

	cfgA := &Config{
		Name:       "node-a",
		PrivateKey: kA,
		Hubs:       []hub.Target{{Addrs: hubAddrs, PubKey: hubPub}},
		WANBinds:   wanBindsA,
		Tuning:     tuning,
		Peers: []PeerConfig{{
			Name:      "node-b",
			PubKey:    kB.Public(),
			Multipath: schedA,
			Paths:     pathsA,
			Forwards:  []ForwardConfig{{Name: "echo", Listen: listenA, Target: echoTarget}},
			Allow:     allowAll,
		}},
	}
	cfgB := &Config{
		Name:       "node-b",
		PrivateKey: kB,
		Hubs:       []hub.Target{{Addrs: hubAddrs, PubKey: hubPub}},
		WANBinds:   wanBindsB,
		Tuning:     tuning,
		Peers: []PeerConfig{{
			Name:      "node-a",
			PubKey:    kA.Public(),
			Multipath: schedB,
			Paths:     pathsB,
			Allow:     allowAll,
		}},
	}

	nA, err := New(cfgA, discardLog())
	if err != nil {
		t.Fatal(err)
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

func verifyEchoFlows(t *testing.T, listen netip.AddrPort, numClients, pktsPerClient int) {
	t.Helper()
	var wg sync.WaitGroup
	errCh := make(chan error, numClients)
	for c := range numClients {
		wg.Add(1)
		go func(cid int) {
			defer wg.Done()
			conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(listen))
			if err != nil {
				errCh <- err
				return
			}
			defer conn.Close()
			buf := make([]byte, 2048)
			for i := range pktsPerClient {
				msg := fmt.Sprintf("client-%d-pkt-%04d-payload", cid, i)
				if _, err := conn.Write([]byte(msg)); err != nil {
					errCh <- err
					return
				}
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				n, err := conn.Read(buf)
				if err != nil {
					errCh <- fmt.Errorf("client %d pkt %d read: %w", cid, i, err)
					return
				}
				if string(buf[:n]) != msg {
					errCh <- fmt.Errorf("client %d pkt %d mismatch: got %q want %q", cid, i, buf[:n], msg)
					return
				}
			}
		}(c)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestE2E_TransportsAndObfuscation(t *testing.T) {
	_, hk, hubAddrs := startHubInPkg(t, 2)
	echoAddr, stopEcho := startEchoInPkg(t)
	defer stopEcho()

	cases := []struct {
		name          string
		paths         []PathConfig
		wantTransport string
		wantObfs      string
	}{
		{
			name:          "udp-plain",
			paths:         []PathConfig{{Transport: wire.TransportUDP, Weight: 1}},
			wantTransport: "udp", wantObfs: "none",
		},
		{
			name:          "udp-stun-masked",
			paths:         []PathConfig{{Transport: wire.TransportUDP, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}, Weight: 1}},
			wantTransport: "udp", wantObfs: "stun",
		},
		{
			name:          "tcp-plain",
			paths:         []PathConfig{{Transport: wire.TransportTCP, Weight: 1}},
			wantTransport: "tcp", wantObfs: "none",
		},
		{
			name:          "tcp-http-host",
			paths:         []PathConfig{{Transport: wire.TransportTCP, Obfs: wire.ObfsConfig{Mode: wire.ObfsHTTP, Host: "edge.example.com:443"}, Weight: 1}},
			wantTransport: "tcp", wantObfs: "http",
		},
		{
			name:          "tcp-http-empty-host",
			paths:         []PathConfig{{Transport: wire.TransportTCP, Obfs: wire.ObfsConfig{Mode: wire.ObfsHTTP}, Weight: 1}},
			wantTransport: "tcp", wantObfs: "http",
		},
		{
			name:          "tcp-tls-sni",
			paths:         []PathConfig{{Transport: wire.TransportTCP, Obfs: wire.ObfsConfig{Mode: wire.ObfsTLS, Host: "cdn.example.com:443"}, Weight: 1}},
			wantTransport: "tcp", wantObfs: "tls",
		},
	}

	bind := []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:0")}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nA, nB, listenA := startNodePair(t, hk.Public(), hubAddrs, tc.paths, tc.paths,
				wire.ScheduleFailover, wire.ScheduleFailover, bind, bind, echoAddr)
			stA := waitEstablished(t, nA, 8*time.Second)
			waitEstablished(t, nB, 8*time.Second)
			if stA.Transport != tc.wantTransport || stA.Obfuscate != tc.wantObfs {
				t.Fatalf("got transport=%s obfs=%s, want %s/%s", stA.Transport, stA.Obfuscate, tc.wantTransport, tc.wantObfs)
			}
			verifyEchoFlows(t, listenA, 4, 25)
		})
	}
}

func TestE2E_MultipathModesDualWAN(t *testing.T) {
	_, hk, hubAddrs := startHubInPkg(t, 2)
	echoAddr, stopEcho := startEchoInPkg(t)
	defer stopEcho()

	dualBinds := []netip.AddrPort{
		netip.MustParseAddrPort("127.0.0.1:0"),
		netip.MustParseAddrPort("127.0.0.1:0"),
	}
	paths := []PathConfig{
		{Transport: wire.TransportUDP, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}, Weight: 2},
		{Transport: wire.TransportTCP, Obfs: wire.ObfsConfig{Mode: wire.ObfsTLS, Host: "mp.example.com:443"}, Weight: 1},
	}

	modes := []wire.ScheduleMode{
		wire.ScheduleFailover,
		wire.ScheduleLowestLatency,
		wire.SchedulePerFlow,
		wire.ScheduleWeighted,
		wire.ScheduleRedundant,
	}
	for _, mode := range modes {
		t.Run(mode.String(), func(t *testing.T) {
			nA, nB, listenA := startNodePair(t, hk.Public(), hubAddrs, paths, paths,
				mode, mode, dualBinds, dualBinds, echoAddr)
			waitEstablished(t, nA, 8*time.Second)
			waitEstablished(t, nB, 8*time.Second)

			multiActive := mode == wire.SchedulePerFlow || mode == wire.ScheduleWeighted || mode == wire.ScheduleRedundant
			deadline := time.Now().Add(4 * time.Second)
			for time.Now().Before(deadline) {
				ps := nA.Snapshot().Peers[0].Paths
				if !multiActive && len(ps) >= 2 {
					break
				}
				activeCount := 0
				for _, p := range ps {
					if p.State == "active" {
						activeCount++
					}
				}
				if multiActive && activeCount >= 2 {
					break
				}
				time.Sleep(40 * time.Millisecond)
			}
			st := nA.Snapshot().Peers[0]
			if len(st.Paths) < 2 {
				t.Fatalf("mode %s: expected >=2 validated paths, got %d (%+v)", mode, len(st.Paths), st.Paths)
			}
			if st.Schedule != mode.String() {
				t.Fatalf("mode %s: negotiated schedule = %s", mode, st.Schedule)
			}

			if mode == wire.ScheduleRedundant {
				conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(listenA))
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				seen := make(map[uint32]int)
				var buf [64]byte
				for seq := uint32(1); seq <= 50; seq++ {
					binary.BigEndian.PutUint32(buf[:4], seq)
					_, _ = conn.Write(buf[:16])
					_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
					n, err := conn.Read(buf[:])
					if err != nil || n != 16 {
						t.Fatalf("redundant seq %d read err=%v n=%d", seq, err, n)
					}
					gotSeq := binary.BigEndian.Uint32(buf[:4])
					seen[gotSeq]++
				}
				_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
				if n, err := conn.Read(buf[:]); err == nil && n > 0 {
					t.Fatalf("received unexpected duplicate packet in redundant mode (len=%d)", n)
				}
				if len(seen) != 50 {
					t.Fatalf("expected 50 unique replies, got %d", len(seen))
				}
			} else {
				verifyEchoFlows(t, listenA, 6, 20)
			}

			if multiActive {
				usedPaths := 0
				for _, p := range nA.Snapshot().Peers[0].Paths {
					if p.TxPackets > 0 {
						usedPaths++
					}
				}
				if usedPaths < 2 {
					t.Fatalf("mode %s: expected traffic across >=2 paths, got %+v", mode, nA.Snapshot().Peers[0].Paths)
				}
			}
		})
	}
}

func TestE2E_DiagnoseAndBench(t *testing.T) {
	_, hk, hubAddrs := startHubInPkg(t, 2)
	echoAddr, stopEcho := startEchoInPkg(t)
	defer stopEcho()

	dk, _ := wire.GenerateKey()
	d, err := hub.Diagnose(hub.DiagnoseOptions{
		PrivateKey: dk,
		WANBind:    netip.MustParseAddrPort("127.0.0.1:0"),
		Hubs:       []hub.Target{{Addrs: hubAddrs, PubKey: hk.Public()}},
		Wait:       1500 * time.Millisecond,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d.Reachable != 2 {
		t.Fatalf("diag reachable = %d, want 2", d.Reachable)
	}

	paths := []PathConfig{{Transport: wire.TransportUDP, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}, Weight: 1}}
	bind := []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:0")}
	kA, _ := wire.GenerateKey()
	kB, _ := wire.GenerateKey()
	allowAll := tunnel.AllowAny()
	tuning := Tuning{Batch: 32, Readers: 1, RcvBuf: 1 << 20, SndBuf: 1 << 20, Keepalive: 2 * time.Second, PunchTimeout: 2 * time.Second}

	nB, err := New(&Config{
		Name: "bench-b", PrivateKey: kB, WANBinds: bind, Tuning: tuning,
		Hubs:  []hub.Target{{Addrs: hubAddrs, PubKey: hk.Public()}},
		Peers: []PeerConfig{{Name: "bench-a", PubKey: kA.Public(), Paths: paths, Allow: allowAll}},
	}, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	errB := make(chan error, 1)
	go func() { errB <- nB.Run() }()
	defer func() { nB.Close(); <-errB }()
	<-nB.Ready()

	benchCfg := &Config{
		Name: "bench-a", PrivateKey: kA, WANBinds: bind, Tuning: tuning,
		Hubs: []hub.Target{{Addrs: hubAddrs, PubKey: hk.Public()}},
		Peers: []PeerConfig{{
			Name: "bench-b", PubKey: kB.Public(), Paths: paths, Allow: allowAll,
			Forwards: []ForwardConfig{{Name: "echo", Listen: freeUDPInPkg(t), Target: echoAddr}},
		}},
	}
	rep, err := RunBench(benchCfg, discardLog(), "bench-b", BenchOptions{Duration: 400 * time.Millisecond, DatagramSize: 1000}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.PingRecv == 0 || rep.UploadMbps <= 0 || rep.DownloadMbps <= 0 {
		t.Fatalf("unexpected bench report: %+v", rep)
	}
	t.Logf("Bench (STUN+mask over data plane): rtt_avg=%s jitter=%s up=%.1f Mbps (loss=%.1f%%) down=%.1f Mbps (loss=%.1f%%)",
		rep.RTTAvg, rep.Jitter, rep.UploadMbps, rep.UploadLossPct, rep.DownloadMbps, rep.DownloadLossPct)
}

func TestE2E_DPIProxyBlocksPlainAllowsObfs(t *testing.T) {
	kA, _ := wire.GenerateKey()
	kB, _ := wire.GenerateKey()
	keysA, _ := wire.Derive(kA, kB.Public(), wire.PurposePeer)
	keysB, _ := wire.Derive(kB, kA.Public(), wire.PurposePeer)

	var blockedPlain, blockedObfs atomic.Int64
	dpiInspect := func(pkt []byte) bool {
		return !bytes.Contains(pkt, wire.Magic[:])
	}

	plain := append(bytes.Clone(wire.Magic[:]), make([]byte, 64)...)
	if !dpiInspect(plain) {
		blockedPlain.Add(1)
	}
	if blockedPlain.Load() != 1 {
		t.Fatal("DPI should block plaintext protocol magic")
	}

	protA := wire.NewProtector(wire.ObfsConfig{Mode: wire.ObfsSTUN}, keysA)
	protB := wire.NewProtector(wire.ObfsConfig{Mode: wire.ObfsSTUN}, keysB)

	hsWire := protA.WrapHandshakeRequest(nil, plain)
	if !dpiInspect(hsWire) {
		blockedObfs.Add(1)
	}
	ctrlWire := protA.SealControl(nil, plain)
	if !dpiInspect(ctrlWire) {
		blockedObfs.Add(1)
	}
	kind, recovered, unmasked := protB.OpenDataOrControl(ctrlWire)
	if !unmasked || kind != wire.PacketKindControl || !bytes.Equal(recovered, plain) {
		t.Fatal("failed to unmask obfuscated control frame")
	}
	if blockedObfs.Load() != 0 {
		t.Fatalf("DPI blocked %d obfuscated packets", blockedObfs.Load())
	}
}

func TestE2E_GracefulByeProviderFlowScaleAndNFW5Payload(t *testing.T) {
	_, hk, hubAddrs := startHubInPkg(t, 2)
	echoAddr, stopEcho := startEchoInPkg(t)
	defer stopEcho()

	// 1. Verify TCP forwarding cleanly delivers user payloads starting with literal "NFW5" magic bytes,
	// and Provider memory stays compact (< 40 MiB) across 256 concurrent client flows.
	bind := []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:0")}
	tcpPaths := []PathConfig{{Transport: wire.TransportTCP, Obfs: wire.ObfsConfig{Mode: wire.ObfsTLS, Host: "scale.example.com:443"}, Weight: 1}}
	nA, nB, listenA := startNodePair(t, hk.Public(), hubAddrs, tcpPaths, tcpPaths,
		wire.ScheduleFailover, wire.ScheduleFailover, bind, bind, echoAddr)
	waitEstablished(t, nA, 6*time.Second)
	waitEstablished(t, nB, 6*time.Second)

	runtime.GC()
	var mBefore runtime.MemStats
	runtime.ReadMemStats(&mBefore)

	const flows = 256
	conns := make([]*net.UDPConn, flows)
	magicPayload := append([]byte("NFW5"), bytes.Repeat([]byte("payload-"), 12)...)
	for i := range flows {
		c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(listenA))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		conns[i] = c
		if _, err := c.Write(magicPayload); err != nil {
			t.Fatal(err)
		}
	}
	buf := make([]byte, 256)
	for i := range flows {
		_ = conns[i].SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := conns[i].Read(buf)
		if err != nil || !bytes.Equal(buf[:n], magicPayload) {
			t.Fatalf("flow %d NFW5-prefixed payload failed: err=%v got=%x", i, err, buf[:n])
		}
	}
	runtime.GC()
	var mAfter runtime.MemStats
	runtime.ReadMemStats(&mAfter)
	heapDeltaMiB := float64(int64(mAfter.HeapAlloc)-int64(mBefore.HeapAlloc)) / (1 << 20)
	if heapDeltaMiB > 40 {
		t.Fatalf("256 provider flows used %.2f MiB heap, want <= 40 MiB", heapDeltaMiB)
	}

	// 2. Verify graceful Bye over UDP immediately transitions peer out of "established" (< 500ms even with 10s Keepalive).
	udpPaths := []PathConfig{{Transport: wire.TransportUDP, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}, Weight: 1}}
	k1, _ := wire.GenerateKey()
	k2, _ := wire.GenerateKey()
	slowTuning := Tuning{Batch: 16, Readers: 1, RcvBuf: 1 << 20, SndBuf: 1 << 20, Keepalive: 10 * time.Second, PunchTimeout: 2 * time.Second}
	uA, err := New(&Config{
		Name: "bye-a", PrivateKey: k1, WANBinds: bind, Tuning: slowTuning,
		Hubs:  []hub.Target{{Addrs: hubAddrs, PubKey: hk.Public()}},
		Peers: []PeerConfig{{Name: "bye-b", PubKey: k2.Public(), Paths: udpPaths, Allow: tunnel.AllowAny()}},
	}, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	uB, err := New(&Config{
		Name: "bye-b", PrivateKey: k2, WANBinds: bind, Tuning: slowTuning,
		Hubs:  []hub.Target{{Addrs: hubAddrs, PubKey: hk.Public()}},
		Peers: []PeerConfig{{Name: "bye-a", PubKey: k1.Public(), Paths: udpPaths, Allow: tunnel.AllowAny()}},
	}, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	errUA, errUB := make(chan error, 1), make(chan error, 1)
	go func() { errUA <- uA.Run() }()
	go func() { errUB <- uB.Run() }()
	var closeUA sync.Once
	stopUA := func() { closeUA.Do(func() { uA.Close(); <-errUA }) }
	defer func() { stopUA(); uB.Close(); <-errUB }()
	<-uA.Ready()
	<-uB.Ready()
	waitEstablished(t, uA, 6*time.Second)
	waitEstablished(t, uB, 6*time.Second)

	t0 := time.Now()
	stopUA()
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if uB.Snapshot().Peers[0].State != "established" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if uB.Snapshot().Peers[0].State == "established" {
		t.Fatalf("peer B remained established %v after graceful Close() despite Bye frame", time.Since(t0))
	}
}
