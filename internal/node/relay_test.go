package node

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/hyunel/natfwd/internal/hub"
	"github.com/hyunel/natfwd/internal/transport"
	"github.com/hyunel/natfwd/internal/tunnel"
	"github.com/hyunel/natfwd/internal/wire"
)

// peerMatrix simulates arbitrary per-pair NAT/firewall topologies and latency profiles on real UDP sockets.
type pairKey struct{ a, b string }

func canonicalPair(x, y string) pairKey {
	if x > y {
		return pairKey{a: y, b: x}
	}
	return pairKey{a: x, b: y}
}

type pairProfile struct {
	Blocked bool
	Delay   time.Duration
}

type peerMatrix struct {
	mu    sync.RWMutex
	owner map[netip.AddrPort]string
	links map[pairKey]pairProfile
}

func newPeerMatrix() *peerMatrix {
	return &peerMatrix{
		owner: make(map[netip.AddrPort]string),
		links: make(map[pairKey]pairProfile),
	}
}

func (m *peerMatrix) Block(a, b string) {
	m.mu.Lock()
	k := canonicalPair(a, b)
	p := m.links[k]
	p.Blocked = true
	m.links[k] = p
	m.mu.Unlock()
}

func (m *peerMatrix) Unblock(a, b string) {
	m.mu.Lock()
	k := canonicalPair(a, b)
	p := m.links[k]
	p.Blocked = false
	m.links[k] = p
	m.mu.Unlock()
}

func (m *peerMatrix) SetDelay(a, b string, oneWay time.Duration) {
	m.mu.Lock()
	k := canonicalPair(a, b)
	p := m.links[k]
	p.Delay = oneWay
	m.links[k] = p
	m.mu.Unlock()
}

func (m *peerMatrix) lookup(self string, remote netip.AddrPort) pairProfile {
	remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	m.mu.RLock()
	peerName, ok := m.owner[remote]
	var prof pairProfile
	if ok && peerName != self {
		prof = m.links[canonicalPair(self, peerName)]
	}
	m.mu.RUnlock()
	return prof
}

func (m *peerMatrix) wrap(nodeName string) func(int, transport.Conn) transport.Conn {
	return func(_ int, c transport.Conn) transport.Conn {
		ap := c.LocalAddr()
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		m.mu.Lock()
		m.owner[ap] = nodeName
		m.mu.Unlock()
		return newSimConn(c, func(dst netip.AddrPort) (bool, time.Duration) {
			prof := m.lookup(nodeName, dst)
			return prof.Blocked, prof.Delay
		}, func(src netip.AddrPort) bool {
			return !m.lookup(nodeName, src).Blocked
		})
	}
}

func startMatrixNodeStoppable(t *testing.T, cfg *Config, mat *peerMatrix) (*Node, func()) {
	t.Helper()
	n, err := New(cfg, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	if mat != nil {
		n.mux.wrapUDP = mat.wrap(cfg.Name)
	}
	errc := make(chan error, 1)
	go func() { errc <- n.Run() }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			n.Close()
			<-errc
		})
	}
	t.Cleanup(stop)
	<-n.Ready()
	return n, stop
}

func startMatrixNode(t *testing.T, cfg *Config, mat *peerMatrix) *Node {
	n, _ := startMatrixNodeStoppable(t, cfg, mat)
	return n
}

func peerStatusByName(st Status, name string) (PeerStatus, bool) {
	for _, p := range st.Peers {
		if p.Name == name {
			return p, true
		}
	}
	return PeerStatus{}, false
}

// 1. Static Public IP (Zero Hub! No hole-punching needed):
// - Both Controller/Follower key orderings over UDP+STUN without any Hub
// - TCP+TLS static public IP without any Hub
// - Zero-Hub 3-node topology: two NAT peers (A, C) connect to static-IP peer S (relay=true),
//   auto-discover S via `via = ["*"]`, signal & relay data through S, and run RunBench with ZERO Hub!
func TestStaticPublicIP_ZeroHubDirectAndPeerRelay(t *testing.T) {
	echoAddr, stopEcho := startEchoInPkg(t)
	defer stopEcho()
	bind := []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:0")}
	tuning := Tuning{Batch: 32, Readers: 1, RcvBuf: 1 << 20, SndBuf: 1 << 20, Keepalive: 500 * time.Millisecond, PunchTimeout: 1500 * time.Millisecond}

	for _, serverIsController := range []bool{false, true} {
		name := "client-controller"
		if serverIsController {
			name = "server-controller"
		}
		t.Run(name, func(t *testing.T) {
			kCli, _ := wire.GenerateKey()
			kSrv, _ := wire.GenerateKey()
			srvLess := kSrv.Public().String() < kCli.Public().String()
			if serverIsController != srvLess {
				kCli, kSrv = kSrv, kCli
			}

			udpSTUN := []PathConfig{{Transport: wire.TransportUDP, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}, Weight: 1}}
			// Server has fixed public IP:port, Hubs = nil, and knows ZERO endpoints for client!
			nSrv := startMatrixNode(t, &Config{
				Name: "static-srv", PrivateKey: kSrv, WANBinds: bind, Tuning: tuning,
				Peers: []PeerConfig{{Name: "nat-cli", PubKey: kCli.Public(), Paths: udpSTUN, Allow: tunnel.AllowAny()}},
			}, nil)
			srvEndpoint := nSrv.WANAddrs()[0]

			listenCli := freeUDPInPkg(t)
			// Client sits behind NAT (ephemeral port), Hubs = nil, only knows static-srv's endpoints!
			nCli := startMatrixNode(t, &Config{
				Name: "nat-cli", PrivateKey: kCli, WANBinds: bind, Tuning: tuning,
				Peers: []PeerConfig{{
					Name: "static-srv", PubKey: kSrv.Public(), Endpoints: []netip.AddrPort{srvEndpoint},
					Paths:    []PathConfig{{Transport: wire.TransportUDP, Weight: 1}}, // asymmetric obfs: none + stun -> stun!
					Forwards: []ForwardConfig{{Name: "echo", Listen: listenCli, Target: echoAddr}},
					Allow:    tunnel.AllowAny(),
				}},
			}, nil)

			waitUntil(t, 4*time.Second, "zero-hub static IP established", func() bool {
				psC, okC := peerStatusByName(nCli.Snapshot(), "static-srv")
				psS, okS := peerStatusByName(nSrv.Snapshot(), "nat-cli")
				return okC && okS && psC.State == "established" && psS.State == "established" && psC.Obfuscate == "stun"
			})
			sendEchoAndVerify(t, listenCli, 20)
		})
	}

	t.Run("delayed-start-and-server-reboot", func(t *testing.T) {
		for _, serverIsController := range []bool{false, true} {
			roleName := "client-controller"
			if serverIsController {
				roleName = "server-controller"
			}
			t.Run(roleName, func(t *testing.T) {
				kCli, _ := wire.GenerateKey()
				kSrv, _ := wire.GenerateKey()
				if (kSrv.Public().String() < kCli.Public().String()) != serverIsController {
					kCli, kSrv = kSrv, kCli
				}
				srvAddr := freeUDPInPkg(t)
				fastTuning := Tuning{Batch: 16, Readers: 1, RcvBuf: 1 << 20, SndBuf: 1 << 20, Keepalive: 250 * time.Millisecond, PunchTimeout: 700 * time.Millisecond}
				udpSTUN := []PathConfig{{Transport: wire.TransportUDP, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}, Weight: 1}}

				// Start NATted client FIRST while static-srv is completely offline!
				listenCli := freeUDPInPkg(t)
				nCli := startMatrixNode(t, &Config{
					Name: "nat-cli", PrivateKey: kCli, WANBinds: bind, Tuning: fastTuning,
					Peers: []PeerConfig{{
						Name: "static-srv", PubKey: kSrv.Public(), Endpoints: []netip.AddrPort{srvAddr},
						Paths:    udpSTUN,
						Forwards: []ForwardConfig{{Name: "echo", Listen: listenCli, Target: echoAddr}},
						Allow:    tunnel.AllowAny(),
					}},
				}, nil)

				time.Sleep(450 * time.Millisecond)

				startSrv := func() (*Node, func()) {
					n, err := New(&Config{
						Name: "static-srv", PrivateKey: kSrv, WANBinds: []netip.AddrPort{srvAddr}, Tuning: fastTuning,
						Peers: []PeerConfig{{Name: "nat-cli", PubKey: kCli.Public(), Paths: udpSTUN, Allow: tunnel.AllowAny()}},
					}, discardLog())
					if err != nil {
						t.Fatal(err)
					}
					errc := make(chan error, 1)
					go func() { errc <- n.Run() }()
					var once sync.Once
					stop := func() {
						once.Do(func() {
							n.Close()
							<-errc
						})
					}
					t.Cleanup(stop)
					<-n.Ready()
					return n, stop
				}

				// 1. Late boot of static-IP server -> must establish automatically without any Hub.
				nSrv1, stopSrv1 := startSrv()
				waitUntil(t, 6*time.Second, "established after late static-srv startup", func() bool {
					psC, okC := peerStatusByName(nCli.Snapshot(), "static-srv")
					psS, okS := peerStatusByName(nSrv1.Snapshot(), "nat-cli")
					return okC && okS && psC.State == "established" && psS.State == "established"
				})
				sendEchoAndVerify(t, listenCli, 15)

				// 2. Reboot static-IP server (wipes learned client NAT endpoint & rotates SessionID) ->
				// client detects silence timeout, re-signals static endpoint, and reconnects cleanly!
				stopSrv1()
				waitUntil(t, 5*time.Second, "client detects static-srv outage", func() bool {
					psC, okC := peerStatusByName(nCli.Snapshot(), "static-srv")
					return okC && psC.State != "established"
				})

				nSrv2, _ := startSrv()
				waitUntil(t, 8*time.Second, "re-established after static-srv reboot", func() bool {
					psC, okC := peerStatusByName(nCli.Snapshot(), "static-srv")
					psS, okS := peerStatusByName(nSrv2.Snapshot(), "nat-cli")
					return okC && okS && psC.State == "established" && psS.State == "established"
				})
				sendEchoAndVerify(t, listenCli, 15)
			})
		}
	})

	t.Run("zero-hub-tcp-tls-and-3node-peer-relay", func(t *testing.T) {
		mat := newPeerMatrix()
		mat.Block("nat-a", "nat-c") // A and C are behind incompatible Symmetric NATs and have NO Hub!

		kS, _ := wire.GenerateKey()
		kA, _ := wire.GenerateKey()
		kC, _ := wire.GenerateKey()
		tcpTLS := []PathConfig{{Transport: wire.TransportTCP, Obfs: wire.ObfsConfig{Mode: wire.ObfsTLS, Host: "static.example.com:443"}, Weight: 1}}
		udpOnly := []PathConfig{{Transport: wire.TransportUDP, Weight: 1}}

		// Static-IP peer S: NO Hub! Connects to A over TCP+TLS and C over UDP, allowing A<->C relay via ACL!
		nS := startMatrixNode(t, &Config{
			Name: "static-s", PrivateKey: kS, WANBinds: bind, Tuning: tuning,
			Peers: []PeerConfig{
				{Name: "nat-a", PubKey: kA.Public(), AllowPeers: []wire.KeyID{kC.Public().ID()}, Paths: tcpTLS, Allow: tunnel.DenyAll()},
				{Name: "nat-c", PubKey: kC.Public(), AllowPeers: []wire.KeyID{kA.Public().ID()}, Paths: udpOnly, Allow: tunnel.DenyAll()},
			},
		}, mat)
		sEndpoint := nS.WANAddrs()[0]

		nC := startMatrixNode(t, &Config{
			Name: "nat-c", PrivateKey: kC, WANBinds: bind, Tuning: tuning,
			Peers: []PeerConfig{
				{Name: "static-s", PubKey: kS.Public(), Endpoints: []netip.AddrPort{sEndpoint}, Paths: udpOnly, Allow: tunnel.DenyAll()},
				{
					Name: "nat-a", PubKey: kA.Public(),
					Paths: []PathConfig{{Transport: wire.TransportRelay, Wildcard: true, Weight: 1}},
					Allow: tunnel.AllowAny(),
				},
			},
		}, mat)

		listenA := freeUDPInPkg(t)
		nA := startMatrixNode(t, &Config{
			Name: "nat-a", PrivateKey: kA, WANBinds: bind, Tuning: tuning,
			Peers: []PeerConfig{
				{Name: "static-s", PubKey: kS.Public(), Endpoints: []netip.AddrPort{sEndpoint}, Paths: tcpTLS, Allow: tunnel.DenyAll()},
				{
					Name: "nat-c", PubKey: kC.Public(),
					Paths: []PathConfig{
						{Transport: wire.TransportUDP, Priority: 1, Weight: 1},
						{Transport: wire.TransportRelay, Wildcard: true, Priority: 2, Weight: 1},
					},
					Forwards: []ForwardConfig{{Name: "echo", Listen: listenA, Target: echoAddr}},
					Allow:    tunnel.AllowAny(),
				},
			},
		}, mat)

		waitUntil(t, 6*time.Second, "zero-hub nat-a <-> nat-c established via static-s", func() bool {
			psAS, okAS := peerStatusByName(nA.Snapshot(), "static-s")
			psAC, okAC := peerStatusByName(nA.Snapshot(), "nat-c")
			psCA, okCA := peerStatusByName(nC.Snapshot(), "nat-a")
			return okAS && psAS.Transport == "tcp" && psAS.Obfuscate == "tls" &&
				okAC && psAC.State == "established" && psAC.Endpoint == "via:static-s" &&
				okCA && psCA.State == "established" && psCA.Endpoint == "via:static-s"
		})
		sendEchoAndVerify(t, listenA, 25)
	})
}

// 2. 1-Hop Peer Relay + RunBench across mixed underlay transports with peer-reflexive return path on B!
func TestRelay_1HopBlockedDirectAndBench(t *testing.T) {
	_, hk, hubAddrs := startHubInPkg(t, 2)
	echoAddr, stopEcho := startEchoInPkg(t)
	defer stopEcho()

	mat := newPeerMatrix()
	mat.Block("node-a", "node-b")

	kA, _ := wire.GenerateKey()
	kR, _ := wire.GenerateKey()
	kB, _ := wire.GenerateKey()
	hubs := []hub.Target{{Addrs: hubAddrs, PubKey: hk.Public()}}
	bind := []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:0")}
	tuning := Tuning{Batch: 32, Readers: 1, RcvBuf: 1 << 20, SndBuf: 1 << 20, Keepalive: 500 * time.Millisecond, PunchTimeout: 1500 * time.Millisecond}

	udpSTUN := []PathConfig{{Transport: wire.TransportUDP, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}, Weight: 1}}
	chainR, _ := wire.NewRelayChain(kR.Public().ID())

	nR := startMatrixNode(t, &Config{
		Name: "peer-r", PrivateKey: kR, Hubs: hubs, WANBinds: bind, Tuning: tuning,
		Peers: []PeerConfig{
			{Name: "node-a", PubKey: kA.Public(), AllowAllPeers: true, Paths: udpSTUN, Allow: tunnel.DenyAll()},
			{Name: "node-b", PubKey: kB.Public(), AllowAllPeers: true, Paths: udpSTUN, Allow: tunnel.DenyAll()},
		},
	}, mat)

	// Server B has NO explicit via config for node-a -> learns reverse relay peer-reflexively!
	nB := startMatrixNode(t, &Config{
		Name: "node-b", PrivateKey: kB, Hubs: hubs, WANBinds: bind, Tuning: tuning,
		Peers: []PeerConfig{
			{Name: "peer-r", PubKey: kR.Public(), Paths: udpSTUN, Allow: tunnel.DenyAll()},
			{Name: "node-a", PubKey: kA.Public(), Paths: udpSTUN, Allow: tunnel.AllowAny()},
		},
	}, mat)

	listenA := freeUDPInPkg(t)
	nA := startMatrixNode(t, &Config{
		Name: "node-a", PrivateKey: kA, Hubs: hubs, WANBinds: bind, Tuning: tuning,
		Peers: []PeerConfig{
			{Name: "peer-r", PubKey: kR.Public(), Paths: udpSTUN, Allow: tunnel.DenyAll()},
			{
				Name: "node-b", PubKey: kB.Public(),
				Paths: []PathConfig{
					{Transport: wire.TransportUDP, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}, Priority: 1, Weight: 1},
					{Transport: wire.TransportRelay, Relay: chainR, Priority: 2, Weight: 1},
				},
				Forwards: []ForwardConfig{{Name: "echo", Listen: listenA, Target: echoAddr}},
				Allow:    tunnel.AllowAny(),
			},
		},
	}, mat)

	waitUntil(t, 6*time.Second, "node-a <-> node-b established via peer-r", func() bool {
		psA, okA := peerStatusByName(nA.Snapshot(), "node-b")
		psB, okB := peerStatusByName(nB.Snapshot(), "node-a")
		return okA && okB && psA.State == "established" && psA.Endpoint == "via:peer-r" && psB.State == "established"
	})
	sendEchoAndVerify(t, listenA, 30)
	if stR := nR.Snapshot(); stR.RelayedPackets < 60 || stR.RelayedBytes == 0 {
		t.Fatalf("unexpected relay stats on R: %+v", stR)
	}

	// Verify RunBench over Zero-Hub Peer Relay!
	kBench, _ := wire.GenerateKey()
	kR2, _ := wire.GenerateKey()
	kSrv, _ := wire.GenerateKey()
	nR2 := startMatrixNode(t, &Config{
		Name: "r2", PrivateKey: kR2, WANBinds: bind, Tuning: tuning,
		Peers: []PeerConfig{
			{Name: "bench-cli", PubKey: kBench.Public(), AllowAllPeers: true, Paths: udpSTUN, Allow: tunnel.DenyAll()},
			{Name: "bench-srv", PubKey: kSrv.Public(), AllowAllPeers: true, Paths: udpSTUN, Allow: tunnel.DenyAll()},
		},
	}, nil)
	r2Ep := []netip.AddrPort{nR2.WANAddrs()[0]}
	_ = startMatrixNode(t, &Config{
		Name: "bench-srv", PrivateKey: kSrv, WANBinds: bind, Tuning: tuning,
		Peers: []PeerConfig{
			{Name: "r2", PubKey: kR2.Public(), Endpoints: r2Ep, Paths: udpSTUN, Allow: tunnel.DenyAll()},
			{Name: "bench-cli", PubKey: kBench.Public(), Paths: []PathConfig{{Transport: wire.TransportRelay, Wildcard: true, Weight: 1}}, Allow: tunnel.AllowAny()},
		},
	}, nil)
	benchCfg := &Config{
		Name: "bench-cli", PrivateKey: kBench, WANBinds: bind, Tuning: tuning,
		Peers: []PeerConfig{
			{Name: "r2", PubKey: kR2.Public(), Endpoints: r2Ep, Paths: udpSTUN, Allow: tunnel.DenyAll()},
			{Name: "bench-srv", PubKey: kSrv.Public(), Paths: []PathConfig{{Transport: wire.TransportRelay, Wildcard: true, Weight: 1}}, Allow: tunnel.AllowAny()},
		},
	}
	rep, err := RunBench(benchCfg, discardLog(), "bench-srv", BenchOptions{Duration: 250 * time.Millisecond, DatagramSize: 1000}, nil)
	if err != nil {
		t.Fatalf("RunBench over Zero-Hub Peer Relay failed: %v", err)
	}
	if rep.PingRecv == 0 || rep.UploadMbps <= 0 || rep.DownloadMbps <= 0 {
		t.Fatalf("unexpected relay bench report: %+v", rep)
	}
	t.Logf("Bench (Zero-Hub 1-Hop Peer Relay): rtt_avg=%s up=%.1f Mbps down=%.1f Mbps", rep.RTTAvg, rep.UploadMbps, rep.DownloadMbps)
}

// 3. 2-Hop Multi-Relay Chain (A -> R1 -> R2 -> B) + Record-Route + Fast ChanRelayNack Failover!
func TestRelay_2HopChainWildcardAndFastNackFailover(t *testing.T) {
	_, hk, hubAddrs := startHubInPkg(t, 2)
	echoAddr, stopEcho := startEchoInPkg(t)
	defer stopEcho()

	mat := newPeerMatrix()
	mat.Block("a", "b")
	mat.Block("a", "r2")
	mat.Block("r1", "b")

	kA, _ := wire.GenerateKey()
	kB, _ := wire.GenerateKey()
	kR1, _ := wire.GenerateKey()
	kR2, _ := wire.GenerateKey()
	kR3, _ := wire.GenerateKey()

	hubs := []hub.Target{{Addrs: hubAddrs, PubKey: hk.Public()}}
	bind := []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:0")}
	tuning := Tuning{Batch: 32, Readers: 1, RcvBuf: 1 << 20, SndBuf: 1 << 20, Keepalive: 15 * time.Second, PunchTimeout: 1500 * time.Millisecond}
	udpOnly := []PathConfig{{Transport: wire.TransportUDP, Weight: 1}}

	_ = startMatrixNode(t, &Config{
		Name: "r1", PrivateKey: kR1, Hubs: hubs, WANBinds: bind, Tuning: tuning,
		Peers: []PeerConfig{
			{Name: "a", PubKey: kA.Public(), AllowAllPeers: true, Paths: udpOnly, Allow: tunnel.DenyAll()},
			{Name: "r2", PubKey: kR2.Public(), AllowAllPeers: true, Paths: udpOnly, Allow: tunnel.DenyAll()},
		},
	}, mat)

	_, stopR2 := startMatrixNodeStoppable(t, &Config{
		Name: "r2", PrivateKey: kR2, Hubs: hubs, WANBinds: bind, Tuning: tuning,
		Peers: []PeerConfig{
			{Name: "r1", PubKey: kR1.Public(), AllowAllPeers: true, Paths: udpOnly, Allow: tunnel.DenyAll()},
			{Name: "b", PubKey: kB.Public(), AllowAllPeers: true, Paths: udpOnly, Allow: tunnel.DenyAll()},
		},
	}, mat)

	_ = startMatrixNode(t, &Config{
		Name: "r3", PrivateKey: kR3, Hubs: hubs, WANBinds: bind, Tuning: tuning,
		Peers: []PeerConfig{
			{Name: "a", PubKey: kA.Public(), AllowAllPeers: true, Paths: udpOnly, Allow: tunnel.DenyAll()},
			{Name: "b", PubKey: kB.Public(), AllowAllPeers: true, Paths: udpOnly, Allow: tunnel.DenyAll()},
		},
	}, mat)

	nB := startMatrixNode(t, &Config{
		Name: "b", PrivateKey: kB, Hubs: hubs, WANBinds: bind, Tuning: tuning,
		Peers: []PeerConfig{
			{Name: "r2", PubKey: kR2.Public(), Paths: udpOnly, Allow: tunnel.DenyAll()},
			{Name: "r3", PubKey: kR3.Public(), Paths: udpOnly, Allow: tunnel.DenyAll()},
			{
				Name: "a", PubKey: kA.Public(),
				Paths: []PathConfig{{Transport: wire.TransportRelay, Wildcard: true, Priority: 1, Weight: 1}},
				Allow: tunnel.AllowAny(),
			},
		},
	}, mat)

	chain2Hop, _ := wire.NewRelayChain(kR1.Public().ID(), kR2.Public().ID())
	chainBackup, _ := wire.NewRelayChain(kR3.Public().ID())
	listenA := freeUDPInPkg(t)
	nA := startMatrixNode(t, &Config{
		Name: "a", PrivateKey: kA, Hubs: hubs, WANBinds: bind, Tuning: tuning,
		Peers: []PeerConfig{
			{Name: "r1", PubKey: kR1.Public(), Paths: udpOnly, Allow: tunnel.DenyAll()},
			{Name: "r3", PubKey: kR3.Public(), Paths: udpOnly, Allow: tunnel.DenyAll()},
			{
				Name: "b", PubKey: kB.Public(),
				Paths: []PathConfig{
					{Transport: wire.TransportRelay, Relay: chain2Hop, Priority: 1, Weight: 1},
					{Transport: wire.TransportRelay, Relay: chainBackup, Priority: 2, Weight: 1},
				},
				Forwards: []ForwardConfig{{Name: "echo", Listen: listenA, Target: echoAddr}},
				Allow:    tunnel.AllowAny(),
			},
		},
	}, mat)

	want2HopEp := "via:r1->" + kR2.Public().ID().Short()
	waitUntil(t, 6*time.Second, "2-hop primary via r1->r2 and standby via r3", func() bool {
		psA, ok := peerStatusByName(nA.Snapshot(), "b")
		if !ok || psA.State != "established" || psA.Endpoint != want2HopEp {
			return false
		}
		hasStandbyR3 := false
		for _, p := range psA.Paths {
			if p.Endpoint == "via:r3" && (p.State == "standby" || p.State == "active") {
				hasStandbyR3 = true
			}
		}
		psB, okB := peerStatusByName(nB.Snapshot(), "a")
		return hasStandbyR3 && okB && psB.State == "established"
	})
	sendEchoAndVerify(t, listenA, 15)

	tDown := time.Now()
	stopR2()
	probeConn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(listenA))
	if err != nil {
		t.Fatal(err)
	}
	defer probeConn.Close()
	_, _ = probeConn.Write([]byte("trigger-nack"))

	waitUntil(t, 1*time.Second, "fast ChanRelayNack failover from 2-hop r1->r2 to backup via:r3", func() bool {
		_, _ = probeConn.Write([]byte("trigger-nack"))
		psA, ok := peerStatusByName(nA.Snapshot(), "b")
		return ok && psA.State == "established" && psA.Endpoint == "via:r3"
	})
	t.Logf("2-hop -> backup relay NACK failover completed in %v (Keepalive=15s)", time.Since(tDown).Round(time.Millisecond))
	sendEchoAndVerify(t, listenA, 20)
}

// 4. Relay -> Direct Hitless Upgrade & Direct -> Relay Instant Fallback!
func TestRelay_DirectBlockedUpgradeAndFallback(t *testing.T) {
	origUpgrade := relayUpgradeInterval
	relayUpgradeInterval = 250 * time.Millisecond
	t.Cleanup(func() { relayUpgradeInterval = origUpgrade })

	_, hk, hubAddrs := startHubInPkg(t, 2)
	echoAddr, stopEcho := startEchoInPkg(t)
	defer stopEcho()

	mat := newPeerMatrix()
	mat.Block("a", "b")

	kA, _ := wire.GenerateKey()
	kB, _ := wire.GenerateKey()
	if string(kA.Public().String()) > string(kB.Public().String()) {
		kA, kB = kB, kA
	}
	kR, _ := wire.GenerateKey()

	hubs := []hub.Target{{Addrs: hubAddrs, PubKey: hk.Public()}}
	bind := []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:0")}
	tuning := Tuning{Batch: 16, Readers: 1, RcvBuf: 1 << 20, SndBuf: 1 << 20, Keepalive: 400 * time.Millisecond, PunchTimeout: 1500 * time.Millisecond}
	udpOnly := []PathConfig{{Transport: wire.TransportUDP, Weight: 1}}
	chainR, _ := wire.NewRelayChain(kR.Public().ID())

	_ = startMatrixNode(t, &Config{
		Name: "r", PrivateKey: kR, Hubs: hubs, WANBinds: bind, Tuning: tuning,
		Peers: []PeerConfig{
			{Name: "a", PubKey: kA.Public(), AllowAllPeers: true, Paths: udpOnly, Allow: tunnel.DenyAll()},
			{Name: "b", PubKey: kB.Public(), AllowAllPeers: true, Paths: udpOnly, Allow: tunnel.DenyAll()},
		},
	}, mat)

	tieredPaths := []PathConfig{
		{Transport: wire.TransportUDP, Priority: 1, Weight: 1},
		{Transport: wire.TransportRelay, Relay: chainR, Priority: 2, Weight: 1},
	}
	_ = startMatrixNode(t, &Config{
		Name: "b", PrivateKey: kB, Hubs: hubs, WANBinds: bind, Tuning: tuning,
		Peers: []PeerConfig{
			{Name: "r", PubKey: kR.Public(), Paths: udpOnly, Allow: tunnel.DenyAll()},
			{Name: "a", PubKey: kA.Public(), Paths: tieredPaths, Allow: tunnel.AllowAny()},
		},
	}, mat)

	listenA := freeUDPInPkg(t)
	nA := startMatrixNode(t, &Config{
		Name: "a", PrivateKey: kA, Hubs: hubs, WANBinds: bind, Tuning: tuning,
		Peers: []PeerConfig{
			{Name: "r", PubKey: kR.Public(), Paths: udpOnly, Allow: tunnel.DenyAll()},
			{
				Name: "b", PubKey: kB.Public(), Paths: tieredPaths,
				Forwards: []ForwardConfig{{Name: "echo", Listen: listenA, Target: echoAddr}},
				Allow:    tunnel.AllowAny(),
			},
		},
	}, mat)

	waitUntil(t, 5*time.Second, "initial establish on Tier 2 relay", func() bool {
		ps, ok := peerStatusByName(nA.Snapshot(), "b")
		return ok && ps.State == "established" && ps.Transport == "relay"
	})
	sendEchoAndVerify(t, listenA, 15)

	mat.Unblock("a", "b")
	waitUntil(t, 5*time.Second, "hitless upgrade from Tier 2 relay to Tier 1 direct UDP", func() bool {
		ps, ok := peerStatusByName(nA.Snapshot(), "b")
		return ok && ps.State == "established" && ps.Transport == "udp"
	})
	sendEchoAndVerify(t, listenA, 15)

	mat.Block("a", "b")
	waitUntil(t, 5*time.Second, "hitless fallback from direct UDP back to warm-standby relay", func() bool {
		ps, ok := peerStatusByName(nA.Snapshot(), "b")
		return ok && ps.State == "established" && ps.Transport == "relay" && ps.Endpoint == "via:r"
	})
	sendEchoAndVerify(t, listenA, 15)
}

// 5. Tiered Multipath, Sovereign Asymmetric Schedules, Peer Relay Permission & Hub-less TOML Config!
func TestRelay_TieredMultipathPermissionAndTOML(t *testing.T) {
	// Part A: Hub-less TOML config with peer `relay = true`, `endpoints`, `bind`, `via`, `priority`, `redundant_paths`.
	dir := t.TempDir()
	kSelf, _ := wire.GenerateKey()
	kR1, _ := wire.GenerateKey()
	kR2, _ := wire.GenerateKey()
	kPeerB, _ := wire.GenerateKey()

	tomlFile := filepath.Join(dir, "node.toml")
	doc := `
[node]
name = "edge-a"
key = "` + kSelf.Encode() + `"

[wan]
binds = ["127.0.0.1:0", "[::1]:0"]

[[peer]]
name = "r1"
pubkey = "` + kR1.Public().String() + `"
endpoints = ["127.0.0.1:44330"]
allow = ["peer-b"]

[[peer]]
name = "peer-b"
pubkey = "` + kPeerB.Public().String() + `"
allow = ["127.0.0.1:52820", "peer:r1"]
multipath = "redundant"
redundant_paths = 3
paths = [
  { transport = "udp", bind = "127.0.0.1:0", obfuscate = "stun", priority = 1, weight = 4 },
  { transport = "udp", bind = "[::1]:0",                         priority = 1, weight = 2 },
  { via = ["r1", "` + kR2.Public().String() + `"],               priority = 2, weight = 1 },
  { via = ["*"],                                                 priority = 3, weight = 1 },
]
`
	if err := os.WriteFile(tomlFile, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(tomlFile, Overrides{})
	if err != nil {
		t.Fatalf("LoadConfig (without [[hub]]) failed: %v", err)
	}
	if len(cfg.Hubs) != 0 || len(cfg.Peers) != 2 || !cfg.Peers[0].AllowsRelayTo(kPeerB.Public().ID()) {
		t.Fatalf("unexpected parsed config: hubs=%d peers=%+v", len(cfg.Hubs), cfg.Peers)
	}
	if cfg.Peers[0].Allow.Permits(netip.MustParseAddrPort("127.0.0.1:22")) {
		t.Fatal("allow=['peer-b'] should deny local port forwarding")
	}
	if !cfg.Peers[1].Allow.Permits(netip.MustParseAddrPort("127.0.0.1:52820")) || !cfg.Peers[1].AllowsRelayTo(kR1.Public().ID()) {
		t.Fatal("mixed local + peer allow failed")
	}
	if cfg.Peers[1].RedundantPaths != 3 || cfg.Peers[1].Paths[1].Obfs.Mode != wire.ObfsSTUN {
		t.Fatalf("unexpected peer-b paths: %+v", cfg.Peers[1])
	}

	// Part B: Sovereign asymmetric schedules (3-way redundant [wan0, wan1, via:r] vs lowest-latency)
	// AND per-peer `relay = false` isolation (peer C without `relay = true` on R is denied transit!).
	_, hk, hubAddrs := startHubInPkg(t, 2)
	echoAddr, stopEcho := startEchoInPkg(t)
	defer stopEcho()
	hubs := []hub.Target{{Addrs: hubAddrs, PubKey: hk.Public()}}
	tuning := Tuning{Batch: 32, Readers: 1, RcvBuf: 1 << 20, SndBuf: 1 << 20, Keepalive: 400 * time.Millisecond, PunchTimeout: 500 * time.Millisecond}
	udpOnly := []PathConfig{{Transport: wire.TransportUDP, Weight: 1}}

	mat := newPeerMatrix()
	mat.Block("c", "b")

	kA, _ := wire.GenerateKey()
	kB, _ := wire.GenerateKey()
	kC, _ := wire.GenerateKey()
	kR, _ := wire.GenerateKey()
	chainR, _ := wire.NewRelayChain(kR.Public().ID())
	singleBind := []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:0")}
	dualBinds := []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:0"), netip.MustParseAddrPort("127.0.0.1:0")}

	// On R: A allows B, B allows A, C only allows local 127.0.0.1:9999 (not B!) -> C cannot transit through R!
	nR := startMatrixNode(t, &Config{
		Name: "r", PrivateKey: kR, Hubs: hubs, WANBinds: singleBind, Tuning: tuning,
		Peers: []PeerConfig{
			{Name: "a", PubKey: kA.Public(), AllowPeers: []wire.KeyID{kB.Public().ID()}, Paths: udpOnly, Allow: tunnel.DenyAll()},
			{Name: "b", PubKey: kB.Public(), AllowPeers: []wire.KeyID{kA.Public().ID()}, Paths: udpOnly, Allow: tunnel.DenyAll()},
			{Name: "c", PubKey: kC.Public(), Paths: udpOnly, Allow: tunnel.DenyAll()},
		},
	}, mat)

	nB := startMatrixNode(t, &Config{
		Name: "b", PrivateKey: kB, Hubs: hubs, WANBinds: singleBind, Tuning: tuning,
		Peers: []PeerConfig{
			{Name: "r", PubKey: kR.Public(), Paths: udpOnly, Allow: tunnel.DenyAll()},
			{
				Name: "a", PubKey: kA.Public(), Multipath: wire.ScheduleLowestLatency,
				Paths: []PathConfig{
					{Transport: wire.TransportUDP, Priority: 1, Weight: 1},
					{Transport: wire.TransportRelay, Wildcard: true, Priority: 1, Weight: 1},
				},
				Allow: tunnel.AllowAny(),
			},
			{Name: "c", PubKey: kC.Public(), Paths: []PathConfig{{Transport: wire.TransportRelay, Relay: chainR, Weight: 1}}, Allow: tunnel.AllowAny()},
		},
	}, mat)

	listenA := freeUDPInPkg(t)
	nA := startMatrixNode(t, &Config{
		Name: "a", PrivateKey: kA, Hubs: hubs, WANBinds: dualBinds, Tuning: tuning,
		Peers: []PeerConfig{
			{Name: "r", PubKey: kR.Public(), Paths: udpOnly, Allow: tunnel.DenyAll()},
			{
				Name: "b", PubKey: kB.Public(), Multipath: wire.ScheduleRedundant, RedundantPaths: 3,
				Paths: []PathConfig{
					{Transport: wire.TransportUDP, Priority: 1, Weight: 1},
					{Transport: wire.TransportRelay, Relay: chainR, Priority: 1, Weight: 1},
				},
				Forwards: []ForwardConfig{{Name: "echo", Listen: listenA, Target: echoAddr}},
				Allow:    tunnel.AllowAny(),
			},
		},
	}, mat)

	nC := startMatrixNode(t, &Config{
		Name: "c", PrivateKey: kC, Hubs: hubs, WANBinds: singleBind, Tuning: tuning,
		Peers: []PeerConfig{
			{Name: "r", PubKey: kR.Public(), Paths: udpOnly, Allow: tunnel.DenyAll()},
			{Name: "b", PubKey: kB.Public(), Paths: []PathConfig{{Transport: wire.TransportRelay, Relay: chainR, Weight: 1}}, Allow: tunnel.AllowAny()},
		},
	}, mat)

	waitUntil(t, 6*time.Second, "A (3-way redundant) <-> B (lowest-latency) established and C->B denied", func() bool {
		psA, okA := peerStatusByName(nA.Snapshot(), "b")
		psB, okB := peerStatusByName(nB.Snapshot(), "a")
		psCB, okCB := peerStatusByName(nC.Snapshot(), "b")
		if !okA || !okB || !okCB || psA.State != "established" || psB.State != "established" || psCB.State != "failed" {
			return false
		}
		activeA := 0
		for _, p := range psA.Paths {
			if p.State == "active" {
				activeA++
			}
		}
		return psA.Schedule == "redundant" && psB.Schedule == "lowest-latency" && activeA == 3 && nR.Snapshot().RelayRejected > 0
	})

	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(listenA))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var buf [32]byte
	for seq := uint32(1); seq <= 30; seq++ {
		binary.BigEndian.PutUint32(buf[:4], seq)
		_, _ = conn.Write(buf[:16])
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := conn.Read(buf[:])
		if err != nil || n != 16 || binary.BigEndian.Uint32(buf[:4]) != seq {
			t.Fatalf("seq %d mismatch: err=%v n=%d", seq, err, n)
		}
	}
}
