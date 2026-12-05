package node

import (
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/hyunel/natfwd/internal/hub"
	"github.com/hyunel/natfwd/internal/transport"
	"github.com/hyunel/natfwd/internal/tunnel"
	"github.com/hyunel/natfwd/internal/wire"
)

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

func TestStaticPublicIP_ZeroHubDirectAndPeerRelay(t *testing.T) {
	echoAddr, stopEcho := startEchoInPkg(t)
	defer stopEcho()
	bind := transport.BindAddrs(netip.MustParseAddrPort("127.0.0.1:0"))
	tuning := Tuning{Batch: 32, Readers: 1, RcvBuf: 1 << 20, SndBuf: 1 << 20, Keepalive: 500 * time.Millisecond, PunchTimeout: 1500 * time.Millisecond}

	t.Run("direct-udp-stun", func(t *testing.T) {
		kCli, _ := wire.GenerateKey()
		kSrv, _ := wire.GenerateKey()
		udpSTUN := []PathConfig{{Transport: wire.TransportUDP, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}, Weight: 1}}
		nSrv := startMatrixNode(t, &Config{
			Name: "static-srv", PrivateKey: kSrv, WANBinds: bind, Tuning: tuning,
			Peers: []PeerConfig{{Name: "nat-cli", PubKey: kCli.Public(), Paths: udpSTUN, Allow: tunnel.AllowAny()}},
		}, nil)
		srvEndpoint := nSrv.WANAddrs()[0]

		listenCli := freeUDPInPkg(t)
		nCli := startMatrixNode(t, &Config{
			Name: "nat-cli", PrivateKey: kCli, WANBinds: bind, Tuning: tuning,
			Peers: []PeerConfig{{
				Name: "static-srv", PubKey: kSrv.Public(), Endpoints: []netip.AddrPort{srvEndpoint},
				Paths:    []PathConfig{{Transport: wire.TransportUDP, Weight: 1}},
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

	t.Run("zero-hub-tcp-tls-and-3node-peer-relay", func(t *testing.T) {
		mat := newPeerMatrix()
		mat.Block("nat-a", "nat-c")

		kS, _ := wire.GenerateKey()
		kA, _ := wire.GenerateKey()
		kC, _ := wire.GenerateKey()
		tcpTLS := []PathConfig{{Transport: wire.TransportTCP, Obfs: wire.ObfsConfig{Mode: wire.ObfsTLS, Host: "static.example.com:443"}, Weight: 1}}
		udpOnly := []PathConfig{{Transport: wire.TransportUDP, Weight: 1}}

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
	bind := transport.BindAddrs(netip.MustParseAddrPort("127.0.0.1:0"))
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
	sendEchoAndVerify(t, listenA, 20)
}
