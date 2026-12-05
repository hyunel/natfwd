package node

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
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
	wanBindsA, wanBindsB []transport.BindSpec,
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
			name:          "udp-stun",
			paths:         []PathConfig{{Transport: wire.TransportUDP, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}, Weight: 1}},
			wantTransport: "udp", wantObfs: "stun",
		},
		{
			name:          "tcp-http",
			paths:         []PathConfig{{Transport: wire.TransportTCP, Obfs: wire.ObfsConfig{Mode: wire.ObfsHTTP, Host: "edge.example.com:443"}, Weight: 1}},
			wantTransport: "tcp", wantObfs: "http",
		},
		{
			name:          "tcp-tls",
			paths:         []PathConfig{{Transport: wire.TransportTCP, Obfs: wire.ObfsConfig{Mode: wire.ObfsTLS, Host: "cdn.example.com:443"}, Weight: 1}},
			wantTransport: "tcp", wantObfs: "tls",
		},
	}

	bind := transport.BindAddrs(netip.MustParseAddrPort("127.0.0.1:0"))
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

func TestE2E_NativeTCPPortForwarding(t *testing.T) {
	// 1. Config validation: proto="tcp" requires a TCP path; identical listen addr on UDP + TCP is permitted.
	dir := t.TempDir()
	kSelf, _ := wire.GenerateKey()
	kPeer, _ := wire.GenerateKey()
	badCfg := filepath.Join(dir, "bad.toml")
	_ = os.WriteFile(badCfg, []byte(fmt.Sprintf(`
[node]
key = %q
[[peer]]
name = "p"
pubkey = %q
paths = [{ transport = "udp" }]
  [[peer.forward]]
  name = "ssh"
  proto = "tcp"
  listen = "127.0.0.1:2222"
  target = "127.0.0.1:22"
`, kSelf.Encode(), kPeer.Public())), 0o600)
	if _, err := LoadConfig(badCfg, Overrides{}); err == nil {
		t.Fatal("expected error when proto=tcp forward rule has no tcp path")
	}

	okCfg := filepath.Join(dir, "ok.toml")
	_ = os.WriteFile(okCfg, []byte(fmt.Sprintf(`
[node]
key = %q
[[peer]]
name = "p"
pubkey = %q
  [[peer.forward]]
  name = "dns-udp"
  proto = "udp"
  listen = "127.0.0.1:15353"
  target = "127.0.0.1:53"
  [[peer.forward]]
  name = "dns-tcp"
  proto = "tcp"
  listen = "127.0.0.1:15353"
  target = "127.0.0.1:53"
`, kSelf.Encode(), kPeer.Public())), 0o600)
	if _, err := LoadConfig(okCfg, Overrides{}); err != nil {
		t.Fatalf("same listen port for udp + tcp must succeed, got: %v", err)
	}

	// 2. Start TCP target server on Node B supporting large streaming + half-close (CloseWrite) verification.
	tcpTargetLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpTargetLn.Close()
	tcpTargetAddr := tcpTargetLn.Addr().(*net.TCPAddr).AddrPort()
	go func() {
		for {
			c, err := tcpTargetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var mode [1]byte
				if _, err := io.ReadFull(conn, mode[:]); err != nil {
					return
				}
				switch mode[0] {
				case 'E': // Full-duplex streaming echo (exceeds 256 KiB window multiple times).
					_, _ = io.Copy(conn, conn)
				case 'H': // Half-close: read until client EOF, then return SHA256 digest + 300 KiB trailer.
					req, err := io.ReadAll(conn)
					if err != nil {
						return
					}
					sum := sha256.Sum256(req)
					_, _ = conn.Write(sum[:])
					_, _ = conn.Write(bytes.Repeat([]byte("T"), 300<<10))
				}
			}(c)
		}
	}()

	// Closed TCP port on Node B (allocated then closed so nothing listens -> connection refused -> tcpOpRst).
	closedLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedTargetAddr := closedLn.Addr().(*net.TCPAddr).AddrPort()
	_ = closedLn.Close()

	_, hk, hubAddrs := startHubInPkg(t, 2)
	udpEchoAddr, stopEcho := startEchoInPkg(t)
	defer stopEcho()

	// Pick a shared local port free on BOTH UDP and TCP to verify dual-protocol port sharing!
	probeTCP, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sharedListen := probeTCP.Addr().(*net.TCPAddr).AddrPort()
	_ = probeTCP.Close()
	probeResetTCP, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedListen := probeResetTCP.Addr().(*net.TCPAddr).AddrPort()
	_ = probeResetTCP.Close()
	deniedUDPListen := freeUDPInPkg(t)

	kA, _ := wire.GenerateKey()
	kB, _ := wire.GenerateKey()
	bind := transport.BindAddrs(netip.MustParseAddrPort("127.0.0.1:0"))
	tuning := Tuning{Batch: 32, Readers: 1, RcvBuf: 1 << 20, SndBuf: 1 << 20, Keepalive: 500 * time.Millisecond, PunchTimeout: 1500 * time.Millisecond}
	paths := []PathConfig{
		{Transport: wire.TransportUDP, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}, Priority: 1, Weight: 1},
		{Transport: wire.TransportTCP, Obfs: wire.ObfsConfig{Mode: wire.ObfsTLS, Host: "tcpfwd.example.com:443"}, Priority: 2, Weight: 1},
	}
	// Protocol-scoped ACL on Node B: tcpTargetAddr + closedTargetAddr permitted ONLY for /tcp, udpEchoAddr ONLY for /udp!
	aclB, err := tunnel.ParseACL([]string{
		tcpTargetAddr.String() + "/tcp",
		closedTargetAddr.String() + "/tcp",
		udpEchoAddr.String() + "/udp",
	})
	if err != nil {
		t.Fatal(err)
	}

	nA, err := New(&Config{
		Name: "a", PrivateKey: kA, WANBinds: bind, Tuning: tuning,
		Hubs: []hub.Target{{Addrs: hubAddrs, PubKey: hk.Public()}},
		Peers: []PeerConfig{{
			Name: "b", PubKey: kB.Public(), Paths: paths, Allow: tunnel.AllowAny(),
			Forwards: []ForwardConfig{
				{Name: "udp-ok", Proto: wire.TransportUDP, Listen: sharedListen, Target: udpEchoAddr},
				{Name: "tcp-ok", Proto: wire.TransportTCP, Listen: sharedListen, Target: tcpTargetAddr},
				{Name: "tcp-refused-port", Proto: wire.TransportTCP, Listen: closedListen, Target: closedTargetAddr},
				{Name: "udp-acl-denied", Proto: wire.TransportUDP, Listen: deniedUDPListen, Target: tcpTargetAddr},
			},
		}},
	}, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	nB, err := New(&Config{
		Name: "b", PrivateKey: kB, WANBinds: bind, Tuning: tuning,
		Hubs:  []hub.Target{{Addrs: hubAddrs, PubKey: hk.Public()}},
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

	// Wait until BOTH UDP primary AND direct TCP path are validated, and B provides 3 of 4 rules (refusing udp-acl-denied).
	waitUntil(t, 6*time.Second, "dual UDP+TCP paths ready and protocol ACL applied", func() bool {
		stA, stB := nA.Snapshot(), nB.Snapshot()
		if len(stA.Peers) == 0 || len(stB.Peers) == 0 || stA.Peers[0].State != "established" || stB.Peers[0].Rules != 3 {
			return false
		}
		hasTCP := false
		for _, p := range stA.Peers[0].Paths {
			if p.Transport == "tcp" && (p.State == "active" || p.State == "standby") {
				hasTCP = true
				break
			}
		}
		return hasTCP
	})

	// 3. UDP rule on sharedListen works while UDP is primary, and UDP rule targeting /tcp-only ACL port is blocked.
	sendEchoAndVerify(t, sharedListen, 10)
	cDenied, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(deniedUDPListen))
	if err != nil {
		t.Fatal(err)
	}
	defer cDenied.Close()
	_, _ = cDenied.Write([]byte("blocked"))
	_ = cDenied.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	var dbuf [16]byte
	if n, err := cDenied.Read(dbuf[:]); err == nil && n > 0 {
		t.Fatalf("protocol ACL failed: UDP traffic reached /tcp-only target")
	}

	// 4. 8 concurrent full-duplex TCP streams x 768 KiB (> 3x 256 KiB stream window) in parallel!
	const streams = 8
	const streamBytes = 768 << 10
	errCh := make(chan error, streams)
	var wg sync.WaitGroup
	for idx := range streams {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			tc, err := net.DialTimeout("tcp4", sharedListen.String(), 3*time.Second)
			if err != nil {
				errCh <- fmt.Errorf("stream %d dial: %w", id, err)
				return
			}
			defer tc.Close()
			_ = tc.SetDeadline(time.Now().Add(10 * time.Second))

			payload := make([]byte, streamBytes)
			for i := range payload {
				payload[i] = byte((i*31 + id*17) & 0xFF)
			}
			writeDone := make(chan error, 1)
			go func() {
				if _, err := tc.Write([]byte{'E'}); err != nil {
					writeDone <- err
					return
				}
				_, err := tc.Write(payload)
				if tcpConn, ok := tc.(*net.TCPConn); ok {
					_ = tcpConn.CloseWrite()
				}
				writeDone <- err
			}()

			got, err := io.ReadAll(tc)
			if werr := <-writeDone; werr != nil {
				errCh <- fmt.Errorf("stream %d write: %w", id, werr)
				return
			}
			if err != nil {
				errCh <- fmt.Errorf("stream %d read: %w", id, err)
				return
			}
			if !bytes.Equal(got, payload) {
				errCh <- fmt.Errorf("stream %d payload mismatch: got %d bytes, want %d", id, len(got), len(payload))
			}
		}(idx)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// 5. Explicit TCP half-close (CloseWrite): server waits for client EOF before writing digest + 300 KiB reply.
	hc, err := net.DialTimeout("tcp4", sharedListen.String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer hc.Close()
	_ = hc.SetDeadline(time.Now().Add(8 * time.Second))
	reqBody := bytes.Repeat([]byte("half-close-request-"), 5000)
	if _, err := hc.Write(append([]byte{'H'}, reqBody...)); err != nil {
		t.Fatal(err)
	}
	if err := hc.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	resp, err := io.ReadAll(hc)
	if err != nil {
		t.Fatalf("half-close read failed: %v", err)
	}
	wantSum := sha256.Sum256(reqBody)
	if len(resp) != 32+(300<<10) || !bytes.Equal(resp[:32], wantSum[:]) {
		t.Fatalf("half-close response mismatch: len=%d", len(resp))
	}

	// 6. Closed target TCP port must immediately RST/close local client without hanging.
	rc, err := net.DialTimeout("tcp4", closedListen.String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	_ = rc.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = rc.Write([]byte("ping"))
	var rbuf [16]byte
	if n, err := rc.Read(rbuf[:]); err == nil && n > 0 {
		t.Fatalf("expected EOF/RST from closed target port, got %d bytes", n)
	}
}

func TestConfig_UnifiedBind(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var anyUpIface string
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp != 0 {
			anyUpIface = ifi.Name
			break
		}
	}
	if anyUpIface == "" {
		t.Skip("no active network interface found")
	}

	dir := t.TempDir()
	kA, _ := wire.GenerateKey()
	kB, _ := wire.GenerateKey()

	writeAndLoad := func(name, doc string) (*Config, error) {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		return LoadConfig(p, Overrides{})
	}

	// 1. Default route when neither node.bind nor paths[].bind is specified.
	cfgDef, err := writeAndLoad("default.toml", fmt.Sprintf(`
[node]
key = %q
[[peer]]
name = "b"
pubkey = %q
`, kA.Encode(), kB.Public().String()))
	if err != nil {
		t.Fatalf("default LoadConfig failed: %v", err)
	}
	if len(cfgDef.WANBinds) != 1 || cfgDef.WANBinds[0] != (transport.BindSpec{Addr: netip.MustParseAddrPort("[::]:0")}) {
		t.Fatalf("expected default dual-stack bind, got %+v", cfgDef.WANBinds)
	}

	// 2. Route-driven interface binds: eth0/ipv6 + eth0/ipv4 + eth0 merge into one dual-stack socket without [node].bind.
	cfg, err := writeAndLoad("iface.toml", fmt.Sprintf(`
[node]
key = %q
[[peer]]
name = "b"
pubkey = %q
paths = [
  { transport = "udp", bind = %q, priority = 1 },
  { transport = "udp", bind = %q, priority = 2 },
  { transport = "tcp", bind = %q, priority = 3 },
]
`, kA.Encode(), kB.Public().String(), anyUpIface+"/ipv6", anyUpIface+"/ipv4", anyUpIface))
	if err != nil {
		t.Fatalf("LoadConfig with route-driven interface bind failed: %v", err)
	}
	if len(cfg.WANBinds) != 1 || cfg.WANBinds[0].Iface != anyUpIface || cfg.WANBinds[0].Family != 0 {
		t.Fatalf("expected 1 merged dual-stack bind for %q, got %+v", anyUpIface, cfg.WANBinds)
	}
	if cfg.Peers[0].Paths[0].Bind.Iface != anyUpIface || cfg.Peers[0].Paths[0].Bind.Family != 6 {
		t.Fatalf("unexpected resolved path[0]: %+v", cfg.Peers[0].Paths[0])
	}

	// 3. Single-family interface or wildcard paths derive an IPv4-only socket (works on IPv4-only hosts).
	cfgV4, err := writeAndLoad("iface-v4.toml", fmt.Sprintf(`
[node]
key = %q
[[peer]]
name = "b"
pubkey = %q
paths = [{ transport = "udp", bind = %q }]
`, kA.Encode(), kB.Public().String(), anyUpIface+"/ipv4"))
	if err != nil {
		t.Fatalf("LoadConfig iface/ipv4 failed: %v", err)
	}
	if len(cfgV4.WANBinds) != 1 || cfgV4.WANBinds[0].Iface != anyUpIface || cfgV4.WANBinds[0].Family != 4 || !cfgV4.WANBinds[0].Addr.Addr().Is4() {
		t.Fatalf("expected 1 IPv4-only bind for %q, got %+v", anyUpIface, cfgV4.WANBinds)
	}

	// 4. Conflicting family between explicit node.bind and wildcard path must fail loudly.
	if _, err := writeAndLoad("v6-on-v4.toml", fmt.Sprintf(`
[node]
key = %q
bind = "127.0.0.1:0"
[[peer]]
name = "b"
pubkey = %q
paths = [{ transport = "udp", bind = "ipv6" }]
`, kA.Encode(), kB.Public().String())); err == nil {
		t.Fatal("expected LoadConfig error for ipv6 path with IPv4-only node.bind")
	}
}

func TestE2E_IPFamilyRouting(t *testing.T) {
	probe6, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	probe6.Close()

	var loopIface string
	if ifaces, err := net.Interfaces(); err == nil {
		for _, ifi := range ifaces {
			if ifi.Flags&net.FlagUp != 0 && ifi.Flags&net.FlagLoopback != 0 {
				loopIface = ifi.Name
				break
			}
		}
	}

	dir := t.TempDir()
	kA, _ := wire.GenerateKey()
	kB, _ := wire.GenerateKey()
	kH, _ := wire.GenerateKey()

	hubV4 := freeUDPInPkg(t)
	hubV6L, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 UDP unavailable: %v", err)
	}
	hubV6 := netip.MustParseAddrPort(hubV6L.LocalAddr().String())
	hubV6L.Close()

	h, err := hub.New(&hub.Config{
		PrivateKey:   kH,
		Binds:        []netip.AddrPort{hubV4, hubV6},
		MaxSessions:  64,
		RateLimitPPS: 1000,
		SessionTTL:   time.Minute,
	}, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = h.Run() }()
	defer h.Close()
	<-h.Ready()

	udpEcho, stopUDP := startEchoInPkg(t)
	defer stopUDP()
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	tcpTarget := netip.MustParseAddrPort(tcpLn.Addr().String())
	localFwd := freeUDPInPkg(t)

	bindLineB := ""
	if loopIface != "" {
		bindLineB = fmt.Sprintf("bind = %q\n", loopIface)
	}
	cfgAPath := filepath.Join(dir, "node-a-family.toml")
	cfgBPath := filepath.Join(dir, "node-b-family.toml")
	docA := fmt.Sprintf(`
[node]
name = "node-a"
key = %q
[[hub]]
addrs = [%q, %q]
pubkey = %q
[[peer]]
name = "node-b"
pubkey = %q
paths = [
  { transport = "udp", bind = "ipv6", priority = 1 },
  { transport = "udp", bind = "ipv4", priority = 2 },
  { transport = "tcp", bind = "ipv6", priority = 1 },
  { transport = "tcp", bind = "ipv4", priority = 2 },
]
  [[peer.forward]]
  name = "u"
  proto = "udp"
  listen = %q
  target = %q
  [[peer.forward]]
  name = "t"
  proto = "tcp"
  listen = %q
  target = %q
[tuning]
keepalive = "500ms"
punch_timeout = "2s"
`, kA.Encode(), hubV4.String(), hubV6.String(), kH.Public().String(), kB.Public().String(),
		localFwd.String(), udpEcho.String(), localFwd.String(), tcpTarget.String())

	docB := fmt.Sprintf(`
[node]
name = "node-b"
key = %q
%s
[[hub]]
addrs = [%q, %q]
pubkey = %q
[[peer]]
name = "node-a"
pubkey = %q
allow = [%q, %q]
paths = [
  { transport = "udp", bind = "ipv6", priority = 1 },
  { transport = "udp", bind = "ipv4", priority = 2 },
  { transport = "tcp", bind = "ipv6", priority = 1 },
  { transport = "tcp", bind = "ipv4", priority = 2 },
]
[tuning]
keepalive = "500ms"
punch_timeout = "2s"
`, kB.Encode(), bindLineB, hubV4.String(), hubV6.String(), kH.Public().String(), kA.Public().String(),
		udpEcho.String()+"/udp", tcpTarget.String()+"/tcp")

	_ = os.WriteFile(cfgAPath, []byte(docA), 0o600)
	_ = os.WriteFile(cfgBPath, []byte(docB), 0o600)

	cfgA, err := LoadConfig(cfgAPath, Overrides{})
	if err != nil {
		t.Fatalf("LoadConfig A: %v", err)
	}
	cfgB, err := LoadConfig(cfgBPath, Overrides{})
	if err != nil {
		t.Fatalf("LoadConfig B: %v", err)
	}

	nB, err := New(cfgB, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = nB.Run() }()
	defer nB.Close()
	<-nB.Ready()

	nA, err := New(cfgA, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = nA.Run() }()
	defer nA.Close()
	<-nA.Ready()

	deadline := time.Now().Add(6 * time.Second)
	v6Active := false
	for time.Now().Before(deadline) {
		st := nA.Snapshot()
		if len(st.Peers) == 1 && st.Peers[0].State == "established" {
			if ap, err := netip.ParseAddrPort(st.Peers[0].Endpoint); err == nil && ap.Addr().Is6() {
				v6Active = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !v6Active {
		t.Fatalf("expected bind=\"ipv6\" Tier 1 to select IPv6 primary path, got %+v", nA.Snapshot().Peers)
	}

	verifyEchoFlows(t, localFwd, 2, 4)
	tc, err := net.DialTimeout("tcp4", localFwd.String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	_ = tc.SetDeadline(time.Now().Add(3 * time.Second))
	msg := bytes.Repeat([]byte("family-iface-tcp-stream-"), 1024)
	if _, err := tc.Write(msg); err != nil {
		t.Fatal(err)
	}
	_ = tc.(*net.TCPConn).CloseWrite()
	echoed, err := io.ReadAll(tc)
	if err != nil || !bytes.Equal(echoed, msg) {
		t.Fatalf("TCP echo mismatch: len=%d err=%v", len(echoed), err)
	}
}
