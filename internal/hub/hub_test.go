package hub_test

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hyunel/natfwd/internal/hub"
	"github.com/hyunel/natfwd/internal/p2p"
	"github.com/hyunel/natfwd/internal/transport"
	"github.com/hyunel/natfwd/internal/wire"
)

func TestHubConfigLoadAndOverrides(t *testing.T) {
	dir := t.TempDir()
	k1, _ := wire.GenerateKey()
	k2, _ := wire.GenerateKey()
	keyFile := filepath.Join(dir, "hub.key")
	if err := os.WriteFile(keyFile, []byte(k2.Encode()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tomlPath := filepath.Join(dir, "hub.toml")
	doc := `
[hub]
bind = ["127.0.0.1:10000"]
key = "` + k1.Encode() + `"
max_sessions = 128
rate_limit_pps = 300
session_ttl = "45s"
`
	if err := os.WriteFile(tomlPath, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := hub.LoadConfig(tomlPath, hub.Overrides{KeyFile: keyFile, Bind: "127.0.0.1:10001,127.0.0.1:10002"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PrivateKey.Public() != k2.Public() {
		t.Fatal("KeyFile override did not supersede inline key")
	}
	if len(cfg.Binds) != 2 || cfg.MaxSessions != 128 || cfg.RateLimitPPS != 300 || cfg.SessionTTL != 45*time.Second {
		t.Fatalf("unexpected hub config: %+v", cfg)
	}
}

func TestHubRegisterRelayAndOversizeResilience(t *testing.T) {
	hk, _ := wire.GenerateKey()
	ak, _ := wire.GenerateKey()
	bk, _ := wire.GenerateKey()

	h, err := hub.New(&hub.Config{
		Binds:        []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:0"), netip.MustParseAddrPort("127.0.0.1:0")},
		PrivateKey:   hk,
		MaxSessions:  64,
		RateLimitPPS: 500,
		SessionTTL:   10 * time.Second,
	}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- h.Run() }()
	defer func() {
		h.Close()
		if err := <-done; err != nil {
			t.Errorf("hub Run: %v", err)
		}
	}()
	<-h.Ready()
	hubAddr := h.Addrs()[0]

	raw, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(hubAddr))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = raw.Write(make([]byte, 4096))
	raw.Close()

	connA, _, err := transport.ListenUDP(netip.MustParseAddrPort("127.0.0.1:0"), transport.Options{Batch: 4, MaxDatagram: 2048})
	if err != nil {
		t.Fatal(err)
	}
	defer connA.Close()
	connB, _, err := transport.ListenUDP(netip.MustParseAddrPort("127.0.0.1:0"), transport.Options{Batch: 4, MaxDatagram: 2048})
	if err != nil {
		t.Fatal(err)
	}
	defer connB.Close()

	keysA, _ := wire.Derive(ak, hk.Public(), wire.PurposeHub)
	keysB, _ := wire.Derive(bk, hk.Public(), wire.PurposeHub)
	sealA := wire.NewSealer(ak.Public())
	sealB := wire.NewSealer(bk.Public())

	regA, _ := sealA.Seal(nil, &keysA.Send, wire.SessionID{}, 1, &wire.Register{PubKey: ak.Public()})
	regB, _ := sealB.Seal(nil, &keysB.Send, wire.SessionID{}, 1, &wire.Register{PubKey: bk.Public()})
	if err := connA.WriteTo(regA, hubAddr); err != nil {
		t.Fatal(err)
	}
	if err := connB.WriteTo(regB, hubAddr); err != nil {
		t.Fatal(err)
	}

	pkts := make([]transport.Packet, 4)
	_ = connA.SetReadDeadline(time.Now().Add(2 * time.Second))
	_ = connB.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := connA.ReadBatch(pkts); err != nil || n == 0 {
		t.Fatalf("A register reply: n=%d err=%v", n, err)
	}
	if n, err := connB.ReadBatch(pkts); err != nil || n == 0 {
		t.Fatalf("B register reply: n=%d err=%v", n, err)
	}

	relay, _ := sealA.Seal(nil, &keysA.Send, wire.SessionID{9}, 2, &wire.Relay{
		Peer:  bk.Public().ID(),
		Inner: []byte("hello-peer"),
	})
	if err := connA.WriteTo(relay, hubAddr); err != nil {
		t.Fatal(err)
	}
	n, err := connB.ReadBatch(pkts)
	if err != nil || n == 0 {
		t.Fatalf("B relay read: n=%d err=%v", n, err)
	}
	f, err := wire.Parse(pkts[0].Payload)
	if err != nil || !f.Verify(&keysB.Recv) {
		t.Fatalf("relayed frame invalid: %v", err)
	}
	body, err := f.Body()
	if err != nil {
		t.Fatal(err)
	}
	r, ok := body.(*wire.Relay)
	if !ok || r.Peer != ak.Public().ID() || string(r.Inner) != "hello-peer" {
		t.Fatalf("unexpected relay body: %+v", body)
	}
}

func TestHubAllowlistTCPReflectionAndUnregistered(t *testing.T) {
	hk, _ := wire.GenerateKey()
	ak, _ := wire.GenerateKey()
	bk, _ := wire.GenerateKey()

	h, err := hub.New(&hub.Config{
		Binds:        []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:0")},
		PrivateKey:   hk,
		Allow:        []wire.PublicKey{ak.Public()}, // only A allowed
		MaxSessions:  16,
		RateLimitPPS: 200,
		SessionTTL:   10 * time.Second,
	}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- h.Run() }()
	defer func() { h.Close(); <-done }()
	<-h.Ready()
	hubAddr := h.Addrs()[0]

	// Unlisted B must be rejected on TCP reflection.
	tcpB, err := transport.DialTCP(context.Background(), netip.MustParseAddrPort("127.0.0.1:0"), hubAddr, transport.Options{Batch: 1, MaxDatagram: wire.MaxFrameSize})
	if err == nil {
		// DialTCP requires non-zero local port; test via listener port instead.
		tcpB.Close()
	}
	lsB, _, err := transport.ListenTCP(netip.MustParseAddrPort("127.0.0.1:0"), transport.Options{Batch: 1, MaxDatagram: wire.MaxFrameSize})
	if err != nil {
		t.Fatal(err)
	}
	defer lsB[0].Close()
	cB, err := transport.DialTCP(context.Background(), lsB[0].LocalAddr(), hubAddr, transport.Options{Batch: 1, MaxDatagram: wire.MaxFrameSize})
	if err != nil {
		t.Fatal(err)
	}
	defer cB.Close()
	keysB, _ := wire.Derive(bk, hk.Public(), wire.PurposeHubTCP)
	sealB := wire.NewSealer(bk.Public())
	regB, _ := sealB.Seal(nil, &keysB.Send, wire.SessionID{}, 1, &wire.Register{PubKey: bk.Public()})
	_ = cB.WriteTo(regB, hubAddr)
	_ = cB.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	pkts := make([]transport.Packet, 2)
	if n, err := cB.ReadBatch(pkts); err == nil && n > 0 {
		t.Fatalf("unlisted peer B unexpectedly got TCP reply: n=%d", n)
	}

	// Allowed A registers on UDP and relays to absent B -> gets Unregistered reply.
	connA, _, err := transport.ListenUDP(netip.MustParseAddrPort("127.0.0.1:0"), transport.Options{Batch: 4, MaxDatagram: 2048})
	if err != nil {
		t.Fatal(err)
	}
	defer connA.Close()
	keysA, _ := wire.Derive(ak, hk.Public(), wire.PurposeHub)
	sealA := wire.NewSealer(ak.Public())
	regA, _ := sealA.Seal(nil, &keysA.Send, wire.SessionID{}, 1, &wire.Register{PubKey: ak.Public()})

	// Domain separation & replay guard on TCP reflection:
	// 1) UDP Register frame (PurposeHub) replayed onto TCP must be rejected.
	// 2) Valid TCP Register frame (PurposeHubTCP) succeeds once and is rejected on replay.
	dialATCP := func() transport.Conn {
		t.Helper()
		ls, _, err := transport.ListenTCP(netip.MustParseAddrPort("127.0.0.1:0"), transport.Options{Batch: 1, MaxDatagram: wire.MaxFrameSize})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ls[0].Close() })
		c, err := transport.DialTCP(context.Background(), ls[0].LocalAddr(), hubAddr, transport.Options{Batch: 1, MaxDatagram: wire.MaxFrameSize})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	cCross := dialATCP()
	_ = cCross.WriteTo(regA, hubAddr)
	_ = cCross.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, err := cCross.ReadBatch(pkts); err == nil && n > 0 {
		t.Fatalf("UDP Register frame replayed onto TCP unexpectedly succeeded: n=%d", n)
	}
	cCross.Close()

	tcpKeysA, _ := wire.Derive(ak, hk.Public(), wire.PurposeHubTCP)
	tcpRegA, _ := sealA.Seal(nil, &tcpKeysA.Send, wire.SessionID{}, 1, &wire.Register{PubKey: ak.Public()})
	cOK := dialATCP()
	_ = cOK.WriteTo(tcpRegA, hubAddr)
	_ = cOK.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := cOK.ReadBatch(pkts); err != nil || n == 0 {
		t.Fatalf("valid TCP Register failed: n=%d err=%v", n, err)
	}
	cOK.Close()

	cReplay := dialATCP()
	_ = cReplay.WriteTo(tcpRegA, hubAddr)
	_ = cReplay.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, err := cReplay.ReadBatch(pkts); err == nil && n > 0 {
		t.Fatalf("replayed TCP Register unexpectedly succeeded: n=%d", n)
	}
	cReplay.Close()

	_ = connA.WriteTo(regA, hubAddr)
	_ = connA.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := connA.ReadBatch(pkts); err != nil || n == 0 {
		t.Fatalf("A register failed: %v", err)
	}

	relay, _ := sealA.Seal(nil, &keysA.Send, wire.SessionID{7}, 2, &wire.Relay{Peer: bk.Public().ID(), Inner: []byte("ping")})
	_ = connA.WriteTo(relay, hubAddr)
	n, err := connA.ReadBatch(pkts)
	if err != nil || n == 0 {
		t.Fatalf("expected Unregistered reply: %v", err)
	}
	f, err := wire.Parse(pkts[0].Payload)
	if err != nil || !f.Verify(&keysA.Recv) {
		t.Fatalf("parse Unregistered: %v", err)
	}
	body, err := f.Body()
	if err != nil {
		t.Fatal(err)
	}
	if u, ok := body.(*wire.Unregistered); !ok || u.Peer != bk.Public().ID() {
		t.Fatalf("got %T %+v, want Unregistered(B)", body, body)
	}
}

func TestHubMaxSessionsRateLimitAndDiagnose(t *testing.T) {
	hk, _ := wire.GenerateKey()
	a1, _ := wire.GenerateKey()
	a2, _ := wire.GenerateKey()

	// Bind 2 distinct loopback IPs if supported (enables full unused-address filtering test), else 2 ports on 127.0.0.1.
	binds := []netip.AddrPort{
		netip.MustParseAddrPort("127.0.0.1:0"),
		netip.MustParseAddrPort("127.0.0.1:0"),
	}
	if pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 0}); err == nil {
		pc.Close()
		binds = append(binds, netip.MustParseAddrPort("127.0.0.2:0"))
	}

	h, err := hub.New(&hub.Config{
		Binds:        binds,
		PrivateKey:   hk,
		MaxSessions:  1,
		RateLimitPPS: 100,
		SessionTTL:   10 * time.Second,
	}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- h.Run() }()
	defer func() { h.Close(); <-done }()
	<-h.Ready()

	// Pass only the 127.0.0.1 addresses to Diagnose so Hub's 127.0.0.2 socket stays an
	// unadvertised spare IP for unused-address filtering probes.
	diagAddrs := h.Addrs()[:2]
	d, err := hub.Diagnose(hub.DiagnoseOptions{
		PrivateKey: a1,
		WANBinds:   transport.BindAddrs(netip.MustParseAddrPort("127.0.0.1:0")),
		Hubs:       []hub.Target{{Addrs: diagAddrs, PubKey: hk.Public()}},
		Wait:       1200 * time.Millisecond,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d.Reachable != len(diagAddrs) {
		t.Fatalf("diagnose reachable = %d, want %d", d.Reachable, len(diagAddrs))
	}
	if d.Mapping.Value != p2p.MappingEndpointIndependent {
		t.Fatalf("mapping = %s, want endpoint-independent", d.Mapping)
	}
	if len(binds) == 3 && (d.Filtering.Value != p2p.FilteringEndpointIndependent || !d.Filtering.Certain()) {
		t.Fatalf("filtering = %s, want measured endpoint-independent on multi-IP hub", d.Filtering)
	}

	// Second distinct key must be rejected because MaxSessions == 1.
	conn2, _, err := transport.ListenUDP(netip.MustParseAddrPort("127.0.0.1:0"), transport.Options{Batch: 2, MaxDatagram: 2048})
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	k2, _ := wire.Derive(a2, hk.Public(), wire.PurposeHub)
	s2 := wire.NewSealer(a2.Public())
	reg2, _ := s2.Seal(nil, &k2.Send, wire.SessionID{}, 1, &wire.Register{PubKey: a2.Public()})
	_ = conn2.WriteTo(reg2, h.Addrs()[0])
	_ = conn2.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	pkts := make([]transport.Packet, 2)
	if n, err := conn2.ReadBatch(pkts); err == nil && n > 0 {
		t.Fatalf("second node admitted despite MaxSessions=1")
	}
	if snap := h.Snapshot(); snap.Registered != 1 {
		t.Fatalf("registered = %d, want 1", snap.Registered)
	}
}

func TestHubMultiWANRelayFanoutWithoutLogChurn(t *testing.T) {
	hk, _ := wire.GenerateKey()
	ak, _ := wire.GenerateKey()
	bk, _ := wire.GenerateKey()

	var logBuf bytes.Buffer
	hLog := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	h, err := hub.New(&hub.Config{
		Binds:        []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:0")},
		PrivateKey:   hk,
		MaxSessions:  32,
		RateLimitPPS: 1000,
		SessionTTL:   10 * time.Second,
	}, hLog)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- h.Run() }()
	defer func() { h.Close(); <-done }()
	<-h.Ready()
	hubAddr := h.Addrs()[0]

	opt := transport.Options{Batch: 4, MaxDatagram: 2048}
	wanA1, _, _ := transport.ListenUDP(netip.MustParseAddrPort("127.0.0.1:0"), opt)
	defer wanA1.Close()
	wanA2, _, _ := transport.ListenUDP(netip.MustParseAddrPort("127.0.0.1:0"), opt)
	defer wanA2.Close()
	wanB, _, _ := transport.ListenUDP(netip.MustParseAddrPort("127.0.0.1:0"), opt)
	defer wanB.Close()

	keysA, _ := wire.Derive(ak, hk.Public(), wire.PurposeHub)
	keysB, _ := wire.Derive(bk, hk.Public(), wire.PurposeHub)
	sealA := wire.NewSealer(ak.Public())
	sealB := wire.NewSealer(bk.Public())

	// Register A from both WAN1 and WAN2, then send repeated alternating keepalives.
	ctrA := uint64(0)
	sendA := func(c transport.Conn, body wire.Body) {
		ctrA++
		raw, _ := sealA.Seal(nil, &keysA.Send, wire.SessionID{}, ctrA, body)
		_ = c.WriteTo(raw, hubAddr)
	}
	sendA(wanA1, &wire.Register{PubKey: ak.Public()})
	sendA(wanA2, &wire.Register{PubKey: ak.Public()})
	for range 4 {
		sendA(wanA1, &wire.Keepalive{})
		sendA(wanA2, &wire.Keepalive{})
	}
	regB, _ := sealB.Seal(nil, &keysB.Send, wire.SessionID{}, 1, &wire.Register{PubKey: bk.Public()})
	_ = wanB.WriteTo(regB, hubAddr)

	pkts := make([]transport.Packet, 8)
	_ = wanA1.SetReadDeadline(time.Now().Add(time.Second))
	_ = wanA2.SetReadDeadline(time.Now().Add(time.Second))
	_ = wanB.SetReadDeadline(time.Now().Add(time.Second))
	_, _ = wanA1.ReadBatch(pkts)
	_, _ = wanA2.ReadBatch(pkts)
	_, _ = wanB.ReadBatch(pkts)

	// Drain remaining Pong replies before Relay check.
	_ = wanA1.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	for {
		if _, err := wanA1.ReadBatch(pkts); err != nil {
			break
		}
	}
	_ = wanA2.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	for {
		if _, err := wanA2.ReadBatch(pkts); err != nil {
			break
		}
	}

	// B relays to A -> BOTH wanA1 and wanA2 must receive the Relay frame!
	relay, _ := sealB.Seal(nil, &keysB.Send, wire.SessionID{3}, 2, &wire.Relay{Peer: ak.Public().ID(), Inner: []byte("dual-wan-signal")})
	_ = wanB.WriteTo(relay, hubAddr)
	_ = wanA1.SetReadDeadline(time.Now().Add(time.Second))
	_ = wanA2.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := wanA1.ReadBatch(pkts); err != nil || n == 0 {
		t.Fatalf("wanA1 missed relayed signal: err=%v", err)
	}
	if n, err := wanA2.ReadBatch(pkts); err != nil || n == 0 {
		t.Fatalf("wanA2 missed relayed signal: err=%v", err)
	}
	if strings.Contains(logBuf.String(), "NAT endpoint changed") {
		t.Fatalf("unexpected false-positive endpoint churn logs:\n%s", logBuf.String())
	}
}
