package wire_test

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/hyunel/natfwd/internal/wire"
)

func TestKeyRedactionAndDerivation(t *testing.T) {
	a, err := wire.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	b, err := wire.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(a); got != "<redacted>" {
		t.Fatalf("PrivateKey.String() leaked secret: %q", got)
	}
	parsed, err := wire.ParsePrivateKey(a.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Public() != a.Public() {
		t.Fatal("round-tripped private key public mismatch")
	}

	ka, err := wire.Derive(a, b.Public(), wire.PurposePeer)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := wire.Derive(b, a.Public(), wire.PurposePeer)
	if err != nil {
		t.Fatal(err)
	}
	if ka.Send != kb.Recv || ka.Recv != kb.Send {
		t.Fatal("MAC directional keys do not mirror")
	}
	if ka.ObfsSend != kb.ObfsRecv || ka.ObfsRecv != kb.ObfsSend {
		t.Fatal("Obfs directional keys do not mirror")
	}
	if bytes.Equal(ka.Send[:], ka.Recv[:]) || bytes.Equal(ka.ObfsSend[:], ka.ObfsRecv[:]) {
		t.Fatal("directional keys must be distinct")
	}

	tag := wire.MAC(&ka.Send, []byte("hello"))
	if !wire.VerifyMAC(&kb.Recv, []byte("hello"), tag[:]) {
		t.Fatal("VerifyMAC failed")
	}
	if wire.VerifyMAC(&ka.Recv, []byte("hello"), tag[:]) {
		t.Fatal("reflection MAC unexpectedly verified")
	}
}

func TestProtectorConcurrentAndNoSignatureLeak(t *testing.T) {
	a, _ := wire.GenerateKey()
	b, _ := wire.GenerateKey()
	ka, _ := wire.Derive(a, b.Public(), wire.PurposePeer)
	kb, _ := wire.Derive(b, a.Public(), wire.PurposePeer)
	sealer := wire.NewSealer(a.Public())

	pA := wire.NewProtector(wire.ObfsConfig{Mode: wire.ObfsSTUN}, ka)
	pB := wire.NewProtector(wire.ObfsConfig{Mode: wire.ObfsSTUN}, kb)

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			payload, err := sealer.Seal(nil, &ka.Send, wire.SessionID{byte(id)}, uint64(id+1), &wire.Keepalive{})
			if err != nil {
				t.Errorf("Seal failed: %v", err)
				return
			}
			for range 100 {
				masked := pA.SealControl(nil, payload)
				if (masked[0] & 0xC0) != 0x40 {
					t.Errorf("unexpected nonce prefix %02x", masked[0])
				}
				if bytes.Contains(masked, wire.Magic[:]) {
					t.Errorf("masked packet leaked magic")
				}
				// TryUnmaskControl must succeed without mutating masked.
				if got, ok := pB.TryUnmaskControl(masked); !ok || !bytes.Equal(got, payload) {
					t.Errorf("TryUnmaskControl failed")
				}
				kind, plain, unmasked := pB.OpenDataOrControl(masked)
				if !unmasked || kind != wire.PacketKindControl || !bytes.Equal(plain, payload) {
					t.Errorf("OpenDataOrControl mismatch")
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestSTUNMasksPayloadAndRandomizesSize(t *testing.T) {
	cfg := wire.ObfsConfig{Mode: wire.ObfsSTUN}
	inner := append(bytes.Clone(wire.Magic[:]), make([]byte, 68)...)
	sizes := map[int]bool{}
	for range 32 {
		req := cfg.Request()
		wrapped := req.Wrap(nil, inner)
		if !wire.LooksHandshake(wrapped) {
			t.Fatal("LooksHandshake rejected STUN request")
		}
		if bytes.Contains(wrapped, wire.Magic[:]) {
			t.Fatal("plaintext magic leaked inside STUN wrapper")
		}
		got, hs := wire.OpenHandshake(wrapped)
		if !hs.IsRequest() || !bytes.Equal(got, inner) {
			t.Fatal("STUN unwrap mismatch on request")
		}
		resp := hs.Response().Wrap(nil, inner)
		if bytes.Contains(resp, wire.Magic[:]) {
			t.Fatal("plaintext magic leaked inside STUN response")
		}
		gotResp, hsResp := wire.OpenHandshake(resp)
		if !hsResp.IsResponse() || !bytes.Equal(gotResp, inner) {
			t.Fatal("STUN unwrap mismatch on response")
		}
		sizes[len(wrapped)] = true
	}
	if len(sizes) < 2 {
		t.Fatalf("expected randomized STUN padding sizes, got only %v", sizes)
	}
}

func TestTCPObfsClientServerAndSimultaneousOpen(t *testing.T) {
	modes := []struct {
		name string
		cfg  wire.ObfsConfig
	}{
		{name: "http-host", cfg: wire.ObfsConfig{Mode: wire.ObfsHTTP, Host: "edge.example.com:443"}},
		{name: "http-empty-host", cfg: wire.ObfsConfig{Mode: wire.ObfsHTTP}},
		{name: "tls-sni", cfg: wire.ObfsConfig{Mode: wire.ObfsTLS, Host: "edge.example.com:443"}},
		{name: "tls-empty-host", cfg: wire.ObfsConfig{Mode: wire.ObfsTLS}},
	}
	secret := []byte("NFW5-secret-control-payload-1234567890")
	rA := netip.MustParseAddrPort("198.51.100.1:40000")
	rB := netip.MustParseAddrPort("203.0.113.2:50000")
	kA, _ := wire.GenerateKey()
	kB, _ := wire.GenerateKey()
	kWrong, _ := wire.GenerateKey()
	pubA, pubB := kA.Public(), kB.Public()

	for _, tc := range modes {
		t.Run("client-server/"+tc.name, func(t *testing.T) {
			rawC, rawS := newBufferedPipe()
			var wireCapture bytes.Buffer
			tapC := &tapConn{Conn: rawC, w: &wireCapture}
			c := wire.TCPClient(tc.cfg, pubA, pubB)(tapC, rB)
			s := wire.TCPServerWithKey(pubB)(rawS, rA)
			defer c.Close()
			defer s.Close()

			dl := time.Now().Add(5 * time.Second)
			if err := c.SetWriteDeadline(dl); err != nil {
				t.Fatal(err)
			}

			errCh := make(chan error, 1)
			go func() {
				_, err := c.Write(secret)
				errCh <- err
			}()
			got := make([]byte, len(secret))
			if _, err := io.ReadFull(s, got); err != nil {
				t.Fatal(err)
			}
			if err := <-errCh; err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, secret) {
				t.Fatalf("got %q, want %q", got, secret)
			}
			if bytes.Contains(wireCapture.Bytes(), []byte("NFW5")) {
				t.Fatalf("mode %s leaked plaintext NFW5 on wire", tc.name)
			}
			if !wire.MatchesStream(s, tc.cfg) {
				t.Fatalf("MatchesStream failed for mode %s", tc.name)
			}
			if wire.MatchesStream(s, wire.ObfsConfig{Mode: wire.ObfsNone}) {
				t.Fatalf("MatchesStream unexpectedly matched ObfsNone for mode %s", tc.name)
			}

			// Mismatched server key must not unmask to plaintext secret.
			badC, badS := newBufferedPipe()
			c2 := wire.TCPClient(tc.cfg, pubA, pubB)(badC, rB)
			s2 := wire.TCPServerWithKey(kWrong.Public())(badS, rA)
			defer c2.Close()
			defer s2.Close()
			go func() { _, _ = c2.Write(secret) }()
			garbled := make([]byte, len(secret))
			if _, err := io.ReadFull(s2, garbled); err == nil && bytes.Equal(garbled, secret) {
				t.Fatalf("mode %s unmasked plaintext under wrong server key", tc.name)
			}
		})

		t.Run("simultaneous-open/"+tc.name, func(t *testing.T) {
			rawA, rawB := newBufferedPipe()
			cA := wire.TCPClient(tc.cfg, pubA, pubB)(rawA, rB)
			cB := wire.TCPClient(tc.cfg, pubB, pubA)(rawB, rA)
			defer cA.Close()
			defer cB.Close()

			errCh := make(chan error, 2)
			go func() {
				if _, err := cA.Write([]byte("from-A")); err != nil {
					errCh <- err
					return
				}
				buf := make([]byte, 6)
				_, err := io.ReadFull(cA, buf)
				if err == nil && string(buf) != "from-B" {
					err = io.ErrUnexpectedEOF
				}
				errCh <- err
			}()
			go func() {
				if _, err := cB.Write([]byte("from-B")); err != nil {
					errCh <- err
					return
				}
				buf := make([]byte, 6)
				_, err := io.ReadFull(cB, buf)
				if err == nil && string(buf) != "from-A" {
					err = io.ErrUnexpectedEOF
				}
				errCh <- err
			}()
			for range 2 {
				if err := <-errCh; err != nil {
					t.Fatalf("simultaneous open %s failed: %v", tc.name, err)
				}
			}
		})
	}
}

func TestFrameRoundTripAndValidation(t *testing.T) {
	a, _ := wire.GenerateKey()
	b, _ := wire.GenerateKey()
	ka, _ := wire.Derive(a, b.Public(), wire.PurposePeer)
	kb, _ := wire.Derive(b, a.Public(), wire.PurposePeer)
	sealer := wire.NewSealer(a.Public())

	sid := wire.SessionID{1, 2, 3, 4}
	ap := netip.MustParseAddrPort("203.0.113.5:51820")
	bodies := []wire.Body{
		&wire.Register{PubKey: a.Public()},
		&wire.Registered{Observed: ap},
		&wire.Unregistered{Peer: b.Public().ID()},
		&wire.Relay{Peer: b.Public().ID(), Inner: []byte("sealed")},
		&wire.Offer{Exchange: wire.Exchange{
			Nonce: 42,
			Paths: []wire.PathProfile{
				{Transport: wire.TransportUDP, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}},
				{Transport: wire.TransportTCP, Obfs: wire.ObfsConfig{Mode: wire.ObfsTLS, Host: "edge.example.com:443"}},
			},
			Forwards:   []wire.Forward{{Name: "wg", Target: netip.MustParseAddrPort("127.0.0.1:51820")}},
			Candidates: []wire.Candidate{{Transport: wire.TransportUDP, Origin: wire.OriginReflected, Endpoint: ap}},
		}},
		&wire.Answer{Exchange: wire.Exchange{
			Nonce: 42,
			Paths: []wire.PathProfile{{Transport: wire.TransportUDP}},
		}},
		&wire.Solicit{},
		&wire.Refused{Reason: "denied"},
		&wire.Punch{Nonce: 99},
		&wire.PunchAck{Nonce: 99},
		&wire.PathPing{Token: 7, Mode: wire.PathPingNominate},
		&wire.PathPong{Token: 7},
		&wire.Keepalive{},
		&wire.Pong{Observed: ap},
		&wire.Bye{},
		&wire.Probe{Want: wire.ProbeFromAddr},
		&wire.Probed{Status: wire.ProbeDispatched, Want: wire.ProbeFromAddr},
	}

	var replay wire.Replay
	for i, body := range bodies {
		raw, err := sealer.Seal(nil, &ka.Send, sid, uint64(i+1), body)
		if err != nil {
			t.Fatalf("seal %s: %v", body.Type(), err)
		}
		f, err := wire.Parse(raw)
		if err != nil {
			t.Fatalf("parse %s: %v", body.Type(), err)
		}
		if !f.Authentic(kb, &replay) {
			t.Fatalf("authentic %s failed", body.Type())
		}
		if f.Authentic(kb, &replay) {
			t.Fatalf("replay %s should be rejected", body.Type())
		}
		decoded, err := f.Body()
		if err != nil {
			t.Fatalf("body %s: %v", body.Type(), err)
		}
		if decoded.Type() != body.Type() {
			t.Fatalf("type mismatch: got %s want %s", decoded.Type(), body.Type())
		}
	}

	raw, _ := sealer.Seal(nil, &ka.Send, sid, 999, &wire.Keepalive{})
	bad := bytes.Clone(raw)
	bad[6] = 1
	if _, err := wire.Parse(bad); err != wire.ErrMalformed {
		t.Fatalf("reserved byte accepted: %v", err)
	}
	if _, err := sealer.Seal(nil, &ka.Send, sid, 1000, &wire.Relay{Peer: b.Public().ID()}); err == nil {
		t.Fatal("empty Relay inner should fail to seal")
	}
}

func TestExchangeTrimToFitAndManyForwardsRelayedOffer(t *testing.T) {
	a, _ := wire.GenerateKey()
	b, _ := wire.GenerateKey()
	ka, _ := wire.Derive(a, b.Public(), wire.PurposePeer)
	kb, _ := wire.Derive(b, a.Public(), wire.PurposePeer)
	sealer := wire.NewSealer(a.Public())
	sid := wire.SessionID{9, 8, 7}

	// 40 IPv4 forward rules + 60 candidates + 16 relays -> TrimToFit budgets candidates/relays cleanly inside 1400B!
	fwds := make([]wire.Forward, 40)
	for i := range fwds {
		fwds[i] = wire.Forward{
			Name:   fmt.Sprintf("svc-%02d", i),
			Target: netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", 8000+i)),
		}
	}
	cands := make([]wire.Candidate, 60)
	for i := range cands {
		cands[i] = wire.Candidate{
			Transport: wire.TransportUDP,
			Origin:    wire.OriginReflected,
			Endpoint:  netip.MustParseAddrPort(fmt.Sprintf("[2001:db8:1::%x]:%d", i+1, 40000+i)),
		}
	}
	relays := make([]wire.KeyID, 16)
	for i := range relays {
		rk, _ := wire.GenerateKey()
		relays[i] = rk.Public().ID()
	}
	ex := wire.Exchange{
		Nonce: 0x123456789ABCDEF0,
		Paths: []wire.PathProfile{
			{Transport: wire.TransportUDP, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}},
			{Transport: wire.TransportTCP, Obfs: wire.ObfsConfig{Mode: wire.ObfsTLS, Host: "edge-node.example.com:443"}},
		},
		Forwards:   fwds,
		Candidates: cands,
		Relays:     relays,
	}
	ex.TrimToFit()
	offer := &wire.Offer{Exchange: ex}
	inner, err := sealer.Seal(nil, &ka.Send, sid, 1, offer)
	if err != nil {
		t.Fatalf("seal trimmed offer: %v", err)
	}
	var rep wire.Replay
	f, err := wire.Parse(inner)
	if err != nil || !f.Authentic(kb, &rep) {
		t.Fatalf("parse trimmed offer: %v", err)
	}
	decoded, err := f.Body()
	if err != nil {
		t.Fatalf("decode body: %v", err)
	}
	got := decoded.(*wire.Offer).Exchange
	if got.Nonce != ex.Nonce || len(got.Forwards) != 40 || len(got.Candidates) == 0 || len(got.Relays) == 0 {
		t.Fatalf("decoded mismatch: fwds=%d cands=%d relays=%d", len(got.Forwards), len(got.Candidates), len(got.Relays))
	}
	relayed, err := sealer.Seal(nil, &ka.Send, sid, 2, &wire.Relay{Peer: b.Public().ID(), Inner: inner})
	if err != nil {
		t.Fatalf("seal relayed offer (inner=%d bytes): %v", len(inner), err)
	}
	t.Logf("trimmed Offer (40 forwards + %d IPv6 cands + %d relays)=%d bytes, wrapped in Relay=%d bytes (limit=%d)",
		len(got.Candidates), len(got.Relays), len(inner), len(relayed), wire.MaxFrameSize)
}

func TestReplayWindowAndEpochs(t *testing.T) {
	var r wire.Replay
	if !r.Accept(1, 10) || r.Accept(1, 10) {
		t.Fatal("duplicate rejected check failed")
	}
	if !r.Accept(1, 5) || !r.Accept(1, 2000) || r.Accept(1, 5) {
		t.Fatal("out-of-order / window shift failed")
	}
	if !r.Accept(2, 1) || r.Accept(1, 2001) {
		t.Fatal("retired epoch must be rejected")
	}
	// Advance across 64 monotonic epochs; replaying any historical epoch must never evict or lock out the live epoch.
	for ep := uint64(3); ep <= 64; ep++ {
		if !r.Accept(ep, 1) {
			t.Fatalf("monotonic epoch %d rejected", ep)
		}
	}
	for old := uint64(1); old < 64; old++ {
		if r.Accept(old, 99) {
			t.Fatalf("stale epoch %d unexpectedly accepted", old)
		}
	}
	if !r.Accept(64, 2) {
		t.Fatal("live epoch 64 locked out after stale replay attempts")
	}
}

func TestProtectorZeroAllocAndUnalignedStreamMasking(t *testing.T) {
	a, _ := wire.GenerateKey()
	b, _ := wire.GenerateKey()
	ka, _ := wire.Derive(a, b.Public(), wire.PurposePeer)
	pA := wire.NewProtector(wire.ObfsConfig{Mode: wire.ObfsSTUN}, ka)
	pB := wire.NewProtector(wire.ObfsConfig{Mode: wire.ObfsSTUN}, &wire.Keys{
		Send: ka.Recv, Recv: ka.Send, ObfsSend: ka.ObfsRecv, ObfsRecv: ka.ObfsSend,
	})
	buf := make([]byte, wire.PacketOverhead+512)
	allocs := testing.AllocsPerRun(200, func() {
		pA.SealDataInPlace(buf)
		_, _, _ = pB.OpenDataOrControl(buf)
	})
	if allocs != 0 {
		t.Fatalf("Protector hot path allocated %.1f objects/op, want 0", allocs)
	}

	// Verify odd/unaligned read/write chunk sizes (1, 3, 7, 13 bytes) across HTTP and TLS streams.
	for _, cfg := range []wire.ObfsConfig{
		{Mode: wire.ObfsHTTP, Host: "chunk.example.com:80"},
		{Mode: wire.ObfsTLS, Host: "chunk.example.com:443"},
	} {
		rawC, rawS := newBufferedPipe()
		c := wire.TCPClient(cfg)(rawC, netip.MustParseAddrPort("203.0.113.9:443"))
		s := wire.TCPServer(rawS, netip.MustParseAddrPort("198.51.100.9:50000"))

		want := make([]byte, 333)
		for i := range want {
			want[i] = byte(i*17 + 3)
		}
		errCh := make(chan error, 1)
		go func() {
			steps := []int{1, 3, 7, 13, 2, 19}
			off := 0
			for idx := 0; off < len(want); idx++ {
				n := min(steps[idx%len(steps)], len(want)-off)
				if _, err := c.Write(want[off : off+n]); err != nil {
					errCh <- err
					return
				}
				off += n
			}
			errCh <- nil
		}()
		got := make([]byte, 0, len(want))
		rbuf := make([]byte, 5) // intentionally unaligned 5-byte reads
		for len(got) < len(want) {
			n, err := s.Read(rbuf[:min(len(rbuf), len(want)-len(got))])
			if err != nil {
				t.Fatalf("mode %s unaligned read: %v", cfg.Mode, err)
			}
			got = append(got, rbuf[:n]...)
		}
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("mode %s unaligned stream corrupted", cfg.Mode)
		}
		c.Close()
		s.Close()
	}
}

func TestObfsNegotiationAndValidation(t *testing.T) {
	// ParseUDPObfs / ParseTCPObfs validation.
	if _, err := wire.ParseUDPObfs("stun", "example.com"); err == nil {
		t.Fatal("udp stun with host should fail")
	}
	if _, err := wire.ParseUDPObfs("tls", ""); err == nil {
		t.Fatal("udp tls should fail")
	}
	if _, err := wire.ParseTCPObfs("none", "example.com"); err == nil {
		t.Fatal("tcp none with host should fail")
	}
	if _, err := wire.ParseTCPObfs("stun", ""); err == nil {
		t.Fatal("tcp stun should fail")
	}
	if _, err := wire.ParseTCPObfs("http", "bad/host"); err == nil {
		t.Fatal("invalid host authority should fail")
	}

	// NegotiateObfs matrix.
	none := wire.ObfsConfig{}
	stun := wire.ObfsConfig{Mode: wire.ObfsSTUN}
	httpA := wire.ObfsConfig{Mode: wire.ObfsHTTP, Host: "a.example.com:443"}
	httpB := wire.ObfsConfig{Mode: wire.ObfsHTTP, Host: "b.example.com:443"}
	httpEmpty := wire.ObfsConfig{Mode: wire.ObfsHTTP}
	tlsA := wire.ObfsConfig{Mode: wire.ObfsTLS, Host: "a.example.com:443"}

	if got, err := wire.NegotiateObfs(none, stun); err != nil || got != stun {
		t.Fatalf("none+stun = (%+v, %v)", got, err)
	}
	if got, err := wire.NegotiateObfs(httpEmpty, httpA); err != nil || got != httpA {
		t.Fatalf("httpEmpty+httpA = (%+v, %v)", got, err)
	}
	if _, err := wire.NegotiateObfs(httpA, httpB); err == nil {
		t.Fatal("conflicting hosts should fail")
	}
	if _, err := wire.NegotiateObfs(httpA, tlsA); err == nil {
		t.Fatal("conflicting modes should fail")
	}
}

func TestTLSLargeRecordFragmentationAndHostMismatch(t *testing.T) {
	cfgA := wire.ObfsConfig{Mode: wire.ObfsTLS, Host: "good.example.com:443"}
	cfgBad := wire.ObfsConfig{Mode: wire.ObfsTLS, Host: "evil.example.com:443"}
	rA := netip.MustParseAddrPort("198.51.100.1:40000")
	rB := netip.MustParseAddrPort("203.0.113.2:50000")

	// 40KB write forces multi-record TLS 1.3 fragmentation (>16384B per record).
	big := make([]byte, 40*1024)
	for i := range big {
		big[i] = byte(i*31 + 7)
	}
	rawC, rawS := newBufferedPipe()
	c := wire.TCPClient(cfgA)(rawC, rB)
	s := wire.TCPServer(rawS, rA)
	defer c.Close()
	defer s.Close()

	errCh := make(chan error, 1)
	go func() {
		_, err := c.Write(big)
		errCh <- err
	}()
	got := make([]byte, len(big))
	if _, err := io.ReadFull(s, got); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, big) {
		t.Fatal("large TLS fragmented stream corrupted")
	}
	if wire.MatchesStream(s, cfgBad) {
		t.Fatal("MatchesStream should reject mismatched TLS SNI host")
	}

	// Simultaneous-open with conflicting configured hosts must reject handshake.
	raw1, raw2 := newBufferedPipe()
	c1 := wire.TCPClient(cfgA)(raw1, rB)
	c2 := wire.TCPClient(cfgBad)(raw2, rA)
	defer c1.Close()
	defer c2.Close()

	e1, e2 := make(chan error, 1), make(chan error, 1)
	go func() { _, err := c1.Write([]byte("hi")); e1 <- err }()
	go func() { _, err := c2.Write([]byte("hi")); e2 <- err }()
	if <-e1 == nil && <-e2 == nil {
		t.Fatal("simultaneous open with conflicting configured TLS hosts must fail")
	}
}

func TestProtectorPassthroughAndInPlace(t *testing.T) {
	pNone := wire.NewProtector(wire.ObfsConfig{}, nil)
	if pNone.Enabled() || pNone.Headroom() != 0 {
		t.Fatalf("none protector enabled=%v headroom=%d", pNone.Enabled(), pNone.Headroom())
	}
	data := []byte{0x01, 0x00, 0x05, 'h', 'i'}
	kind, out, unmasked := pNone.OpenDataOrControl(data)
	if kind != wire.PacketKindData || unmasked || !bytes.Equal(out, data) {
		t.Fatalf("passthrough data mismatch: kind=%d unmasked=%v out=%x", kind, unmasked, out)
	}
	// Verify unmasked NFW5 control frame arriving on an enabled Protector is NOT corrupted in-place,
	// and invalid stray datagrams are rejected without mutating input bytes.
	k1, _ := wire.GenerateKey()
	k2, _ := wire.GenerateKey()
	keys12, _ := wire.Derive(k1, k2.Public(), wire.PurposePeer)
	pEnabled := wire.NewProtector(wire.ObfsConfig{Mode: wire.ObfsSTUN}, keys12)
	rawCtrl := append(bytes.Clone(wire.Magic[:]), make([]byte, wire.HeaderSize+wire.MACSize)...)
	rawCtrlCopy := bytes.Clone(rawCtrl)
	kind, out, unmasked = pEnabled.OpenDataOrControl(rawCtrl)
	if kind != wire.PacketKindControl || unmasked || !bytes.Equal(out, rawCtrlCopy) {
		t.Fatalf("unmasked NFW5 frame corrupted by enabled Protector: kind=%d unmasked=%v", kind, unmasked)
	}
	badMasked := []byte{0x4E, 0x01, 0x02, 0x03, 0x99, 0xAA, 0xBB, 0xCC}
	badCopy := bytes.Clone(badMasked)
	kind, _, _ = pEnabled.OpenDataOrControl(badMasked)
	if kind != wire.PacketKindInvalid || !bytes.Equal(badMasked, badCopy) {
		t.Fatalf("invalid packet must be rejected without mutating input: kind=%d got=%x want=%x", kind, badMasked, badCopy)
	}
}

func TestRelayChainAndExchangeRelaySignaling(t *testing.T) {
	var ids [5]wire.KeyID
	for i := range ids {
		k, _ := wire.GenerateKey()
		ids[i] = k.Public().ID()
	}

	if _, ok := wire.NewRelayChain(); ok {
		t.Fatal("empty chain should be rejected")
	}
	if _, ok := wire.NewRelayChain(ids[0], ids[1], ids[2], ids[3], ids[4]); ok {
		t.Fatal("5-hop chain should exceed MaxRelayHops")
	}
	if _, ok := wire.NewRelayChain(ids[0], ids[0]); ok {
		t.Fatal("cyclic chain with duplicate hop should be rejected")
	}
	if _, ok := wire.NewRelayChain(wire.KeyID{}); ok {
		t.Fatal("zero KeyID hop should be rejected")
	}

	c2, ok := wire.NewRelayChain(ids[0], ids[1])
	if !ok || !c2.Valid() || c2.First() != ids[0] || !c2.Contains(ids[1]) {
		t.Fatalf("unexpected 2-hop chain: %+v", c2)
	}
	c1, _ := wire.NewRelayChain(ids[0])
	if !c2.HasPrefix(c1) || c1.HasPrefix(c2) {
		t.Fatal("HasPrefix mismatch")
	}
	if c1.Compare(c2) >= 0 {
		t.Fatal("1-hop chain should compare smaller than 2-hop chain")
	}
	pk := wire.RelayPath(c2)
	if !pk.Valid() || pk.Transport != wire.TransportRelay || pk.String() == "" {
		t.Fatalf("RelayPath invalid: %+v", pk)
	}

	// Candidate must never allow TransportRelay.
	badCand := wire.Candidate{Transport: wire.TransportRelay, Origin: wire.OriginHost, Endpoint: netip.MustParseAddrPort("198.51.100.1:5000")}
	if badCand.Valid() {
		t.Fatal("Candidate with TransportRelay should be invalid")
	}

	// Full max Offer with UDP+TCP+Relay profiles, RxRedundant, RelayCapable, and 8 advertised Relays must fit in wire.Relay!
	a, _ := wire.GenerateKey()
	b, _ := wire.GenerateKey()
	ka, _ := wire.Derive(a, b.Public(), wire.PurposePeer)
	kb, _ := wire.Derive(b, a.Public(), wire.PurposePeer)
	sealer := wire.NewSealer(a.Public())
	sid := wire.SessionID{1, 2, 3}

	relays := make([]wire.KeyID, 12)
	for i := range relays {
		rk, _ := wire.GenerateKey()
		relays[i] = rk.Public().ID()
	}
	fwds := make([]wire.Forward, 24)
	for i := range fwds {
		fwds[i] = wire.Forward{Name: fmt.Sprintf("r-%02d", i), Target: netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", 9000+i))}
	}
	cands := make([]wire.Candidate, 16)
	for i := range cands {
		cands[i] = wire.Candidate{Transport: wire.TransportUDP, Origin: wire.OriginReflected, Endpoint: netip.MustParseAddrPort(fmt.Sprintf("203.0.113.1:%d", 40000+i))}
	}
	offer := &wire.Offer{Exchange: wire.Exchange{
		Nonce:        777,
		RxRedundant:  true,
		RelayCapable: true,
		Relays:       relays,
		Paths: []wire.PathProfile{
			{Transport: wire.TransportUDP, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}},
			{Transport: wire.TransportTCP, Obfs: wire.ObfsConfig{Mode: wire.ObfsTLS, Host: "edge.example.com:443"}},
			{Transport: wire.TransportRelay},
		},
		Forwards:   fwds,
		Candidates: cands,
	}}
	inner, err := sealer.Seal(nil, &ka.Send, sid, 1, offer)
	if err != nil {
		t.Fatalf("seal full relay offer: %v", err)
	}
	wrapped, err := sealer.Seal(nil, &ka.Send, sid, 2, &wire.Relay{Peer: b.Public().ID(), Inner: inner})
	if err != nil {
		t.Fatalf("seal hub-relayed full offer (inner=%d): %v", len(inner), err)
	}
	if len(wrapped) > wire.MaxFrameSize {
		t.Fatalf("wrapped frame %d exceeds MaxFrameSize %d", len(wrapped), wire.MaxFrameSize)
	}

	var rep wire.Replay
	f, err := wire.Parse(inner)
	if err != nil || !f.Authentic(kb, &rep) {
		t.Fatalf("parse/auth failed: %v", err)
	}
	body, err := f.Body()
	if err != nil {
		t.Fatal(err)
	}
	got := body.(*wire.Offer).Exchange
	if !got.RxRedundant || !got.RelayCapable || !bytes.Equal(got.Relays[0][:], relays[0][:]) || len(got.Relays) != 12 || len(got.Paths) != 3 {
		t.Fatalf("decoded Exchange mismatch: %+v", got)
	}

	// Reject TransportRelay with non-empty obfuscation.
	badOffer := *offer
	badOffer.Paths = []wire.PathProfile{{Transport: wire.TransportRelay, Obfs: wire.ObfsConfig{Mode: wire.ObfsSTUN}}}
	if _, err := sealer.Seal(nil, &ka.Send, sid, 3, &badOffer); err == nil {
		t.Fatal("TransportRelay with ObfsSTUN must fail validation")
	}
}

func BenchmarkProtector(b *testing.B) {
	var keys wire.Keys
	p := wire.NewProtector(wire.ObfsConfig{Mode: wire.ObfsSTUN}, &keys)
	buf := make([]byte, wire.PacketOverhead+1200)
	b.SetBytes(1200)
	b.ReportAllocs()
	for range b.N {
		p.SealDataInPlace(buf)
		p.OpenDataOrControl(buf)
	}
}

type tapConn struct {
	net.Conn
	mu sync.Mutex
	w  *bytes.Buffer
}

func (t *tapConn) Write(p []byte) (int, error) {
	t.mu.Lock()
	t.w.Write(p)
	t.mu.Unlock()
	return t.Conn.Write(p)
}

func newBufferedPipe() (net.Conn, net.Conn) {
	a2b := newRingPipe()
	b2a := newRingPipe()
	return &memConn{r: b2a, w: a2b}, &memConn{r: a2b, w: b2a}
}

type ringPipe struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    bytes.Buffer
	closed bool
}

func newRingPipe() *ringPipe {
	r := &ringPipe{}
	r.cond = sync.NewCond(&r.mu)
	return r
}

func (r *ringPipe) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for r.buf.Len() == 0 && !r.closed {
		r.cond.Wait()
	}
	if r.buf.Len() == 0 {
		return 0, io.EOF
	}
	return r.buf.Read(p)
}

func (r *ringPipe) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return 0, io.ErrClosedPipe
	}
	n, err := r.buf.Write(p)
	r.cond.Broadcast()
	return n, err
}

func (r *ringPipe) Close() {
	r.mu.Lock()
	r.closed = true
	r.cond.Broadcast()
	r.mu.Unlock()
}

type memConn struct {
	net.Conn
	r, w *ringPipe
}

func (m *memConn) Read(p []byte) (int, error)       { return m.r.Read(p) }
func (m *memConn) Write(p []byte) (int, error)      { return m.w.Write(p) }
func (m *memConn) Close() error                     { m.w.Close(); m.r.Close(); return nil }
func (m *memConn) SetDeadline(time.Time) error      { return nil }
func (m *memConn) SetReadDeadline(time.Time) error  { return nil }
func (m *memConn) SetWriteDeadline(time.Time) error { return nil }
