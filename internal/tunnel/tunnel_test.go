package tunnel

import (
	"encoding/binary"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hyunel/natfwd/internal/p2p"
	"github.com/hyunel/natfwd/internal/transport"
	"github.com/hyunel/natfwd/internal/wire"
)

func TestACLEdgeCases(t *testing.T) {
	bad := []string{"", "/tcp", "/udp", "127.0.0.1:", "[::1]:", "*:", "[127.0.0.1", "127.[0.0].1", "127.0.0.1:0", "127.0.0.1:200-100"}
	for _, s := range bad {
		if _, err := ParseACL([]string{s}); err == nil {
			t.Fatalf("expected error for invalid allow %q", s)
		}
	}
	acl, err := ParseACL([]string{"[::ffff:10.0.0.0]/104:53,8000-8010", "127.0.0.1:22/tcp", "*:51820/udp"})
	if err != nil {
		t.Fatal(err)
	}
	if !acl.Permits(netip.MustParseAddrPort("10.0.0.5:53")) ||
		!acl.PermitsProto(wire.TransportTCP, netip.MustParseAddrPort("10.0.0.5:53")) ||
		!acl.PermitsProto(wire.TransportUDP, netip.MustParseAddrPort("10.0.0.9:8005")) ||
		acl.Permits(netip.MustParseAddrPort("10.0.0.5:80")) {
		t.Fatal("allow matching failed")
	}
	if !acl.PermitsProto(wire.TransportTCP, netip.MustParseAddrPort("127.0.0.1:22")) ||
		acl.PermitsProto(wire.TransportUDP, netip.MustParseAddrPort("127.0.0.1:22")) {
		t.Fatal("tcp-scoped allow entry failed")
	}
	if !acl.PermitsProto(wire.TransportUDP, netip.MustParseAddrPort("192.168.1.5:51820")) ||
		acl.PermitsProto(wire.TransportTCP, netip.MustParseAddrPort("192.168.1.5:51820")) {
		t.Fatal("udp-scoped allow entry failed")
	}
}

func TestFlowTableEvictionAndSweep(t *testing.T) {
	ft := NewFlowTable(2)
	now := time.Now()
	a1 := netip.MustParseAddrPort("127.0.0.1:1001")
	a2 := netip.MustParseAddrPort("127.0.0.1:1002")
	a3 := netip.MustParseAddrPort("127.0.0.1:1003")

	f1 := ft.ForAddr(a1, now)
	f2 := ft.ForAddr(a2, now.Add(time.Second))
	if f1.id == f2.id {
		t.Fatalf("duplicate flow id %d", f1.id)
	}
	f3 := ft.ForAddr(a3, now.Add(2*time.Second))
	if !f1.dead.Load() || ft.Evicted() != 1 || f3.id != f1.id {
		t.Fatalf("expected f1 evicted and reused: dead=%v evicted=%d f3.id=%d", f1.dead.Load(), ft.Evicted(), f3.id)
	}
	if n := ft.Sweep(now.Add(FlowIdle + 10*time.Second)); n != 2 {
		t.Fatalf("sweep reclaimed %d flows, want 2", n)
	}
}

func TestEndpointTableLifecycle(t *testing.T) {
	et := NewEndpointTable[string]()
	ep1 := netip.MustParseAddrPort("10.0.0.1:5000")
	ep2 := netip.MustParseAddrPort("10.0.0.2:5001")

	et.Add(0, ep1, "peer-a")
	et.Add(1, ep2, "peer-a")
	if got := et.Lookup(0, ep1); got != "peer-a" {
		t.Fatalf("lookup = %q, want peer-a", got)
	}
	et.Remove(0, ep1, "peer-a")
	if got := et.Lookup(0, ep1); got != "" {
		t.Fatalf("after remove = %q, want empty", got)
	}
	et.Unbind("peer-a")
	if len(et.Snapshot()) != 0 {
		t.Fatalf("snapshot not empty after unbind: %v", et.Snapshot())
	}
}

type fakeSink struct{}

func (fakeSink) WANWriters() []transport.Writer                { return nil }
func (fakeSink) WANGroupIndex(wire.PathKey) int                { return 0 }
func (fakeSink) WriteTCP(wire.PathKey, [][]byte) error         { return nil }
func (fakeSink) WriteRelay(wire.RelayChain, [][]byte) error    { return nil }

func TestPipeRedundantDedupAndInternalChannel(t *testing.T) {
	tr := p2p.NewTracker(p2p.Controller)
	tr.SetPathRules([]p2p.PathRule{{Transport: wire.TransportUDP}}, wire.ScheduleRedundant, 2, false)
	p1 := wire.UDPWithLocal(netip.MustParseAddrPort("10.0.1.1:5000"), netip.MustParseAddrPort("10.0.1.2:5000"))
	tr.OnHandshake(p1, time.Now())

	pipe := NewPipe(fakeSink{}, tr, Tuning{Batch: 8}, slog.New(slog.DiscardHandler))
	fwd := NewForwarder(pipe, slog.New(slog.DiscardHandler), "r1", netip.MustParseAddrPort("127.0.0.1:9000"), 3)
	pipe.SetRoutes([]Route{fwd})
	if pipe.RuleCount() != 1 {
		t.Fatalf("count = %d, want 1", pipe.RuleCount())
	}

	// Redundant packet: [channel][seq(2)][flowID(2)][payload]
	pkt := make([]byte, 1+RedundantSeqSize+FlowIDSize+4)
	pkt[0] = ChanPeerOwned | 3
	binary.BigEndian.PutUint16(pkt[1:3], 42)
	binary.BigEndian.PutUint16(pkt[3:5], 7)
	copy(pkt[5:], "ping")

	var stages StageSet
	if !pipe.RoutePacket(p1, pkt, &stages, time.Now()) {
		t.Fatal("first redundant packet rejected")
	}
	if stages.used != 1 || stages.items[0].fwd != fwd {
		t.Fatalf("unexpected staged batch: %+v", stages)
	}
	if pipe.RoutePacket(p1, pkt, &stages, time.Now()) {
		t.Fatal("duplicate redundant packet accepted")
	}

	// Reserved channel: [0x7E][seq(2)][payload]
	const testChanBench = byte(0x7E)
	var gotBench string
	pipe.SetChannelHandler(func(ch byte, _ wire.PathKey, payload []byte, _ *StageSet, _ time.Time) {
		if ch == testChanBench {
			gotBench = string(payload)
		}
	})
	bpkt := make([]byte, 1+RedundantSeqSize+5)
	bpkt[0] = testChanBench
	binary.BigEndian.PutUint16(bpkt[1:3], 43)
	copy(bpkt[3:], "bench")
	if !pipe.RoutePacket(p1, bpkt, &stages, time.Now()) || gotBench != "bench" {
		t.Fatalf("internal channel handler got %q, want bench", gotBench)
	}
}

func TestPipeConcurrentMultiReaderRedundantDedup(t *testing.T) {
	const testChanBench = byte(0x7E)
	tr := p2p.NewTracker(p2p.Controller)
	tr.SetPathRules([]p2p.PathRule{{Transport: wire.TransportUDP}}, wire.ScheduleRedundant, 2, false)
	p1 := wire.UDPWithLocal(netip.MustParseAddrPort("10.0.1.1:5000"), netip.MustParseAddrPort("10.0.1.2:5000"))
	p2 := wire.UDPWithLocal(netip.MustParseAddrPort("10.0.2.1:5001"), netip.MustParseAddrPort("10.0.2.2:5001"))
	now := time.Now()
	tr.OnHandshake(p1, now)
	d2 := tr.OnHandshake(p2, now.Add(time.Millisecond))
	tr.OnPathPong(p2, d2.Probe.Token, now.Add(2*time.Millisecond))

	pipe := NewPipe(fakeSink{}, tr, Tuning{Batch: 16}, slog.New(slog.DiscardHandler))
	var unique atomic.Int64
	pipe.SetChannelHandler(func(_ byte, _ wire.PathKey, _ []byte, _ *StageSet, _ time.Time) {
		unique.Add(1)
	})

	// Two concurrent path readers deliver identical seq 1..500 simultaneously -> exactly 500 accepted.
	const total = 500
	var wg sync.WaitGroup
	deliver := func(path wire.PathKey) {
		defer wg.Done()
		var stages StageSet
		for seq := uint16(1); seq <= total; seq++ {
			pkt := make([]byte, 1+RedundantSeqSize+4)
			pkt[0] = testChanBench
			binary.BigEndian.PutUint16(pkt[1:3], seq)
			copy(pkt[3:], "data")
			pipe.RoutePacket(path, pkt, &stages, now)
		}
	}
	wg.Add(2)
	go deliver(p1)
	go deliver(p2)
	wg.Wait()

	if got := unique.Load(); got != total {
		t.Fatalf("accepted %d unique redundant packets across 2 concurrent readers, want %d", got, total)
	}

	// Verify Sender pooling and Pipe.Done() lifecycle closure.
	s1 := pipe.AcquireSender()
	pipe.ReleaseSender(s1)
	s2 := pipe.AcquireSender()
	if s1 != s2 {
		t.Fatal("AcquireSender did not reuse pooled Sender")
	}
	pipe.ReleaseSender(s2)
	pipe.Close()
	select {
	case <-pipe.Done():
	default:
		t.Fatal("Pipe.Done() not closed after Close()")
	}
}

type captureRelaySink struct {
	mu      sync.Mutex
	relayed map[wire.RelayChain][][]byte
}

func (s *captureRelaySink) WANWriters() []transport.Writer         { return nil }
func (s *captureRelaySink) WANGroupIndex(wire.PathKey) int         { return 0 }
func (s *captureRelaySink) WriteTCP(wire.PathKey, [][]byte) error  { return nil }
func (s *captureRelaySink) WriteRelay(c wire.RelayChain, b [][]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.relayed == nil {
		s.relayed = make(map[wire.RelayChain][][]byte)
	}
	for _, p := range b {
		cp := make([]byte, len(p))
		copy(cp, p)
		s.relayed[c] = append(s.relayed[c], cp)
	}
	return nil
}

func TestPipeAsymmetricRedundantAndRelayDirectGuard(t *testing.T) {
	aclNone, err := ParseACL([]string{"none"})
	if err != nil || aclNone.Permits(netip.MustParseAddrPort("127.0.0.1:80")) {
		t.Fatalf("ParseACL(none) failed: err=%v", err)
	}
	if _, err := ParseACL([]string{"none", "127.0.0.1:80"}); err == nil {
		t.Fatal("mixing none with other entries must fail")
	}

	k1, _ := wire.GenerateKey()
	k2, _ := wire.GenerateKey()
	k3, _ := wire.GenerateKey()
	c1, _ := wire.NewRelayChain(k1.Public().ID())
	c2, _ := wire.NewRelayChain(k2.Public().ID())
	c3, _ := wire.NewRelayChain(k3.Public().ID())

	// Local outbound is ScheduleRedundant (3 relay chains), while remote sends non-redundant (SetRxRedundant(false)).
	tr := p2p.NewTracker(p2p.Controller)
	tr.SetPathRules([]p2p.PathRule{
		{Transport: wire.TransportRelay, Relay: c1, Priority: 1, Weight: 1},
		{Transport: wire.TransportRelay, Relay: c2, Priority: 1, Weight: 1},
		{Transport: wire.TransportRelay, Relay: c3, Priority: 1, Weight: 1},
	}, wire.ScheduleRedundant, 3, true)
	now := time.Now()
	for i, c := range []wire.RelayChain{c1, c2, c3} {
		pk := wire.RelayPath(c)
		d := tr.OnHandshake(pk, now.Add(time.Duration(i)*time.Millisecond))
		if d.Probe != nil {
			tr.OnPathPong(pk, d.Probe.Token, now.Add(time.Duration(i+1)*time.Millisecond))
		}
	}

	sink := &captureRelaySink{}
	pipe := NewPipe(sink, tr, Tuning{Batch: 8}, slog.New(slog.DiscardHandler))
	pipe.SetRxRedundant(false)

	const (
		testChanBench = byte(0x7E)
		testChanRelay = byte(0x7D)
	)
	var gotBench string
	var gotRelayCh byte
	var gotRelayBody string
	pipe.SetChannelHandler(func(ch byte, _ wire.PathKey, payload []byte, _ *StageSet, _ time.Time) {
		if ch == testChanBench {
			gotBench = string(payload)
			return
		}
		gotRelayCh = ch
		gotRelayBody = string(payload)
	})

	// Incoming non-redundant bench packet must NOT strip 2B seq even though local TX is ScheduleRedundant.
	if !pipe.RoutePacket(wire.RelayPath(c1), append([]byte{testChanBench}, "asym-ok"...), nil, now) || gotBench != "asym-ok" {
		t.Fatalf("asymmetric RX failed: got %q", gotBench)
	}
	// Incoming reserved relay channel packet must dispatch to ChannelHandler.
	if !pipe.RoutePacket(wire.RelayPath(c1), append([]byte{testChanRelay}, "hop-payload"...), nil, now) ||
		gotRelayCh != testChanRelay || gotRelayBody != "hop-payload" {
		t.Fatalf("relay dispatch mismatch: ch=%x body=%q", gotRelayCh, gotRelayBody)
	}

	// Outbound SendInternal must replicate across all 3 relay chains!
	if err := pipe.SendInternal(testChanBench, []byte("hello-3x")); err != nil {
		t.Fatal(err)
	}
	if len(sink.relayed[c1]) != 1 || len(sink.relayed[c2]) != 1 || len(sink.relayed[c3]) != 1 {
		t.Fatalf("expected 1 packet on each of 3 relay chains, got c1=%d c2=%d c3=%d",
			len(sink.relayed[c1]), len(sink.relayed[c2]), len(sink.relayed[c3]))
	}

	// SendDirectParts MUST refuse to send when session only has TransportRelay paths (prevents relay-in-relay).
	if err := pipe.SendDirectParts(testChanRelay, []byte("outer"), []byte("inner")); err != ErrNoDirectPath {
		t.Fatalf("expected ErrNoDirectPath when no direct path active, got %v", err)
	}
}
