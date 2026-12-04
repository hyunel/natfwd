package transport_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/hyunel/natfwd/internal/transport"
)

const ioTimeout = 3 * time.Second

type connPair struct {
	left  transport.Conn
	right transport.Conn
	close func()
}

func TestConnContractAcrossTransports(t *testing.T) {
	factories := []struct {
		name string
		open func(*testing.T, transport.Options) connPair
	}{
		{name: "udp", open: openUDPPair},
		{name: "tcp", open: openTCPPair},
	}
	for _, factory := range factories {
		t.Run(factory.name, func(t *testing.T) {
			opt := transport.Options{
				Batch: 4, MaxDatagram: 16, Headroom: 3,
				WriteTimeout: ioTimeout,
			}
			pair := factory.open(t, opt)
			defer pair.close()
			if err := pair.right.SetReadDeadline(time.Now().Add(ioTimeout)); err != nil {
				t.Fatal(err)
			}

			if err := pair.left.WriteTo([]byte("one"), pair.right.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			if err := pair.left.NewWriter().WriteBatch(
				[][]byte{nil, []byte("three")},
				pair.right.LocalAddr(),
			); err != nil {
				t.Fatal(err)
			}

			got := readPackets(t, pair.right, 3)
			want := [][]byte{[]byte("one"), {}, []byte("three")}
			for i := range want {
				if !slices.Equal(got[i].Payload, want[i]) {
					t.Fatalf("packet %d = %q, want %q", i, got[i].Payload, want[i])
				}
				if got[i].Addr != pair.left.LocalAddr() ||
					got[i].Local != pair.right.LocalAddr().Addr() {
					t.Fatalf("packet %d metadata = remote %s local %s", i, got[i].Addr, got[i].Local)
				}
			}

			if err := pair.left.WriteTo(make([]byte, 17), pair.right.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			if got := pair.left.Stats().Oversize; got != 1 {
				t.Fatalf("oversize count = %d, want 1", got)
			}
		})
	}
}

func TestSharedPortContracts(t *testing.T) {
	t.Run("udp readers", func(t *testing.T) {
		conns, _, err := transport.ListenUDPShared(
			netip.MustParseAddrPort("127.0.0.1:0"),
			transport.Options{Readers: 3, Batch: 1, MaxDatagram: 16},
		)
		skipDenied(t, err)
		if err != nil {
			t.Fatal(err)
		}
		defer closeConns(conns)
		port := conns[0].LocalAddr().Port()
		if port == 0 {
			t.Fatal("shared UDP port is zero")
		}
		for _, conn := range conns {
			if conn.LocalAddr().Port() != port {
				t.Fatalf("shared UDP ports differ: %d and %d", port, conn.LocalAddr().Port())
			}
		}
	})

	t.Run("tcp active open", func(t *testing.T) {
		pair := openTCPPair(t, transport.Options{Batch: 1, MaxDatagram: 16, WriteTimeout: ioTimeout})
		defer pair.close()
		if pair.right.RemoteAddr().Port() != pair.left.LocalAddr().Port() {
			t.Fatalf("accepted remote %s does not use dialer's listener port %d",
				pair.right.RemoteAddr(), pair.left.LocalAddr().Port())
		}
	})
}

type xorStreamConn struct {
	net.Conn
	key byte
}

func (x *xorStreamConn) Read(p []byte) (int, error) {
	n, err := x.Conn.Read(p)
	for i := range n {
		p[i] ^= x.key
	}
	return n, err
}

func (x *xorStreamConn) Write(p []byte) (int, error) {
	buf := make([]byte, len(p))
	for i := range p {
		buf[i] = p[i] ^ x.key
	}
	return x.Conn.Write(buf)
}

func TestStreamWrapperContract(t *testing.T) {
	wrap := func(raw net.Conn, _ netip.AddrPort) net.Conn {
		return &xorStreamConn{Conn: raw, key: 0x5A}
	}
	opt := transport.Options{
		Batch: 8, MaxDatagram: 128, Headroom: 5, WriteTimeout: ioTimeout,
		StreamClient: wrap,
		StreamServer: wrap,
	}
	pair := openTCPPair(t, opt)
	defer pair.close()
	if err := pair.right.SetReadDeadline(time.Now().Add(ioTimeout)); err != nil {
		t.Fatal(err)
	}

	written := make(chan error, 1)
	go func() {
		w := pair.left.NewWriter()
		written <- w.WriteBatch([][]byte{[]byte("pkt-1"), []byte("pkt-2"), []byte("pkt-3")}, pair.right.LocalAddr())
	}()
	got := readPackets(t, pair.right, 3)
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		wantPayload := fmt.Sprintf("pkt-%d", i+1)
		if string(got[i].Payload) != wantPayload {
			t.Fatalf("pkt %d = %q, want %q", i, got[i].Payload, wantPayload)
		}
	}
	if _, ok := pair.left.NetConn().(*xorStreamConn); !ok {
		t.Fatalf("left.NetConn() = %T, want *xorStreamConn", pair.left.NetConn())
	}
	if _, ok := pair.right.NetConn().(*xorStreamConn); !ok {
		t.Fatalf("right.NetConn() = %T, want *xorStreamConn", pair.right.NetConn())
	}
}

func TestUDPOversizeReceiveSurvives(t *testing.T) {
	rx, _, err := transport.ListenUDP(netip.MustParseAddrPort("127.0.0.1:0"), transport.Options{
		Batch: 4, MaxDatagram: 64,
	})
	skipDenied(t, err)
	if err != nil {
		t.Fatal(err)
	}
	defer rx.Close()

	tx, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(rx.LocalAddr()))
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()

	if _, err := tx.Write(make([]byte, 512)); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Write([]byte("after-oversize")); err != nil {
		t.Fatal(err)
	}
	_ = rx.SetReadDeadline(time.Now().Add(ioTimeout))
	got := readPackets(t, rx, 1)
	if string(got[0].Payload) != "after-oversize" {
		t.Fatalf("got %q, want after-oversize", got[0].Payload)
	}
	if rx.Stats().Oversize < 1 {
		t.Fatalf("expected oversize >= 1, got %d", rx.Stats().Oversize)
	}
}

func BenchmarkDatapathLoopback(b *testing.B) {
	payload := make([]byte, 1200)
	b.Run("udp", func(b *testing.B) {
		left, _, err := transport.ListenUDP(netip.MustParseAddrPort("127.0.0.1:0"), transport.Options{Batch: 64, MaxDatagram: 2048})
		if err != nil {
			b.Fatal(err)
		}
		defer left.Close()
		right, _, err := transport.ListenUDP(netip.MustParseAddrPort("127.0.0.1:0"), transport.Options{Batch: 64, MaxDatagram: 2048})
		if err != nil {
			b.Fatal(err)
		}
		defer right.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			slots := make([]transport.Packet, 64)
			for {
				if _, err := right.ReadBatch(slots); err != nil {
					return
				}
			}
		}()
		w := left.NewWriter()
		dst := right.LocalAddr()
		b.SetBytes(int64(len(payload)))
		b.ResetTimer()
		for range b.N {
			_ = w.Push(payload, dst)
		}
		_ = w.Flush()
		b.StopTimer()
		right.Close()
		<-done
	})
}

func openUDPPair(t *testing.T, opt transport.Options) connPair {
	t.Helper()
	left, _, err := transport.ListenUDP(netip.MustParseAddrPort("127.0.0.1:0"), opt)
	skipDenied(t, err)
	if err != nil {
		t.Fatal(err)
	}
	right, _, err := transport.ListenUDP(netip.MustParseAddrPort("127.0.0.1:0"), opt)
	if err != nil {
		left.Close()
		t.Fatal(err)
	}
	return connPair{
		left: left, right: right,
		close: func() {
			left.Close()
			right.Close()
		},
	}
}

func openTCPPair(t *testing.T, opt transport.Options) connPair {
	t.Helper()
	source, _, err := transport.ListenTCP(netip.MustParseAddrPort("127.0.0.1:0"), opt)
	skipDenied(t, err)
	if err != nil {
		t.Fatal(err)
	}
	target, _, err := transport.ListenTCP(netip.MustParseAddrPort("127.0.0.1:0"), opt)
	if err != nil {
		closeListeners(source)
		t.Fatal(err)
	}

	accepted := make(chan transport.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := target[0].Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()
	ctx, cancel := context.WithTimeout(context.Background(), ioTimeout)
	outbound, err := transport.DialTCP(ctx, source[0].LocalAddr(), target[0].LocalAddr(), opt)
	cancel()
	if err != nil {
		closeListeners(source)
		closeListeners(target)
		t.Fatalf("DialTCP from listening port %s: %v", source[0].LocalAddr(), err)
	}

	var inbound transport.Conn
	select {
	case inbound = <-accepted:
	case err := <-acceptErr:
		outbound.Close()
		closeListeners(source)
		closeListeners(target)
		t.Fatal(err)
	case <-time.After(ioTimeout):
		outbound.Close()
		closeListeners(source)
		closeListeners(target)
		t.Fatal("timed out accepting TCP path")
	}
	return connPair{
		left: outbound, right: inbound,
		close: func() {
			outbound.Close()
			inbound.Close()
			closeListeners(source)
			closeListeners(target)
		},
	}
}

func readPackets(t *testing.T, conn transport.Conn, want int) []transport.Packet {
	t.Helper()
	slots := make([]transport.Packet, want)
	got := make([]transport.Packet, 0, want)
	for len(got) < want {
		n, err := conn.ReadBatch(slots)
		if err != nil {
			t.Fatalf("ReadBatch after %d/%d packets: %v", len(got), want, err)
		}
		for i := range n {
			packet := slots[i]
			packet.Payload = slices.Clone(packet.Payload)
			got = append(got, packet)
		}
	}
	return got
}

func skipDenied(t *testing.T, err error) {
	t.Helper()
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skipf("network sockets are not permitted: %v", err)
	}
}

func closeConns(conns []transport.Conn) {
	for _, conn := range conns {
		conn.Close()
	}
}

func closeListeners(listeners []transport.Listener) {
	for _, listener := range listeners {
		listener.Close()
	}
}
