package wire

import (
	"bufio"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxHTTPHeader     = 4096
	preludeWriteLimit = 5 * time.Second
	MaxHTTPHost       = 96
)

var (
	errHTTPHandshake = errors.New("wire: invalid HTTP CONNECT handshake")
	errTLSHandshake  = errors.New("wire: invalid TLS handshake")
)

type streamMeta struct {
	mode ObfsMode
	host string
}

// TCPClient wraps an outbound TCP stream with HTTP CONNECT or TLS obfuscation.
// Optional keys (localPub, remotePub) bind stream masking to out-of-band X25519 public keys.
func TCPClient(config ObfsConfig, keys ...PublicKey) func(net.Conn, netip.AddrPort) net.Conn {
	if config.Mode != ObfsHTTP && config.Mode != ObfsTLS {
		return nil
	}
	var localPub, remotePub PublicKey
	if len(keys) > 0 {
		localPub = keys[0]
	}
	if len(keys) > 1 {
		remotePub = keys[1]
	}
	return func(raw net.Conn, remote netip.AddrPort) net.Conn {
		dialHost := config.Host
		if dialHost == "" {
			if config.Mode == ObfsTLS {
				dialHost = "cloudflare-dns.com"
			} else {
				dialHost = remote.String()
			}
		}
		return newStreamConn(raw, true, config.Mode, config.Host, dialHost, localPub, remotePub)
	}
}

// TCPServer lazily auto-detects HTTP CONNECT, TLS, or native TCP framing.
func TCPServer(raw net.Conn, ap netip.AddrPort) net.Conn {
	return newStreamConn(raw, false, ObfsNone, "", "", PublicKey{}, PublicKey{})
}

// TCPServerWithKey binds server-side HTTP/TLS stream masking to localPub.
func TCPServerWithKey(localPub PublicKey) func(net.Conn, netip.AddrPort) net.Conn {
	return func(raw net.Conn, _ netip.AddrPort) net.Conn {
		return newStreamConn(raw, false, ObfsNone, "", "", localPub, PublicKey{})
	}
}

// MatchesStream verifies that the obfuscation negotiated on raw matches expected.
func MatchesStream(raw net.Conn, expected ObfsConfig) bool {
	if sc, ok := raw.(*streamConn); ok {
		if m := sc.meta.Load(); m != nil {
			return expected.matchesStreamMeta(m.mode, m.host)
		}
		return expected.matchesStreamMeta(ObfsNone, "")
	}
	return expected.matchesStreamMeta(ObfsNone, "")
}

type streamConn struct {
	net.Conn
	reader         *bufio.Reader
	client         bool
	wantMode       ObfsMode
	configuredHost string
	dialHost       string
	localPub       PublicKey
	remotePub      PublicKey
	writeDeadline  atomic.Int64

	once sync.Once
	err  error
	meta atomic.Pointer[streamMeta]

	tlsRecords bool
	rxStream   streamMasker
	rxRem      int
	txMu       sync.Mutex
	txStream   streamMasker
	txBuf      []byte
}

func newStreamConn(raw net.Conn, client bool, want ObfsMode, configuredHost, dialHost string, localPub, remotePub PublicKey) *streamConn {
	c := &streamConn{
		Conn:           raw,
		reader:         bufio.NewReaderSize(raw, maxHTTPHeader),
		client:         client,
		wantMode:       want,
		configuredHost: configuredHost,
		dialHost:       dialHost,
		localPub:       localPub,
		remotePub:      remotePub,
	}
	if client {
		c.meta.Store(&streamMeta{mode: want, host: dialHost})
	}
	return c
}

func (c *streamConn) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		c.writeDeadline.Store(0)
	} else {
		c.writeDeadline.Store(t.UnixNano())
	}
	return c.Conn.SetWriteDeadline(t)
}

func (c *streamConn) SetDeadline(t time.Time) error {
	if err := c.Conn.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *streamConn) Read(p []byte) (int, error) {
	if err := c.ensure(); err != nil {
		return 0, err
	}
	if c.tlsRecords {
		return c.readTLSRecord(p)
	}
	n, err := c.readRaw(p)
	if n > 0 && c.rxStream.active {
		c.rxStream.XORKeyStream(p[:n], p[:n])
	}
	return n, err
}

func (c *streamConn) readRaw(p []byte) (int, error) {
	if c.reader != nil {
		if c.reader.Buffered() > 0 {
			n, err := c.reader.Read(p)
			if c.reader.Buffered() == 0 {
				c.reader = nil
			}
			return n, err
		}
		c.reader = nil
	}
	return c.Conn.Read(p)
}

func (c *streamConn) readFullRaw(p []byte) error {
	for len(p) > 0 {
		n, err := c.readRaw(p)
		if n > 0 {
			p = p[n:]
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (c *streamConn) Write(p []byte) (int, error) {
	if err := c.ensure(); err != nil {
		return 0, err
	}
	if c.tlsRecords {
		return c.writeTLSRecords(p)
	}
	if !c.txStream.active {
		return c.Conn.Write(p)
	}
	c.txMu.Lock()
	defer c.txMu.Unlock()
	if cap(c.txBuf) < len(p) {
		c.txBuf = make([]byte, len(p))
	} else {
		c.txBuf = c.txBuf[:len(p)]
	}
	c.txStream.XORKeyStream(c.txBuf, p)
	if err := writeAll(c.Conn, c.txBuf); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *streamConn) ensure() error {
	c.once.Do(func() {
		if c.client {
			if c.wantMode == ObfsTLS {
				c.err = c.tlsClientHandshake()
			} else {
				c.err = c.httpClientHandshake()
			}
			return
		}
		c.err = c.serverHandshake()
	})
	return c.err
}

func (c *streamConn) serverHandshake() error {
	prefix, err := c.reader.Peek(4)
	if err != nil {
		return err
	}
	if string(prefix) == "CONN" {
		return c.httpServerHandshake()
	}
	if prefix[0] == tlsRecordHandshake && prefix[1] == 0x03 && (prefix[2] == 0x01 || prefix[2] == 0x03) {
		return c.tlsServerHandshake()
	}
	return nil
}

func (c *streamConn) httpClientHandshake() error {
	req := "CONNECT " + c.dialHost + " HTTP/1.1\r\n" +
		"Host: " + c.dialHost + "\r\n" +
		"User-Agent: Mozilla/5.0\r\n" +
		"Proxy-Connection: keep-alive\r\n\r\n"
	if err := c.writePrelude([]byte(req)); err != nil {
		return err
	}
	start, headers, err := readHTTPHeader(c.reader)
	if err != nil {
		return err
	}
	var txIV, rxIV [16]byte
	_, _ = rand.Read(txIV[:])
	txKey, rxKey := c.remotePub, c.remotePub

	if isCONNECTRequest(start, headers) {
		// Simultaneous TCP open: both sides sent CONNECT.
		if c.configuredHost != "" && !strings.EqualFold(headers["host"], c.configuredHost) {
			return errHTTPHandshake
		}
		txKey = c.localPub
		if err := c.writeHTTPResponseWithIV(txIV[:]); err != nil {
			return err
		}
		start, _, err = readHTTPHeader(c.reader)
		if err != nil {
			return err
		}
		if !isHTTPResponse(start) {
			return errHTTPHandshake
		}
		if _, err := io.ReadFull(c.reader, rxIV[:]); err != nil {
			return err
		}
	} else {
		if !isHTTPResponse(start) {
			return errHTTPHandshake
		}
		if err := c.writePrelude(txIV[:]); err != nil {
			return err
		}
		if _, err := io.ReadFull(c.reader, rxIV[:]); err != nil {
			return err
		}
	}
	c.txStream = newStreamMasker("natfwd-http-v4", txIV[:], txKey)
	c.rxStream = newStreamMasker("natfwd-http-v4", rxIV[:], rxKey)
	c.meta.Store(&streamMeta{mode: ObfsHTTP, host: c.dialHost})
	return nil
}

func (c *streamConn) httpServerHandshake() error {
	start, headers, err := readHTTPHeader(c.reader)
	if err != nil {
		return err
	}
	if !isCONNECTRequest(start, headers) {
		return errHTTPHandshake
	}
	host := strings.ToLower(headers["host"])
	var txIV, rxIV [16]byte
	_, _ = rand.Read(txIV[:])
	if err := c.writeHTTPResponseWithIV(txIV[:]); err != nil {
		return err
	}
	if _, err := io.ReadFull(c.reader, rxIV[:]); err != nil {
		return err
	}
	c.txStream = newStreamMasker("natfwd-http-v4", txIV[:], c.localPub)
	c.rxStream = newStreamMasker("natfwd-http-v4", rxIV[:], c.localPub)
	c.meta.Store(&streamMeta{mode: ObfsHTTP, host: host})
	return nil
}

func isCONNECTRequest(start string, headers map[string]string) bool {
	parts := strings.Fields(start)
	if len(parts) != 3 || parts[0] != "CONNECT" ||
		(parts[2] != "HTTP/1.1" && parts[2] != "HTTP/1.0") ||
		parts[1] == "" || headers["host"] == "" {
		return false
	}
	return strings.EqualFold(parts[1], headers["host"]) && validateHost(parts[1]) == nil
}

func isHTTPResponse(start string) bool {
	parts := strings.Fields(start)
	return len(parts) >= 2 && (parts[0] == "HTTP/1.1" || parts[0] == "HTTP/1.0") && parts[1] == "200"
}

func (c *streamConn) writeHTTPResponseWithIV(iv []byte) error {
	resp := "HTTP/1.1 200 Connection Established\r\nConnection: keep-alive\r\n\r\n"
	buf := make([]byte, len(resp)+len(iv))
	copy(buf, resp)
	copy(buf[len(resp):], iv)
	return c.writePrelude(buf)
}

func readHTTPHeader(reader *bufio.Reader) (string, map[string]string, error) {
	total := 0
	start, err := readHTTPLine(reader, &total)
	if err != nil {
		return "", nil, err
	}
	if start == "" {
		return "", nil, errHTTPHandshake
	}
	headers := make(map[string]string)
	for {
		line, err := readHTTPLine(reader, &total)
		if err != nil {
			return "", nil, err
		}
		if line == "" {
			return start, headers, nil
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(name) == "" {
			return "", nil, errHTTPHandshake
		}
		name = strings.ToLower(strings.TrimSpace(name))
		value = strings.TrimSpace(value)
		if _, dup := headers[name]; dup {
			return "", nil, errHTTPHandshake
		}
		headers[name] = value
	}
}

func readHTTPLine(reader *bufio.Reader, total *int) (string, error) {
	line, err := reader.ReadSlice('\n')
	*total += len(line)
	if *total > maxHTTPHeader || errors.Is(err, bufio.ErrBufferFull) {
		return "", errHTTPHandshake
	}
	if err != nil {
		return "", err
	}
	if len(line) < 2 || line[len(line)-2] != '\r' || line[len(line)-1] != '\n' {
		return "", errHTTPHandshake
	}
	return string(line[:len(line)-2]), nil
}

func (c *streamConn) writePrelude(payload []byte) error {
	if err := c.Conn.SetWriteDeadline(time.Now().Add(preludeWriteLimit)); err != nil {
		return err
	}
	err := writeAll(c.Conn, payload)
	var restore time.Time
	if ns := c.writeDeadline.Load(); ns != 0 {
		restore = time.Unix(0, ns)
	}
	_ = c.Conn.SetWriteDeadline(restore)
	return err
}

func writeAll(conn net.Conn, payload []byte) error {
	for len(payload) > 0 {
		n, err := conn.Write(payload)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrUnexpectedEOF
		}
		payload = payload[n:]
	}
	return nil
}

func validateHost(host string) error {
	if host == "" {
		return nil
	}
	if len(host) > MaxHTTPHost {
		return fmt.Errorf("host exceeds %d bytes", MaxHTTPHost)
	}
	for _, char := range host {
		if char < 0x21 || char > 0x7e || strings.ContainsRune("/\\?#@", char) {
			return fmt.Errorf("host %q is not a valid host authority", host)
		}
	}
	name := host
	if h, portStr, err := net.SplitHostPort(host); err == nil {
		port, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil || port == 0 {
			return fmt.Errorf("host %q has invalid port", host)
		}
		name = h
	} else if strings.Contains(host, ":") {
		if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err != nil {
			return fmt.Errorf("host %q is not a valid host authority", host)
		}
		return nil
	}
	if name == "" || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") || strings.Contains(name, "..") {
		return fmt.Errorf("host %q is not a valid host authority", host)
	}
	return nil
}

func stripPort(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return strings.Trim(host, "[]")
}
