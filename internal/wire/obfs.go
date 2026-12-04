package wire

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"strings"
	"sync/atomic"
)

const (
	PacketOverhead    = 5 // 4-byte nonce + 1-byte kind tag.
	PacketKindData    = byte(0x00)
	PacketKindControl = byte(0x01)
	PacketKindInvalid = byte(0xFF)
)

type ObfsMode uint8

const (
	ObfsNone ObfsMode = iota
	ObfsSTUN
	ObfsHTTP
	ObfsTLS
)

func (m ObfsMode) String() string {
	switch m {
	case ObfsNone:
		return "none"
	case ObfsSTUN:
		return "stun"
	case ObfsHTTP:
		return "http"
	case ObfsTLS:
		return "tls"
	default:
		return "unknown"
	}
}

func (m ObfsMode) valid() bool { return m <= ObfsTLS }

type ObfsConfig struct {
	Mode ObfsMode
	Host string
}

func ParseUDPObfs(mode, host string) (ObfsConfig, error) {
	if strings.TrimSpace(host) != "" {
		return ObfsConfig{}, fmt.Errorf("host is only valid for tcp/http or tcp/tls")
	}
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "none":
		return ObfsConfig{}, nil
	case "stun":
		return ObfsConfig{Mode: ObfsSTUN}, nil
	default:
		return ObfsConfig{}, fmt.Errorf("obfuscate %q is not none or stun for udp", mode)
	}
}

func ParseTCPObfs(mode, host string) (ObfsConfig, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	host = strings.ToLower(strings.TrimSpace(host))
	switch mode {
	case "", "none":
		if host != "" {
			return ObfsConfig{}, fmt.Errorf("host requires obfuscate = \"http\" or \"tls\"")
		}
		return ObfsConfig{}, nil
	case "http":
		if err := validateHost(host); err != nil {
			return ObfsConfig{}, err
		}
		return ObfsConfig{Mode: ObfsHTTP, Host: host}, nil
	case "tls":
		if err := validateHost(host); err != nil {
			return ObfsConfig{}, err
		}
		return ObfsConfig{Mode: ObfsTLS, Host: host}, nil
	default:
		return ObfsConfig{}, fmt.Errorf("obfuscate %q is not none, http or tls for tcp", mode)
	}
}

func (c ObfsConfig) String() string          { return c.Mode.String() }
func (c ObfsConfig) wireForm() (byte, string) { return byte(c.Mode), c.Host }
func (c ObfsConfig) Enabled() bool           { return c.Mode != ObfsNone }

func decodeUDPObfs(mode byte, host string) (ObfsConfig, error) {
	c := ObfsConfig{Mode: ObfsMode(mode), Host: host}
	if !c.ValidUDP() {
		return ObfsConfig{}, fmt.Errorf("invalid udp obfuscation (%d, %q)", mode, host)
	}
	return c, nil
}

func decodeTCPObfs(mode byte, host string) (ObfsConfig, error) {
	c := ObfsConfig{Mode: ObfsMode(mode), Host: host}
	if !c.ValidTCP() {
		return ObfsConfig{}, fmt.Errorf("invalid tcp obfuscation (%d, %q)", mode, host)
	}
	return c, nil
}

func (c ObfsConfig) ValidUDP() bool {
	return c.Host == "" && (c.Mode == ObfsNone || c.Mode == ObfsSTUN)
}

func (c ObfsConfig) ValidTCP() bool {
	if c.Mode == ObfsNone {
		return c.Host == ""
	}
	if c.Mode != ObfsHTTP && c.Mode != ObfsTLS {
		return false
	}
	if c.Host != strings.ToLower(strings.TrimSpace(c.Host)) {
		return false
	}
	return validateHost(c.Host) == nil
}

func NegotiateObfs(local, remote ObfsConfig) (ObfsConfig, error) {
	if !local.Mode.valid() || !remote.Mode.valid() {
		return ObfsConfig{}, fmt.Errorf("unknown obfuscation mode")
	}
	if local.Mode == ObfsNone {
		return remote, nil
	}
	if remote.Mode == ObfsNone {
		return local, nil
	}
	if local.Mode != remote.Mode {
		return ObfsConfig{}, fmt.Errorf("conflicting obfuscation modes %s and %s", local, remote)
	}
	if local.Host != "" && remote.Host != "" && local.Host != remote.Host {
		return ObfsConfig{}, fmt.Errorf("conflicting obfuscation hosts %q and %q", local.Host, remote.Host)
	}
	if local.Host == "" {
		local.Host = remote.Host
	}
	return local, nil
}

type handshakeKind uint8

const (
	handshakeNone handshakeKind = iota
	handshakeRequest
	handshakeResponse
)

type Handshake struct {
	mode          ObfsMode
	kind          handshakeKind
	transactionID [stunTransactionSize]byte
}

func (c ObfsConfig) Request() Handshake {
	if c.Mode != ObfsSTUN {
		return Handshake{}
	}
	return newSTUNRequest()
}

func (c ObfsConfig) AcceptsRequest(h Handshake) bool {
	if c.Mode == ObfsSTUN {
		return h.IsRequest()
	}
	return !h.Active()
}

func (c ObfsConfig) AcceptsResponse(h Handshake) bool {
	if c.Mode == ObfsSTUN {
		return h.IsResponse()
	}
	return !h.Active()
}

func (c ObfsConfig) matchesStreamMeta(mode ObfsMode, host string) bool {
	want := ObfsNone
	if c.Mode == ObfsHTTP || c.Mode == ObfsTLS {
		want = c.Mode
	}
	if mode != want {
		return false
	}
	if c.Host == "" {
		return true
	}
	return strings.EqualFold(stripPort(host), stripPort(c.Host)) &&
		(c.Mode == ObfsTLS || strings.EqualFold(host, c.Host))
}

func (h Handshake) Active() bool     { return h.kind != handshakeNone }
func (h Handshake) IsRequest() bool  { return h.kind == handshakeRequest }
func (h Handshake) IsResponse() bool { return h.kind == handshakeResponse }

func (h Handshake) Response() Handshake {
	if h.mode == ObfsSTUN && h.kind == handshakeRequest {
		h.kind = handshakeResponse
		return h
	}
	return Handshake{}
}

func (h Handshake) Wrap(dst, payload []byte) []byte {
	if h.mode == ObfsSTUN {
		return stunWrap(dst, payload, h.kind, h.transactionID)
	}
	return payload
}

func LooksHandshake(b []byte) bool { return stunLooks(b) }

func OpenHandshake(b []byte) ([]byte, Handshake) {
	inner, kind, transactionID, ok := stunUnwrap(b)
	if !ok {
		return b, Handshake{}
	}
	return inner, Handshake{
		mode:          ObfsSTUN,
		kind:          kind,
		transactionID: transactionID,
	}
}

// Protector encapsulates UDP handshake obfuscation and lock-free, zero-allocation packet masking.
type Protector struct {
	cfg     ObfsConfig
	sendKey [16]byte
	recvKey [16]byte
	enabled bool
	counter atomic.Uint32
}

func NewProtector(cfg ObfsConfig, keys *Keys) *Protector {
	p := &Protector{cfg: cfg}
	if !cfg.Enabled() || keys == nil {
		return p
	}
	var seed [4]byte
	_, _ = rand.Read(seed[:])
	p.sendKey = keys.ObfsSend
	p.recvKey = keys.ObfsRecv
	p.enabled = true
	p.counter.Store(binary.BigEndian.Uint32(seed[:]))
	return p
}

func (p *Protector) Config() ObfsConfig {
	if p == nil {
		return ObfsConfig{}
	}
	return p.cfg
}

func (p *Protector) Enabled() bool {
	return p != nil && p.enabled
}

func (p *Protector) Headroom() int {
	if p.Enabled() {
		return PacketOverhead
	}
	return 0
}

func (p *Protector) AcceptsHandshakeRequest(h Handshake) bool {
	return p.Config().AcceptsRequest(h)
}

func (p *Protector) AcceptsHandshakeResponse(h Handshake) bool {
	return p.Config().AcceptsResponse(h)
}

func (p *Protector) WrapHandshakeRequest(dst, frame []byte) []byte {
	return p.Config().Request().Wrap(dst, frame)
}

func (p *Protector) WrapHandshakeResponse(dst, frame []byte, req Handshake) []byte {
	return req.Response().Wrap(dst, frame)
}

// SealDataInPlace masks pkt in-place when obfuscation is active.
// Callers must reserve p.Headroom() leading bytes before the plaintext payload.
func (p *Protector) SealDataInPlace(pkt []byte) []byte {
	if !p.Enabled() {
		return pkt
	}
	return p.sealPrepend(pkt, PacketKindData)
}

// SealData copies and masks payload into dst (or returns payload directly if disabled).
func (p *Protector) SealData(dst, payload []byte) []byte {
	if !p.Enabled() {
		return payload
	}
	return p.sealCopy(dst, PacketKindData, payload)
}

// SealControl copies and masks a control frame into dst (or returns frame directly if disabled).
func (p *Protector) SealControl(dst, frame []byte) []byte {
	if !p.Enabled() {
		return frame
	}
	return p.sealCopy(dst, PacketKindControl, frame)
}

// OpenDataOrControl classifies and unmasks an inbound UDP packet on an established endpoint.
// For PacketKindData, payload is ready for tunnel routing with zero allocations.
// For PacketKindControl, unmasked indicates whether the outer packet mask was already stripped.
func (p *Protector) OpenDataOrControl(pkt []byte) (kind byte, payload []byte, unmasked bool) {
	if LooksHandshake(pkt) || Looks(pkt) {
		return PacketKindControl, pkt, false
	}
	if p.Enabled() {
		if k, inner, ok := p.openInPlace(pkt); ok {
			return k, inner, true
		}
		if len(pkt) >= PacketOverhead+HeaderSize+MACSize && (pkt[0]&0xC0) == 0x40 {
			return PacketKindControl, pkt, false
		}
		return PacketKindInvalid, nil, false
	}
	return PacketKindData, pkt, false
}

// TryUnmaskControl attempts to unmask a control packet received from an unmapped/remapped endpoint
// without mutating wire.
func (p *Protector) TryUnmaskControl(wire []byte) ([]byte, bool) {
	if !p.Enabled() {
		return nil, false
	}
	return UnmaskControl(&p.recvKey, wire)
}

// UnmaskControl attempts to unmask an ObfsSTUN control packet using recvKey without allocations on failure.
func UnmaskControl(recvKey *[16]byte, wire []byte) ([]byte, bool) {
	if recvKey == nil || len(wire) < PacketOverhead+HeaderSize+MACSize || (wire[0]&0xC0) != 0x40 {
		return nil, false
	}
	scratch := append([]byte(nil), wire...)
	kind, inner, ok := openWithKey(recvKey, scratch)
	if !ok || kind != PacketKindControl {
		return nil, false
	}
	return inner, true
}

func (p *Protector) sealPrepend(dst []byte, kind byte) []byte {
	n := (p.counter.Add(1) & 0x3FFFFFFF) | 0x40000000 // Top bits 01 avoid STUN 0x00/0x01 prefix.
	binary.BigEndian.PutUint32(dst[0:4], n)
	dst[4] = kind
	xorPacketMask(&p.sendKey, n, dst[4:])
	return dst
}

func (p *Protector) sealCopy(dst []byte, kind byte, payload []byte) []byte {
	total := PacketOverhead + len(payload)
	if cap(dst) < total {
		dst = make([]byte, total)
	}
	dst = dst[:total]
	copy(dst[PacketOverhead:], payload)
	return p.sealPrepend(dst, kind)
}

func (p *Protector) openInPlace(pkt []byte) (byte, []byte, bool) {
	return openWithKey(&p.recvKey, pkt)
}

func openWithKey(recvKey *[16]byte, pkt []byte) (byte, []byte, bool) {
	if len(pkt) < PacketOverhead || (pkt[0]&0xC0) != 0x40 {
		return 0, nil, false
	}
	n := binary.BigEndian.Uint32(pkt[0:4])
	xorPacketMask(recvKey, n, pkt[4:])
	kind := pkt[4]
	inner := pkt[PacketOverhead:]
	if kind != PacketKindData && (kind != PacketKindControl || !Looks(inner)) {
		xorPacketMask(recvKey, n, pkt[4:])
		return 0, nil, false
	}
	return kind, inner, true
}
