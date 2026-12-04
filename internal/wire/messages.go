package wire

import (
	"encoding/binary"
	"net/netip"
)

// MaxForwardChannels bounds local-owned data channel IDs to 0x00..0x4D, strictly below
// Magic[0] ('N' = 0x4E) and reserved internal channels (0x7C..0x7F) so data packets can
// never collide with NFW5 control magic on TCP or relayed payloads.
const MaxForwardChannels = 0x4E

const _ = uint('N' - MaxForwardChannels)

const (
	exFlagRxRedundant  = 1 << 0
	exFlagRelayCapable = 1 << 1
	exFlagKnownMask    = exFlagRxRedundant | exFlagRelayCapable
)

func (f *Frame) Body() (Body, error) {
	switch f.Type {
	case TypeRegister:
		return unmarshalRegister(f.Payload)
	case TypeRegistered:
		return unmarshalRegistered(f.Payload)
	case TypeUnregistered:
		return unmarshalUnregistered(f.Payload)
	case TypeRelay:
		return unmarshalRelay(f.Payload)
	case TypeOffer:
		return unmarshalOffer(f.Payload)
	case TypeAnswer:
		return unmarshalAnswer(f.Payload)
	case TypeSolicit:
		return unmarshalEmpty(f.Payload, &Solicit{})
	case TypeRefused:
		return unmarshalRefused(f.Payload)
	case TypePunch:
		return unmarshalPunch(f.Payload)
	case TypePunchAck:
		return unmarshalPunchAck(f.Payload)
	case TypePathPing:
		return unmarshalPathPing(f.Payload)
	case TypePathPong:
		return unmarshalPathPong(f.Payload)
	case TypeKeepalive:
		return unmarshalEmpty(f.Payload, &Keepalive{})
	case TypePong:
		return unmarshalPong(f.Payload)
	case TypeBye:
		return unmarshalEmpty(f.Payload, &Bye{})
	case TypeProbe:
		return unmarshalProbe(f.Payload)
	case TypeProbed:
		return unmarshalProbed(f.Payload)
	default:
		return nil, ErrUnknownType
	}
}

// --- Compact Binary Wire Codec Helpers ---

type wireReader struct{ b []byte }

func (r *wireReader) empty() bool { return len(r.b) == 0 }

func (r *wireReader) u8() (byte, bool) {
	if len(r.b) < 1 {
		return 0, false
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v, true
}

func (r *wireReader) u16() (uint16, bool) {
	if len(r.b) < 2 {
		return 0, false
	}
	v := binary.BigEndian.Uint16(r.b[:2])
	r.b = r.b[2:]
	return v, true
}

func (r *wireReader) u64() (uint64, bool) {
	if len(r.b) < 8 {
		return 0, false
	}
	v := binary.BigEndian.Uint64(r.b[:8])
	r.b = r.b[8:]
	return v, true
}

func (r *wireReader) take(n int) ([]byte, bool) {
	if n < 0 || len(r.b) < n {
		return nil, false
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out, true
}

func (r *wireReader) addrPort() (netip.AddrPort, bool) {
	ipLen, ok := r.u8()
	if !ok || (ipLen != 4 && ipLen != 16) {
		return netip.AddrPort{}, false
	}
	ipRaw, ok := r.take(int(ipLen))
	if !ok {
		return netip.AddrPort{}, false
	}
	port, ok := r.u16()
	if !ok || port == 0 {
		return netip.AddrPort{}, false
	}
	addr, ok := netip.AddrFromSlice(ipRaw)
	if !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr.Unmap(), port), true
}

func appendAddrPort(dst []byte, ap netip.AddrPort) ([]byte, error) {
	if !ap.IsValid() || ap.Port() == 0 {
		return nil, ErrMalformed
	}
	a := ap.Addr().Unmap()
	raw := a.AsSlice()
	dst = append(dst, byte(len(raw)))
	dst = append(dst, raw...)
	return binary.BigEndian.AppendUint16(dst, ap.Port()), nil
}

func addrPortWireSize(ap netip.AddrPort) int {
	if ap.Addr().Unmap().Is4() {
		return 1 + 4 + 2
	}
	return 1 + 16 + 2
}

func unmarshalEmpty(b []byte, out Body) (Body, error) {
	if len(b) != 0 {
		return nil, ErrMalformed
	}
	return out, nil
}

// --- Registration & Relay ---

type Register struct{ PubKey PublicKey }

func (*Register) Type() Type { return TypeRegister }
func (r *Register) appendPayload(dst []byte) ([]byte, error) {
	return append(dst, r.PubKey[:]...), nil
}
func unmarshalRegister(b []byte) (Body, error) {
	if len(b) != KeySize {
		return nil, ErrMalformed
	}
	var out Register
	copy(out.PubKey[:], b)
	return &out, nil
}

type Registered struct{ Observed netip.AddrPort }

func (*Registered) Type() Type                  { return TypeRegistered }
func (r *Registered) Reflected() netip.AddrPort { return r.Observed }
func (r *Registered) appendPayload(dst []byte) ([]byte, error) {
	return appendAddrPort(dst, r.Observed)
}
func unmarshalRegistered(b []byte) (Body, error) {
	rd := wireReader{b: b}
	ap, ok := rd.addrPort()
	if !ok || !rd.empty() {
		return nil, ErrMalformed
	}
	return &Registered{Observed: ap}, nil
}

type Unregistered struct{ Peer KeyID }

func (*Unregistered) Type() Type { return TypeUnregistered }
func (u *Unregistered) appendPayload(dst []byte) ([]byte, error) {
	return append(dst, u.Peer[:]...), nil
}
func unmarshalUnregistered(b []byte) (Body, error) {
	if len(b) != IDSize {
		return nil, ErrMalformed
	}
	var out Unregistered
	copy(out.Peer[:], b)
	return &out, nil
}

type Relay struct {
	Peer  KeyID
	Inner []byte
}

func (*Relay) Type() Type { return TypeRelay }
func (r *Relay) appendPayload(dst []byte) ([]byte, error) {
	if len(r.Inner) == 0 {
		return nil, ErrMalformed
	}
	if len(r.Inner) > MaxRelayedFrameSize {
		return nil, ErrTooLarge
	}
	dst = append(dst, r.Peer[:]...)
	return append(dst, r.Inner...), nil
}
func unmarshalRelay(b []byte) (Body, error) {
	if len(b) <= IDSize {
		return nil, ErrMalformed
	}
	var out Relay
	copy(out.Peer[:], b[:IDSize])
	out.Inner = b[IDSize:]
	return &out, nil
}

// --- Signaling (Offer / Answer / Solicit / Refused) ---

type Forward struct {
	Name   string
	Proto  Transport
	Target netip.AddrPort
}

func (f Forward) EffectiveProto() Transport {
	if f.Proto == TransportTCP {
		return TransportTCP
	}
	return TransportUDP
}

type PathProfile struct {
	Transport Transport
	Obfs      ObfsConfig
}

type Exchange struct {
	Nonce        uint64
	RxRedundant  bool
	RelayCapable bool
	Relays       []KeyID
	Paths        []PathProfile
	Forwards     []Forward
	Candidates   []Candidate
}

// ExchangeStaticOverhead returns the exact wire byte size of Exchange before Relays and Candidates.
func ExchangeStaticOverhead(paths []PathProfile, forwards []Forward) int {
	n := 8 + 1 + 4 // nonce(8) + flags(1) + 4 slice counts(4)
	for _, p := range paths {
		_, host := p.Obfs.wireForm()
		n += 3 + len(host)
	}
	for _, f := range forwards {
		n += 2 + len(f.Name) + addrPortWireSize(f.Target)
	}
	return n
}

// TrimToFit bounds slices and drops excess tail candidates/relays/forwards so Exchange fits in MaxExchangePayload.
func (e *Exchange) TrimToFit() {
	if len(e.Forwards) > MaxForwardChannels {
		e.Forwards = e.Forwards[:MaxForwardChannels]
	}
	if len(e.Relays) > 255 {
		e.Relays = e.Relays[:255]
	}
	if len(e.Candidates) > 255 {
		e.Candidates = e.Candidates[:255]
	}

	header := 8 + 1 + 4
	for _, p := range e.Paths {
		_, host := p.Obfs.wireForm()
		header += 3 + len(host)
	}
	keptFwds := 0
	for _, f := range e.Forwards {
		sz := 2 + len(f.Name) + addrPortWireSize(f.Target)
		if header+sz > MaxExchangePayload {
			break
		}
		header += sz
		keptFwds++
	}
	e.Forwards = e.Forwards[:keptFwds]

	budget := MaxExchangePayload - header
	if budget <= 0 {
		e.Candidates = nil
		e.Relays = nil
		return
	}
	// Reserve room for up to 8 advertised relays (64B) first when candidates are plentiful, then fill with candidates.
	maxRelayReserve := min(len(e.Relays), 8)
	candBudget := budget - maxRelayReserve*IDSize
	keptCands := 0
	usedCandBytes := 0
	for _, c := range e.Candidates {
		sz := 2 + addrPortWireSize(c.Endpoint)
		if usedCandBytes+sz > candBudget {
			break
		}
		usedCandBytes += sz
		keptCands++
	}
	e.Candidates = e.Candidates[:keptCands]

	remRelayBudget := budget - usedCandBytes
	maxRelays := remRelayBudget / IDSize
	if len(e.Relays) > maxRelays {
		e.Relays = e.Relays[:maxRelays]
	}
}

func validPathProfile(p PathProfile) bool {
	_, host := p.Obfs.wireForm()
	if len(host) > MaxHTTPHost {
		return false
	}
	switch p.Transport {
	case TransportUDP:
		return p.Obfs.ValidUDP()
	case TransportTCP:
		return p.Obfs.ValidTCP()
	case TransportRelay:
		return p.Obfs == (ObfsConfig{})
	default:
		return false
	}
}

func (e *Exchange) appendTo(dst []byte) ([]byte, error) {
	if len(e.Paths) == 0 || len(e.Paths) > 3 {
		return nil, ErrMalformed
	}
	if len(e.Forwards) > MaxForwardChannels || len(e.Candidates) > 255 || len(e.Relays) > 255 {
		return nil, ErrTooLarge
	}
	start := len(dst)
	dst = binary.BigEndian.AppendUint64(dst, e.Nonce)

	var flags byte
	if e.RxRedundant {
		flags |= exFlagRxRedundant
	}
	if e.RelayCapable {
		flags |= exFlagRelayCapable
	}
	dst = append(dst, flags)

	dst = append(dst, byte(len(e.Paths)))
	seenTr := make(map[Transport]bool, len(e.Paths))
	for _, p := range e.Paths {
		if !validPathProfile(p) || seenTr[p.Transport] {
			return nil, ErrMalformed
		}
		seenTr[p.Transport] = true
		mode, host := p.Obfs.wireForm()
		dst = append(dst, byte(p.Transport), mode, byte(len(host)))
		dst = append(dst, host...)
	}

	dst = append(dst, byte(len(e.Forwards)))
	seenFwd := make(map[string]bool, len(e.Forwards))
	for _, f := range e.Forwards {
		if f.Proto != 0 && f.Proto != TransportUDP && f.Proto != TransportTCP {
			return nil, ErrMalformed
		}
		if len(f.Name) == 0 || !f.Target.IsValid() || f.Target.Port() == 0 || seenFwd[f.Name] {
			return nil, ErrMalformed
		}
		if len(f.Name) > 255 {
			return nil, ErrTooLarge
		}
		seenFwd[f.Name] = true
		dst = append(dst, byte(f.EffectiveProto()), byte(len(f.Name)))
		dst = append(dst, f.Name...)
		var err error
		dst, err = appendAddrPort(dst, f.Target)
		if err != nil {
			return nil, err
		}
	}

	dst = append(dst, byte(len(e.Candidates)))
	for _, c := range e.Candidates {
		if !c.Valid() || c.Origin < OriginHost || c.Origin > OriginReflected {
			return nil, ErrMalformed
		}
		dst = append(dst, byte(c.Transport), byte(c.Origin))
		var err error
		dst, err = appendAddrPort(dst, c.Endpoint)
		if err != nil {
			return nil, err
		}
	}

	dst = append(dst, byte(len(e.Relays)))
	if len(e.Relays) > 0 {
		seenRelay := make(map[KeyID]bool, len(e.Relays))
		for _, id := range e.Relays {
			if id == (KeyID{}) || seenRelay[id] {
				return nil, ErrMalformed
			}
			seenRelay[id] = true
			dst = append(dst, id[:]...)
		}
	}

	if len(dst)-start > MaxExchangePayload {
		return nil, ErrTooLarge
	}
	return dst, nil
}

func decodeExchange(b []byte) (Exchange, error) {
	if len(b) > MaxExchangePayload {
		return Exchange{}, ErrTooLarge
	}
	rd := wireReader{b: b}
	nonce, ok := rd.u64()
	if !ok {
		return Exchange{}, ErrMalformed
	}
	flags, ok := rd.u8()
	if !ok || flags&^exFlagKnownMask != 0 {
		return Exchange{}, ErrMalformed
	}

	pathCnt, ok := rd.u8()
	if !ok || pathCnt == 0 || pathCnt > 3 {
		return Exchange{}, ErrMalformed
	}
	e := Exchange{
		Nonce:        nonce,
		RxRedundant:  flags&exFlagRxRedundant != 0,
		RelayCapable: flags&exFlagRelayCapable != 0,
		Paths:        make([]PathProfile, 0, pathCnt),
	}
	seenTr := make(map[Transport]bool, pathCnt)
	for range pathCnt {
		trRaw, ok1 := rd.u8()
		obfsMode, ok2 := rd.u8()
		hostLen, ok3 := rd.u8()
		if !ok1 || !ok2 || !ok3 {
			return Exchange{}, ErrMalformed
		}
		if int(hostLen) > MaxHTTPHost {
			return Exchange{}, ErrTooLarge
		}
		hostBytes, ok := rd.take(int(hostLen))
		if !ok {
			return Exchange{}, ErrMalformed
		}
		host := string(hostBytes)
		tr := Transport(trRaw)
		var obfsCfg ObfsConfig
		var err error
		switch tr {
		case TransportUDP:
			obfsCfg, err = decodeUDPObfs(obfsMode, host)
		case TransportTCP:
			obfsCfg, err = decodeTCPObfs(obfsMode, host)
		case TransportRelay:
			if obfsMode != 0 || host != "" {
				err = ErrMalformed
			}
		default:
			err = ErrMalformed
		}
		if err != nil || seenTr[tr] {
			return Exchange{}, ErrMalformed
		}
		seenTr[tr] = true
		e.Paths = append(e.Paths, PathProfile{Transport: tr, Obfs: obfsCfg})
	}

	fwdCnt, ok := rd.u8()
	if !ok {
		return Exchange{}, ErrMalformed
	}
	if int(fwdCnt) > MaxForwardChannels {
		return Exchange{}, ErrTooLarge
	}
	if fwdCnt > 0 {
		e.Forwards = make([]Forward, 0, fwdCnt)
		seenFwd := make(map[string]bool, fwdCnt)
		for range fwdCnt {
			protoRaw, ok0 := rd.u8()
			nameLen, ok := rd.u8()
			proto := Transport(protoRaw)
			if !ok0 || !ok || nameLen == 0 || (proto != TransportUDP && proto != TransportTCP) {
				return Exchange{}, ErrMalformed
			}
			nameBytes, ok := rd.take(int(nameLen))
			if !ok {
				return Exchange{}, ErrMalformed
			}
			name := string(nameBytes)
			if seenFwd[name] {
				return Exchange{}, ErrMalformed
			}
			ap, ok := rd.addrPort()
			if !ok {
				return Exchange{}, ErrMalformed
			}
			seenFwd[name] = true
			e.Forwards = append(e.Forwards, Forward{Name: name, Proto: proto, Target: ap})
		}
	}

	candCnt, ok := rd.u8()
	if !ok {
		return Exchange{}, ErrMalformed
	}
	if candCnt > 0 {
		e.Candidates = make([]Candidate, 0, candCnt)
		for range candCnt {
			trRaw, ok1 := rd.u8()
			origRaw, ok2 := rd.u8()
			ap, ok3 := rd.addrPort()
			if !ok1 || !ok2 || !ok3 {
				return Exchange{}, ErrMalformed
			}
			tr, orig := Transport(trRaw), Origin(origRaw)
			if !tr.IsDirect() || orig < OriginHost || orig > OriginReflected {
				return Exchange{}, ErrMalformed
			}
			e.Candidates = append(e.Candidates, Candidate{Transport: tr, Origin: orig, Endpoint: ap})
		}
	}

	relayCnt, ok := rd.u8()
	if !ok {
		return Exchange{}, ErrMalformed
	}
	if relayCnt > 0 {
		e.Relays = make([]KeyID, 0, relayCnt)
		seenRelay := make(map[KeyID]bool, relayCnt)
		for range relayCnt {
			raw, ok := rd.take(IDSize)
			if !ok {
				return Exchange{}, ErrMalformed
			}
			var id KeyID
			copy(id[:], raw)
			if id == (KeyID{}) || seenRelay[id] {
				return Exchange{}, ErrMalformed
			}
			seenRelay[id] = true
			e.Relays = append(e.Relays, id)
		}
	}

	if !rd.empty() {
		return Exchange{}, ErrMalformed
	}
	return e, nil
}

type Offer struct{ Exchange }

func (*Offer) Type() Type                                { return TypeOffer }
func (o *Offer) appendPayload(dst []byte) ([]byte, error) { return o.Exchange.appendTo(dst) }
func unmarshalOffer(b []byte) (Body, error) {
	ex, err := decodeExchange(b)
	if err != nil {
		return nil, err
	}
	return &Offer{Exchange: ex}, nil
}

type Answer struct{ Exchange }

func (*Answer) Type() Type                                 { return TypeAnswer }
func (a *Answer) appendPayload(dst []byte) ([]byte, error) { return a.Exchange.appendTo(dst) }
func unmarshalAnswer(b []byte) (Body, error) {
	ex, err := decodeExchange(b)
	if err != nil {
		return nil, err
	}
	return &Answer{Exchange: ex}, nil
}

type Solicit struct{}

func (*Solicit) Type() Type                                { return TypeSolicit }
func (*Solicit) appendPayload(dst []byte) ([]byte, error)  { return dst, nil }

type Refused struct{ Reason string }

func (*Refused) Type() Type { return TypeRefused }
func (r *Refused) appendPayload(dst []byte) ([]byte, error) {
	return append(dst, r.Reason...), nil
}
func unmarshalRefused(b []byte) (Body, error) {
	return &Refused{Reason: string(b)}, nil
}

// --- Punching, Path Validation & Keepalive ---

type Punch struct{ Nonce uint64 }

func (*Punch) Type() Type { return TypePunch }
func (p *Punch) appendPayload(dst []byte) ([]byte, error) {
	return binary.BigEndian.AppendUint64(dst, p.Nonce), nil
}
func unmarshalPunch(b []byte) (Body, error) {
	if len(b) != 8 {
		return nil, ErrMalformed
	}
	return &Punch{Nonce: binary.BigEndian.Uint64(b)}, nil
}

type PunchAck struct{ Nonce uint64 }

func (*PunchAck) Type() Type { return TypePunchAck }
func (p *PunchAck) appendPayload(dst []byte) ([]byte, error) {
	return binary.BigEndian.AppendUint64(dst, p.Nonce), nil
}
func unmarshalPunchAck(b []byte) (Body, error) {
	if len(b) != 8 {
		return nil, ErrMalformed
	}
	return &PunchAck{Nonce: binary.BigEndian.Uint64(b)}, nil
}

type PathPingMode uint8

const (
	PathPingCheck PathPingMode = iota + 1
	PathPingNominate
)

type PathPing struct {
	Token uint64
	Mode  PathPingMode
}

func (*PathPing) Type() Type { return TypePathPing }
func (p *PathPing) appendPayload(dst []byte) ([]byte, error) {
	if p.Token == 0 || (p.Mode != PathPingCheck && p.Mode != PathPingNominate) {
		return nil, ErrMalformed
	}
	dst = binary.BigEndian.AppendUint64(dst, p.Token)
	return append(dst, byte(p.Mode)), nil
}
func unmarshalPathPing(b []byte) (Body, error) {
	if len(b) != 9 {
		return nil, ErrMalformed
	}
	tok := binary.BigEndian.Uint64(b[:8])
	mode := PathPingMode(b[8])
	if tok == 0 || (mode != PathPingCheck && mode != PathPingNominate) {
		return nil, ErrMalformed
	}
	return &PathPing{Token: tok, Mode: mode}, nil
}

type PathPong struct{ Token uint64 }

func (*PathPong) Type() Type { return TypePathPong }
func (p *PathPong) appendPayload(dst []byte) ([]byte, error) {
	if p.Token == 0 {
		return nil, ErrMalformed
	}
	return binary.BigEndian.AppendUint64(dst, p.Token), nil
}
func unmarshalPathPong(b []byte) (Body, error) {
	if len(b) != 8 {
		return nil, ErrMalformed
	}
	tok := binary.BigEndian.Uint64(b)
	if tok == 0 {
		return nil, ErrMalformed
	}
	return &PathPong{Token: tok}, nil
}

type Keepalive struct{}

func (*Keepalive) Type() Type                               { return TypeKeepalive }
func (*Keepalive) appendPayload(dst []byte) ([]byte, error) { return dst, nil }

type Pong struct{ Observed netip.AddrPort }

func (*Pong) Type() Type                  { return TypePong }
func (p *Pong) Reflected() netip.AddrPort { return p.Observed }
func (p *Pong) appendPayload(dst []byte) ([]byte, error) {
	if !p.Observed.IsValid() {
		return dst, nil
	}
	return appendAddrPort(dst, p.Observed)
}
func unmarshalPong(b []byte) (Body, error) {
	if len(b) == 0 {
		return &Pong{}, nil
	}
	rd := wireReader{b: b}
	ap, ok := rd.addrPort()
	if !ok || !rd.empty() {
		return nil, ErrMalformed
	}
	return &Pong{Observed: ap}, nil
}

type Bye struct{}

func (*Bye) Type() Type                               { return TypeBye }
func (*Bye) appendPayload(dst []byte) ([]byte, error) { return dst, nil }

// --- NAT Filtering Probes ---

type ProbeWant uint8

const (
	ProbeFromPort ProbeWant = 1
	ProbeFromAddr ProbeWant = 2
)

func (w ProbeWant) String() string {
	switch w {
	case ProbeFromPort:
		return "unused-port"
	case ProbeFromAddr:
		return "unused-address"
	default:
		return "unknown"
	}
}

type ProbeStatus uint8

const (
	ProbeDispatched ProbeStatus = iota + 1
	ProbeAlternate
	ProbeRefused
)

type ProbeReason uint8

const (
	ProbeReasonNone          ProbeReason = 0
	ProbeReasonNoSpareAddr   ProbeReason = 1
	ProbeReasonNoSpareSocket ProbeReason = 2
)

type Probe struct{ Want ProbeWant }

func (*Probe) Type() Type { return TypeProbe }
func (p *Probe) appendPayload(dst []byte) ([]byte, error) {
	if p.Want != ProbeFromPort && p.Want != ProbeFromAddr {
		return nil, ErrMalformed
	}
	return append(dst, byte(p.Want)), nil
}
func unmarshalProbe(b []byte) (Body, error) {
	if len(b) != 1 {
		return nil, ErrMalformed
	}
	w := ProbeWant(b[0])
	if w != ProbeFromPort && w != ProbeFromAddr {
		return nil, ErrMalformed
	}
	return &Probe{Want: w}, nil
}

type Probed struct {
	Status ProbeStatus
	Want   ProbeWant
	Reason ProbeReason
}

func (*Probed) Type() Type { return TypeProbed }
func (p *Probed) appendPayload(dst []byte) ([]byte, error) {
	if p.Status < ProbeDispatched || p.Status > ProbeRefused ||
		(p.Want != ProbeFromPort && p.Want != ProbeFromAddr) ||
		p.Reason > ProbeReasonNoSpareSocket {
		return nil, ErrMalformed
	}
	return append(dst, byte(p.Status), byte(p.Want), byte(p.Reason)), nil
}
func unmarshalProbed(b []byte) (Body, error) {
	if len(b) != 3 {
		return nil, ErrMalformed
	}
	out := Probed{Status: ProbeStatus(b[0]), Want: ProbeWant(b[1]), Reason: ProbeReason(b[2])}
	if out.Status < ProbeDispatched || out.Status > ProbeRefused ||
		(out.Want != ProbeFromPort && out.Want != ProbeFromAddr) ||
		out.Reason > ProbeReasonNoSpareSocket {
		return nil, ErrMalformed
	}
	return &out, nil
}
