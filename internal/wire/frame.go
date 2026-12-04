package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
	"time"
)

type Type uint8

const (
	TypeRegister Type = iota + 1
	TypeRegistered
	TypeRelay
	TypeOffer
	TypeAnswer
	TypePunch
	TypePunchAck
	TypeKeepalive
	TypePong
	TypeBye
	TypeUnregistered
	TypeRefused
	TypeProbe
	TypeProbed
	_ // legacy bench ping
	_ // legacy bench pong
	_ // legacy bench load start
	_ // legacy bench load
	_ // legacy bench load report
	TypeSolicit
	TypePathPing
	TypePathPong
)

func (t Type) String() string {
	switch t {
	case TypeRegister:
		return "REGISTER"
	case TypeRegistered:
		return "REGISTERED"
	case TypeUnregistered:
		return "UNREGISTERED"
	case TypeRelay:
		return "RELAY"
	case TypeOffer:
		return "OFFER"
	case TypeAnswer:
		return "ANSWER"
	case TypeRefused:
		return "REFUSED"
	case TypePunch:
		return "PUNCH"
	case TypePunchAck:
		return "PUNCH_ACK"
	case TypeKeepalive:
		return "KEEPALIVE"
	case TypePong:
		return "PONG"
	case TypeBye:
		return "BYE"
	case TypeProbe:
		return "PROBE"
	case TypeProbed:
		return "PROBED"
	case TypeSolicit:
		return "SOLICIT"
	case TypePathPing:
		return "PATH_PING"
	case TypePathPong:
		return "PATH_PONG"
	default:
		return fmt.Sprintf("TYPE(%d)", uint8(t))
	}
}

var Magic = [4]byte{'N', 'F', 'W', '5'}

const Version = 5

const (
	offMagic    = 0
	offVersion  = 4
	offType     = 5
	offReserved = 6
	offSenderID = 8
	offEpoch    = 16
	offCounter  = 24
	offSession  = 32
	offPayload  = 48

	HeaderSize          = offPayload
	SessionSize         = 16
	MaxFrameSize        = 1400
	MaxPayloadSize      = MaxFrameSize - HeaderSize - MACSize
	MaxRelayedFrameSize = MaxPayloadSize - IDSize
	MaxExchangePayload  = MaxRelayedFrameSize - HeaderSize - MACSize
)

type SessionID [SessionSize]byte

var (
	ErrShort       = errors.New("wire: too short")
	ErrMagic       = errors.New("wire: bad magic")
	ErrVersion     = errors.New("wire: unsupported version")
	ErrTooLarge    = errors.New("wire: payload exceeds maximum")
	ErrMalformed   = errors.New("wire: malformed payload")
	ErrUnknownType = errors.New("wire: unknown message type")
)

type Body interface {
	Type() Type
	appendPayload(dst []byte) ([]byte, error)
}

type Reflection interface {
	Body
	Reflected() netip.AddrPort
}

type Frame struct {
	Type     Type
	SenderID KeyID
	Epoch    uint64
	Counter  uint64
	Session  SessionID
	Payload  []byte
	raw      []byte
}

func Looks(b []byte) bool {
	return len(b) >= HeaderSize+MACSize &&
		b[0] == Magic[0] && b[1] == Magic[1] && b[2] == Magic[2] && b[3] == Magic[3]
}

func Parse(b []byte) (*Frame, error) {
	if len(b) < HeaderSize+MACSize {
		return nil, ErrShort
	}
	if len(b) > MaxFrameSize {
		return nil, ErrTooLarge
	}
	if b[0] != Magic[0] || b[1] != Magic[1] || b[2] != Magic[2] || b[3] != Magic[3] {
		return nil, ErrMagic
	}
	if b[offVersion] != Version {
		return nil, ErrVersion
	}
	if b[offReserved] != 0 || b[offReserved+1] != 0 {
		return nil, ErrMalformed
	}
	f := &Frame{
		Type:    Type(b[offType]),
		Epoch:   binary.BigEndian.Uint64(b[offEpoch:]),
		Counter: binary.BigEndian.Uint64(b[offCounter:]),
		Payload: b[offPayload : len(b)-MACSize],
		raw:     b,
	}
	copy(f.SenderID[:], b[offSenderID:offSenderID+IDSize])
	copy(f.Session[:], b[offSession:offSession+SessionSize])
	return f, nil
}

func (f *Frame) Verify(key *[32]byte) bool {
	if len(f.raw) < HeaderSize+MACSize {
		return false
	}
	n := len(f.raw) - MACSize
	return VerifyMAC(key, f.raw[:n], f.raw[n:])
}

func (f *Frame) Authentic(keys *Keys, r *Replay) bool {
	return f.Verify(&keys.Recv) && r.Accept(f.Epoch, f.Counter)
}

type Sealer struct {
	id    KeyID
	epoch uint64
}

var lastSealerEpoch atomic.Uint64

func NewSealer(pub PublicKey) *Sealer {
	now := uint64(time.Now().UnixNano())
	for {
		prev := lastSealerEpoch.Load()
		next := max(now, prev+1)
		if lastSealerEpoch.CompareAndSwap(prev, next) {
			return &Sealer{id: pub.ID(), epoch: next}
		}
	}
}

func (s *Sealer) Seal(dst []byte, key *[32]byte, sid SessionID, counter uint64, body Body) ([]byte, error) {
	if cap(dst) < HeaderSize {
		dst = make([]byte, 0, MaxFrameSize)
	}
	b := dst[:HeaderSize]

	copy(b[offMagic:], Magic[:])
	b[offVersion] = Version
	b[offType] = byte(body.Type())
	clear(b[offReserved:offSenderID])
	copy(b[offSenderID:], s.id[:])
	binary.BigEndian.PutUint64(b[offEpoch:], s.epoch)
	binary.BigEndian.PutUint64(b[offCounter:], counter)
	copy(b[offSession:], sid[:])

	var err error
	b, err = body.appendPayload(b)
	if err != nil {
		return nil, err
	}
	if len(b)-HeaderSize > MaxPayloadSize {
		return nil, ErrTooLarge
	}
	tag := MAC(key, b)
	return append(b, tag[:]...), nil
}
