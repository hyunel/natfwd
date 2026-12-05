package wire

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

const (
	KeySize  = 32
	IDSize   = 8
	MACSize  = 16
	hkdfSalt = "NATFwd-v4-static-static"

	PurposePeer   = "peer"
	PurposeHubUDP = "hub"
	PurposeHubTCP = "hub-tcp"
)

var (
	ErrBadKeyLength = errors.New("wire: key must be 32 bytes")
	ErrBadEncoding  = errors.New("wire: key is not valid base64")
)

type PublicKey [KeySize]byte
type KeyID [IDSize]byte

func (k KeyID) String() string { return hex.EncodeToString(k[:]) }
func (k KeyID) Short() string  { return hex.EncodeToString(k[:4]) }

type PrivateKey struct {
	priv *ecdh.PrivateKey
	pub  PublicKey
}

type Keys struct {
	Send     [32]byte
	Recv     [32]byte
	ObfsSend [16]byte
	ObfsRecv [16]byte
}

func GenerateKey() (*PrivateKey, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("wire: generate key: %w", err)
	}
	return newPrivateKey(priv), nil
}

func newPrivateKey(priv *ecdh.PrivateKey) *PrivateKey {
	k := &PrivateKey{priv: priv}
	copy(k.pub[:], priv.PublicKey().Bytes())
	return k
}

func ParsePrivateKey(s string) (*PrivateKey, error) {
	raw, err := decodeKey(s)
	if err != nil {
		return nil, err
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("wire: invalid private key: %w", err)
	}
	return newPrivateKey(priv), nil
}

// LoadPrivateKey parses an inline base64 key or reads a key file path.
func LoadPrivateKey(inline, path string) (*PrivateKey, error) {
	switch {
	case inline != "":
		k, err := ParsePrivateKey(inline)
		if err != nil {
			return nil, fmt.Errorf("key: %w", err)
		}
		return k, nil
	case path != "":
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("key_file: %w", err)
		}
		k, err := ParsePrivateKey(string(b))
		if err != nil {
			return nil, fmt.Errorf("key_file %s: %w", path, err)
		}
		return k, nil
	default:
		return nil, errors.New("one of key_file or key is required")
	}
}

func ParsePublicKey(s string) (PublicKey, error) {
	var pub PublicKey
	raw, err := decodeKey(s)
	if err != nil {
		return pub, err
	}
	if _, err := ecdh.X25519().NewPublicKey(raw); err != nil {
		return pub, fmt.Errorf("wire: invalid public key: %w", err)
	}
	copy(pub[:], raw)
	return pub, nil
}

func decodeKey(s string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, ErrBadEncoding
	}
	if len(raw) != KeySize {
		return nil, ErrBadKeyLength
	}
	return raw, nil
}

func (k *PrivateKey) Public() PublicKey { return k.pub }
func (k *PrivateKey) String() string    { return "<redacted>" }
func (k *PrivateKey) Encode() string    { return base64.StdEncoding.EncodeToString(k.priv.Bytes()) }

func (p PublicKey) String() string { return base64.StdEncoding.EncodeToString(p[:]) }
func (p PublicKey) Short() string  { return p.String()[:8] }

func (p PublicKey) ID() KeyID {
	sum := sha256.Sum256(p[:])
	var id KeyID
	copy(id[:], sum[:IDSize])
	return id
}

func Derive(self *PrivateKey, remote PublicKey, purpose string) (*Keys, error) {
	remoteECDH, err := ecdh.X25519().NewPublicKey(remote[:])
	if err != nil {
		return nil, fmt.Errorf("wire: remote key: %w", err)
	}
	shared, err := self.priv.ECDH(remoteECDH)
	if err != nil {
		return nil, fmt.Errorf("wire: ecdh: %w", err)
	}

	local := self.Public()
	send, err := directional(shared, purpose, local, remote, 48)
	if err != nil {
		return nil, err
	}
	recv, err := directional(shared, purpose, remote, local, 48)
	if err != nil {
		return nil, err
	}
	keys := &Keys{}
	copy(keys.Send[:], send[:32])
	copy(keys.ObfsSend[:], send[32:48])
	copy(keys.Recv[:], recv[:32])
	copy(keys.ObfsRecv[:], recv[32:48])
	return keys, nil
}

func directional(shared []byte, purpose string, from, to PublicKey, length int) ([]byte, error) {
	info := make([]byte, 0, len(purpose)+1+2*KeySize)
	info = append(info, purpose...)
	info = append(info, '|')
	info = append(info, from[:]...)
	info = append(info, to[:]...)
	key, err := hkdf.Key(sha256.New, shared, []byte(hkdfSalt), string(info), length)
	if err != nil {
		return nil, fmt.Errorf("wire: hkdf: %w", err)
	}
	return key, nil
}

func MAC(key *[32]byte, b []byte) [MACSize]byte {
	h := hmac.New(sha256.New, key[:])
	h.Write(b)
	var tag [MACSize]byte
	copy(tag[:], h.Sum(nil))
	return tag
}

func VerifyMAC(key *[32]byte, b []byte, tag []byte) bool {
	want := MAC(key, b)
	return hmac.Equal(want[:], tag)
}

// xorPacketMask masks or unmasks data in-place with a zero-allocation 64-bit bijective
// stream mixer seeded by a 128-bit key and per-packet 32-bit nonce (lightweight obfuscation, not encryption).
func xorPacketMask(key *[16]byte, nonce uint32, data []byte) {
	k0 := binary.LittleEndian.Uint64(key[0:8])
	k1 := binary.LittleEndian.Uint64(key[8:16])
	state := k0 ^ (uint64(nonce)*0x9e3779b97f4a7c15 + k1)

	off := 0
	for ; off+8 <= len(data); off += 8 {
		state += 0x9e3779b97f4a7c15
		ks := mix64(state) ^ k1
		d := data[off : off+8 : off+8]
		binary.LittleEndian.PutUint64(d, binary.LittleEndian.Uint64(d)^ks)
	}
	if off < len(data) {
		state += 0x9e3779b97f4a7c15
		ks := mix64(state) ^ k1
		for i := off; i < len(data); i++ {
			data[i] ^= byte(ks)
			ks >>= 8
		}
	}
}

func mix64(z uint64) uint64 {
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

// streamMasker is a stateful, zero-allocation byte-stream obfuscation masker for TCP HTTP/TLS streams.
type streamMasker struct {
	state  uint64
	k1     uint64
	buf    [8]byte
	rem    uint8
	active bool
}

func newStreamMasker(label string, seed []byte, key PublicKey) streamMasker {
	h := sha256.New()
	h.Write([]byte(label))
	h.Write(key[:])
	h.Write(seed)
	sum := h.Sum(nil)
	k0 := binary.LittleEndian.Uint64(sum[0:8])
	k1 := binary.LittleEndian.Uint64(sum[8:16])
	iv := binary.LittleEndian.Uint64(sum[16:24])
	return streamMasker{
		state:  k0 ^ iv,
		k1:     k1,
		active: true,
	}
}

func (m *streamMasker) nextWord() uint64 {
	m.state += 0x9e3779b97f4a7c15
	return mix64(m.state) ^ m.k1
}

func (m *streamMasker) XORKeyStream(dst, src []byte) {
	for m.rem > 0 && len(src) > 0 {
		idx := 8 - m.rem
		dst[0] = src[0] ^ m.buf[idx]
		dst = dst[1:]
		src = src[1:]
		m.rem--
	}
	for len(src) >= 8 {
		ks := m.nextWord()
		binary.LittleEndian.PutUint64(dst[:8], binary.LittleEndian.Uint64(src[:8])^ks)
		dst = dst[8:]
		src = src[8:]
	}
	if len(src) > 0 {
		binary.LittleEndian.PutUint64(m.buf[:], m.nextWord())
		for i := range src {
			dst[i] = src[i] ^ m.buf[i]
		}
		m.rem = uint8(8 - len(src))
	}
}
