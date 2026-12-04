package wire

import (
	"crypto/rand"
	"encoding/binary"
)

const (
	stunHeaderSize       = 20
	stunTransactionSize  = 12
	stunMagicCookie      = 0x2112A442
	stunBindingRequest   = 0x0001
	stunBindingSuccess   = 0x0101
	stunAttrPayload      = 0x802b // Comprehension-optional vendor attribute.
	stunAttrPadding      = 0x0026 // RFC 5780 PADDING attribute.
	stunAttrHeader       = 4
	stunTransactionStart = 8
	stunMaxRandPadWords  = 6 // 0..24 bytes variable padding.
)

func newSTUNRequest() Handshake {
	var txID [stunTransactionSize]byte
	_, _ = rand.Read(txID[:])
	return Handshake{
		mode:          ObfsSTUN,
		kind:          handshakeRequest,
		transactionID: txID,
	}
}

func stunMask(dst, src []byte, txID [stunTransactionSize]byte) {
	var key [16]byte
	copy(key[0:12], txID[:])
	copy(key[12:16], "NFst")
	copy(dst, src)
	xorPacketMask(&key, binary.BigEndian.Uint32(txID[0:4]), dst)
}

func stunWrap(dst, payload []byte, kind handshakeKind, txID [stunTransactionSize]byte) []byte {
	if len(payload) > 65000 {
		return payload
	}
	pad := (4 - len(payload)%4) % 4
	var r [1]byte
	_, _ = rand.Read(r[:])
	extraPad := int(r[0]%(stunMaxRandPadWords+1)) * 4

	attrTotal := stunAttrHeader + len(payload) + pad
	if extraPad > 0 {
		attrTotal += stunAttrHeader + extraPad
	}
	total := stunHeaderSize + attrTotal
	if cap(dst) < total {
		dst = make([]byte, total)
	}
	dst = dst[:total]

	msgType := uint16(stunBindingRequest)
	if kind == handshakeResponse {
		msgType = stunBindingSuccess
	}
	binary.BigEndian.PutUint16(dst[0:2], msgType)
	binary.BigEndian.PutUint16(dst[2:4], uint16(attrTotal))
	binary.BigEndian.PutUint32(dst[4:8], stunMagicCookie)
	copy(dst[stunTransactionStart:stunHeaderSize], txID[:])

	pos := stunHeaderSize
	binary.BigEndian.PutUint16(dst[pos:pos+2], stunAttrPayload)
	binary.BigEndian.PutUint16(dst[pos+2:pos+4], uint16(len(payload)))
	pos += stunAttrHeader
	stunMask(dst[pos:pos+len(payload)], payload, txID)
	pos += len(payload)
	if pad > 0 {
		_, _ = rand.Read(dst[pos : pos+pad])
		pos += pad
	}
	if extraPad > 0 {
		binary.BigEndian.PutUint16(dst[pos:pos+2], stunAttrPadding)
		binary.BigEndian.PutUint16(dst[pos+2:pos+4], uint16(extraPad))
		pos += stunAttrHeader
		_, _ = rand.Read(dst[pos : pos+extraPad])
	}
	return dst
}

func stunLooks(b []byte) bool {
	if len(b) < stunHeaderSize+stunAttrHeader {
		return false
	}
	if binary.BigEndian.Uint32(b[4:8]) != stunMagicCookie {
		return false
	}
	msgType := binary.BigEndian.Uint16(b[0:2])
	return msgType == stunBindingRequest || msgType == stunBindingSuccess
}

func stunUnwrap(b []byte) ([]byte, handshakeKind, [stunTransactionSize]byte, bool) {
	var txID [stunTransactionSize]byte
	if !stunLooks(b) {
		return nil, handshakeNone, txID, false
	}
	msgLen := int(binary.BigEndian.Uint16(b[2:4]))
	if stunHeaderSize+msgLen != len(b) || msgLen%4 != 0 {
		return nil, handshakeNone, txID, false
	}
	pos := stunHeaderSize
	if pos+stunAttrHeader > len(b) || binary.BigEndian.Uint16(b[pos:pos+2]) != stunAttrPayload {
		return nil, handshakeNone, txID, false
	}
	valLen := int(binary.BigEndian.Uint16(b[pos+2 : pos+4]))
	pad := (4 - valLen%4) % 4
	pos += stunAttrHeader
	if pos+valLen+pad > len(b) {
		return nil, handshakeNone, txID, false
	}
	masked := b[pos : pos+valLen]
	pos += valLen + pad

	if pos < len(b) {
		if pos+stunAttrHeader > len(b) || binary.BigEndian.Uint16(b[pos:pos+2]) != stunAttrPadding {
			return nil, handshakeNone, txID, false
		}
		padLen := int(binary.BigEndian.Uint16(b[pos+2 : pos+4]))
		padAlign := (4 - padLen%4) % 4
		if pos+stunAttrHeader+padLen+padAlign != len(b) {
			return nil, handshakeNone, txID, false
		}
	}

	copy(txID[:], b[stunTransactionStart:stunHeaderSize])
	kind := handshakeRequest
	if binary.BigEndian.Uint16(b[0:2]) == stunBindingSuccess {
		kind = handshakeResponse
	}
	out := make([]byte, valLen)
	stunMask(out, masked, txID)
	return out, kind, txID, true
}
