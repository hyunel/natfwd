package wire

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"strings"
)

const (
	tlsRecordChangeCipherSpec byte = 0x14
	tlsRecordHandshake        byte = 0x16
	tlsRecordApplicationData  byte = 0x17

	tlsHandshakeClientHello byte = 0x01
	tlsHandshakeServerHello byte = 0x02

	tlsRecordHeaderSize = 5
	tlsMaxRecordPayload = 16384
)

func (c *streamConn) tlsClientHandshake() error {
	sni := stripPort(c.dialHost)
	var clientRandom [32]byte
	_, _ = rand.Read(clientRandom[:])
	ch := buildTLSClientHello(sni, clientRandom)
	if err := c.writePrelude(ch); err != nil {
		return err
	}

	hsType, peerRandom, peerSNI, err := readTLSHandshakeRecord(c.reader)
	if err != nil {
		return err
	}
	txRandom := clientRandom
	rxRandom := peerRandom
	txKey, rxKey := c.remotePub, c.remotePub

	if hsType == tlsHandshakeClientHello {
		// Simultaneous TCP open: both sides sent ClientHello.
		if c.configuredHost != "" && !strings.EqualFold(peerSNI, stripPort(c.configuredHost)) {
			return errTLSHandshake
		}
		var serverRandom [32]byte
		_, _ = rand.Read(serverRandom[:])
		sh := buildTLSServerHelloAndFlight(serverRandom)
		if err := c.writePrelude(sh); err != nil {
			return err
		}
		txRandom = serverRandom
		txKey = c.localPub
		hsType, rxRandom, _, err = readTLSHandshakeRecord(c.reader)
		if err != nil {
			return err
		}
		if hsType != tlsHandshakeServerHello {
			return errTLSHandshake
		}
		if err := consumeTLSServerFlight(c.reader); err != nil {
			return err
		}
	} else if hsType == tlsHandshakeServerHello {
		if err := consumeTLSServerFlight(c.reader); err != nil {
			return err
		}
	} else {
		return errTLSHandshake
	}

	c.txStream = newStreamMasker("natfwd-tls-v4", txRandom[:], txKey)
	c.rxStream = newStreamMasker("natfwd-tls-v4", rxRandom[:], rxKey)
	c.tlsRecords = true
	c.meta.Store(&streamMeta{mode: ObfsTLS, host: c.dialHost})
	return nil
}

func (c *streamConn) tlsServerHandshake() error {
	hsType, clientRandom, peerSNI, err := readTLSHandshakeRecord(c.reader)
	if err != nil {
		return err
	}
	if hsType != tlsHandshakeClientHello {
		return errTLSHandshake
	}
	var serverRandom [32]byte
	_, _ = rand.Read(serverRandom[:])
	sh := buildTLSServerHelloAndFlight(serverRandom)
	if err := c.writePrelude(sh); err != nil {
		return err
	}
	c.txStream = newStreamMasker("natfwd-tls-v4", serverRandom[:], c.localPub)
	c.rxStream = newStreamMasker("natfwd-tls-v4", clientRandom[:], c.localPub)
	c.tlsRecords = true
	c.meta.Store(&streamMeta{mode: ObfsTLS, host: strings.ToLower(peerSNI)})
	return nil
}

func (c *streamConn) readTLSRecord(p []byte) (int, error) {
	for c.rxRem == 0 {
		var hdr [tlsRecordHeaderSize]byte
		if err := c.readFullRaw(hdr[:]); err != nil {
			return 0, err
		}
		recType := hdr[0]
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if hdr[1] != 0x03 || recLen == 0 || recLen > tlsMaxRecordPayload+256 {
			return 0, errTLSHandshake
		}
		if recType == tlsRecordChangeCipherSpec {
			var skip [16]byte
			if recLen > len(skip) {
				return 0, errTLSHandshake
			}
			if err := c.readFullRaw(skip[:recLen]); err != nil {
				return 0, err
			}
			continue
		}
		if recType != tlsRecordApplicationData {
			return 0, errTLSHandshake
		}
		c.rxRem = recLen
	}
	want := min(len(p), c.rxRem)
	n, err := c.readRaw(p[:want])
	if n > 0 {
		c.rxRem -= n
		c.rxStream.XORKeyStream(p[:n], p[:n])
	}
	return n, err
}

func (c *streamConn) writeTLSRecords(p []byte) (int, error) {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	total := len(p)
	c.txBuf = c.txBuf[:0]
	for len(p) > 0 {
		chunk := min(len(p), tlsMaxRecordPayload)
		off := len(c.txBuf)
		c.txBuf = append(c.txBuf, tlsRecordApplicationData, 0x03, 0x03, byte(chunk>>8), byte(chunk))
		c.txBuf = append(c.txBuf, p[:chunk]...)
		c.txStream.XORKeyStream(c.txBuf[off+tlsRecordHeaderSize:], p[:chunk])
		p = p[chunk:]
	}
	if err := writeAll(c.Conn, c.txBuf); err != nil {
		return 0, err
	}
	return total, nil
}

func buildTLSClientHello(sni string, random [32]byte) []byte {
	var sessID, keyShare [32]byte
	_, _ = rand.Read(sessID[:])
	_, _ = rand.Read(keyShare[:])

	var exts []byte
	if sni != "" {
		sniBytes := []byte(sni)
		listLen := 3 + len(sniBytes)
		exts = binary.BigEndian.AppendUint16(exts, 0x0000)
		exts = binary.BigEndian.AppendUint16(exts, uint16(2+listLen))
		exts = binary.BigEndian.AppendUint16(exts, uint16(listLen))
		exts = append(exts, 0x00)
		exts = binary.BigEndian.AppendUint16(exts, uint16(len(sniBytes)))
		exts = append(exts, sniBytes...)
	}
	exts = append(exts, 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04)
	exts = append(exts, 0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d)
	exts = append(exts, 0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20)
	exts = append(exts, keyShare[:]...)
	exts = append(exts, 0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02, 'h', '2', 0x08, 'h', 't', 't', 'p', '/', '1', '.', '1')

	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, random[:]...)
	body = append(body, 32)
	body = append(body, sessID[:]...)
	body = append(body, 0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03)
	body = append(body, 0x01, 0x00)
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	return wrapTLSHandshakeRecord(0x01, tlsHandshakeClientHello, body)
}

func buildTLSServerHelloAndFlight(random [32]byte) []byte {
	var sessID, keyShare [32]byte
	var flight [128]byte
	_, _ = rand.Read(sessID[:])
	_, _ = rand.Read(keyShare[:])
	_, _ = rand.Read(flight[:])
	flightLen := 64 + int(flight[0]&0x3F) // 64..127B encrypted server handshake flight (EE + Finished).

	var exts []byte
	exts = append(exts, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04)
	exts = append(exts, 0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20)
	exts = append(exts, keyShare[:]...)

	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, random[:]...)
	body = append(body, 32)
	body = append(body, sessID[:]...)
	body = append(body, 0x13, 0x01)
	body = append(body, 0x00)
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	out := wrapTLSHandshakeRecord(0x03, tlsHandshakeServerHello, body)
	out = append(out, tlsRecordChangeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01)
	out = append(out, tlsRecordApplicationData, 0x03, 0x03, byte(flightLen>>8), byte(flightLen))
	return append(out, flight[1:1+flightLen]...)
}

func wrapTLSHandshakeRecord(minor, hsType byte, body []byte) []byte {
	hsLen := len(body)
	recLen := 4 + hsLen
	out := make([]byte, 0, tlsRecordHeaderSize+recLen)
	out = append(out, tlsRecordHandshake, 0x03, minor, byte(recLen>>8), byte(recLen))
	out = append(out, hsType, byte(hsLen>>16), byte(hsLen>>8), byte(hsLen))
	return append(out, body...)
}

func readTLSHandshakeRecord(r io.Reader) (hsType byte, random [32]byte, sni string, err error) {
	var hdr [tlsRecordHeaderSize]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return 0, random, "", err
	}
	if hdr[0] != tlsRecordHandshake || hdr[1] != 0x03 {
		return 0, random, "", errTLSHandshake
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen < 4+34 || recLen > maxHTTPHeader {
		return 0, random, "", errTLSHandshake
	}
	buf := make([]byte, recLen)
	if _, err = io.ReadFull(r, buf); err != nil {
		return 0, random, "", err
	}
	hsType = buf[0]
	hsLen := int(buf[1])<<16 | int(buf[2])<<8 | int(buf[3])
	if 4+hsLen != recLen {
		return 0, random, "", errTLSHandshake
	}
	body := buf[4:]
	if len(body) < 35 {
		return 0, random, "", errTLSHandshake
	}
	copy(random[:], body[2:34])
	if hsType == tlsHandshakeClientHello {
		sni = parseClientHelloSNI(body)
	}
	return hsType, random, sni, nil
}

func parseClientHelloSNI(body []byte) string {
	pos := 34
	if pos >= len(body) {
		return ""
	}
	sessLen := int(body[pos])
	pos += 1 + sessLen
	if pos+2 > len(body) {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2 + csLen
	if pos >= len(body) {
		return ""
	}
	compLen := int(body[pos])
	pos += 1 + compLen
	if pos+2 > len(body) {
		return ""
	}
	extEnd := pos + 2 + int(binary.BigEndian.Uint16(body[pos:pos+2]))
	pos += 2
	if extEnd > len(body) {
		return ""
	}
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(body[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			return ""
		}
		if extType == 0x0000 && extLen >= 5 {
			ext := body[pos : pos+extLen]
			nameLen := int(binary.BigEndian.Uint16(ext[3:5]))
			if ext[2] == 0x00 && 5+nameLen <= len(ext) {
				return string(ext[5 : 5+nameLen])
			}
		}
		pos += extLen
	}
	return ""
}

func consumeTLSServerFlight(r io.Reader) error {
	var hdr [6 + tlsRecordHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != tlsRecordChangeCipherSpec || hdr[1] != 0x03 || hdr[3] != 0x00 || hdr[4] != 0x01 {
		return errTLSHandshake
	}
	if hdr[6] != tlsRecordApplicationData || hdr[7] != 0x03 {
		return errTLSHandshake
	}
	recLen := int(binary.BigEndian.Uint16(hdr[9:11]))
	if recLen == 0 || recLen > maxHTTPHeader {
		return errTLSHandshake
	}
	_, err := io.CopyN(io.Discard, r, int64(recLen))
	return err
}
