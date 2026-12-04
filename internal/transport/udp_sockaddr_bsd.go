//go:build unix && !linux

package transport

func putSockaddrHeader(b []byte, family, length uint8) {
	b[0] = length
	b[1] = family
}

func sockaddrFamily(b []byte) uint8 { return b[1] }
