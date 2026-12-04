//go:build linux

package transport

import "encoding/binary"

func putSockaddrHeader(b []byte, family uint8, _ uint8) {
	binary.NativeEndian.PutUint16(b[0:2], uint16(family))
}

func sockaddrFamily(b []byte) uint8 {
	return uint8(binary.NativeEndian.Uint16(b[0:2]))
}
