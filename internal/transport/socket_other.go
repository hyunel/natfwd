//go:build !unix && !windows

package transport

import (
	"errors"
	"net/netip"
	"syscall"
)

const (
	reusePortSupported     = false
	packetInfoControlSpace = 0
)

func applySockOpts(syscall.RawConn, sockConfig) (Result, error) { return Result{}, nil }
func packetInfo([]byte) netip.Addr                         { return netip.Addr{} }
func putPacketInfo([]byte, netip.Addr, bool) []byte        { return nil }
func tooLarge(err error) bool                                    { return errors.Is(err, syscall.EMSGSIZE) }
func transientRecvErr(error) bool                                { return false }
