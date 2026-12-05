//go:build unix

package transport

import (
	"errors"
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

const reusePortSupported = true

func applySockOpts(c syscall.RawConn, cfg sockConfig) (Result, error) {
	var res Result
	var opErr error

	err := c.Control(func(fd uintptr) {
		f := int(fd)
		if cfg.iface != "" {
			if err := bindToDevice(f, cfg.iface, cfg.family); err != nil {
				opErr = err
				return
			}
		}
		if cfg.reuseAddr {
			if err := unix.SetsockoptInt(f, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
				opErr = fmt.Errorf("set SO_REUSEADDR: %w", err)
				return
			}
		}
		if cfg.reusePort {
			if err := unix.SetsockoptInt(f, unix.SOL_SOCKET, unix.SO_REUSEPORT, 1); err != nil {
				opErr = fmt.Errorf("set SO_REUSEPORT: %w", err)
				return
			}
		}
		if cfg.rcvBuf > 0 {
			if err := unix.SetsockoptInt(f, unix.SOL_SOCKET, unix.SO_RCVBUF, cfg.rcvBuf); err != nil {
				opErr = fmt.Errorf("set SO_RCVBUF: %w", err)
				return
			}
		}
		if cfg.sndBuf > 0 {
			if err := unix.SetsockoptInt(f, unix.SOL_SOCKET, unix.SO_SNDBUF, cfg.sndBuf); err != nil {
				opErr = fmt.Errorf("set SO_SNDBUF: %w", err)
				return
			}
		}
		if got, err := unix.GetsockoptInt(f, unix.SOL_SOCKET, unix.SO_RCVBUF); err == nil {
			res.RcvBuf = effectiveRcvBuf(got)
		}
		if cfg.udp && cfg.dontFragment {
			setDontFragment(f)
		}
		if cfg.udp && cfg.packetInfo {
			enablePacketInfo(f)
		}
		if cfg.udp {
			res.GSO = enableGSO(f)
		}
	})
	if err != nil {
		return res, err
	}
	return res, opErr
}

func tooLarge(err error) bool     { return errors.Is(err, syscall.EMSGSIZE) }
func transientRecvErr(error) bool { return false }
