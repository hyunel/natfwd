//go:build darwin

package transport

import (
	"fmt"

	"golang.org/x/sys/unix"
)

func bindToDevice(fd int, iface string, family int) error {
	ifi, err := lookupInterface(iface)
	if err != nil {
		return err
	}
	switch family {
	case 4:
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_BOUND_IF, ifi.Index); err != nil {
			return fmt.Errorf("set IP_BOUND_IF %q: %w", ifi.Name, err)
		}
	case 6:
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, ifi.Index); err != nil {
			return fmt.Errorf("set IPV6_BOUND_IF %q: %w", ifi.Name, err)
		}
	default:
		err6 := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, ifi.Index)
		err4 := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_BOUND_IF, ifi.Index)
		if err6 != nil && err4 != nil {
			return fmt.Errorf("set BOUND_IF %q: %w", ifi.Name, err6)
		}
	}
	return nil
}
