//go:build unix && !linux && !darwin

package transport

import "fmt"

func bindToDevice(_ int, iface string, _ int) error {
	return fmt.Errorf("interface binding (%q) is not supported on this platform", iface)
}
