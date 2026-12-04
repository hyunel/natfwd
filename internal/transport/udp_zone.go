//go:build unix

package transport

import (
	"net"
	"strconv"
	"sync"
)

var zoneCache sync.Map // string -> uint32

func interfaceIndex(zone string) (uint32, error) {
	if v, ok := zoneCache.Load(zone); ok {
		return v.(uint32), nil
	}
	idx, err := lookupZone(zone)
	if err != nil {
		return 0, err
	}
	zoneCache.Store(zone, idx)
	return idx, nil
}

func lookupZone(zone string) (uint32, error) {
	if n, err := strconv.ParseUint(zone, 10, 32); err == nil {
		return uint32(n), nil
	}
	ifi, err := net.InterfaceByName(zone)
	if err != nil {
		return 0, err
	}
	return uint32(ifi.Index), nil
}
