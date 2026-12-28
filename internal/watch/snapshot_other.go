//go:build !linux && !windows

package watch

import (
	"context"
	"net"
	"os"
	"runtime"
	"time"
)

// platformSnapshot is the portable fallback. It can list interfaces and
// addresses but cannot read the default route, gateway neighbour entry or
// resolvers, so the snapshot is marked Partial and doctor says "unknown"
// instead of guessing.
func platformSnapshot(context.Context) (Snapshot, error) {
	host, _ := os.Hostname()
	s := Snapshot{
		At:       time.Now(),
		Hostname: host,
		Platform: runtime.GOOS + "/" + runtime.GOARCH,
		Partial:  true,
		Notes: []string{
			"v0.1 reads the default route, gateway and resolvers on Linux only; " +
				"this platform reports link and address state only",
		},
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return s, err
	}
	for _, ni := range ifaces {
		ifc := Iface{
			Name:     ni.Name,
			Index:    ni.Index,
			Up:       ni.Flags&net.FlagUp != 0,
			Carrier:  ni.Flags&net.FlagRunning != 0,
			MTU:      ni.MTU,
			Loopback: ni.Flags&net.FlagLoopback != 0,
		}
		if len(ni.HardwareAddr) > 0 {
			ifc.MAC = ni.HardwareAddr.String()
		}
		addrs, _ := ni.Addrs()
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok {
				ifc.Addrs = append(ifc.Addrs, ipnet.String())
			}
		}
		s.Interfaces = append(s.Interfaces, ifc)
	}
	return s, nil
}
