//go:build linux

package watch

import (
	"bufio"
	"context"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
)

// platformSnapshot reads interfaces, addresses, the IPv4 default route, the
// gateway's neighbour entry and /etc/resolv.conf through netlink and the
// kernel's sysfs view. Read-only: nothing here changes host state.
func platformSnapshot(context.Context) (Snapshot, error) {
	host, _ := os.Hostname()
	s := Snapshot{
		At:       time.Now(),
		Hostname: host,
		Platform: runtime.GOOS + "/" + runtime.GOARCH,
		DNS:      readResolvConf(resolvConfPath()),
	}

	links, err := netlink.LinkList()
	if err != nil {
		return s, err
	}
	indexToName := make(map[int]string, len(links))
	for _, link := range links {
		attrs := link.Attrs()
		indexToName[attrs.Index] = attrs.Name
		ifc := Iface{
			Name:     attrs.Name,
			Index:    attrs.Index,
			Up:       attrs.Flags&net.FlagUp != 0,
			Carrier:  carrierUp(attrs),
			MTU:      attrs.MTU,
			Loopback: attrs.Flags&net.FlagLoopback != 0,
			Wireless: isWireless(attrs.Name),
		}
		if len(attrs.HardwareAddr) > 0 {
			ifc.MAC = attrs.HardwareAddr.String()
		}
		if addrs, aerr := netlink.AddrList(link, netlink.FAMILY_ALL); aerr == nil {
			for _, a := range addrs {
				if a.IPNet != nil {
					ifc.Addrs = append(ifc.Addrs, a.IPNet.String())
				}
			}
		}
		s.Interfaces = append(s.Interfaces, ifc)
	}

	if gwRoute, ok := defaultRoute(); ok {
		s.DefaultRoute = DefaultRoute{
			Iface:      indexToName[gwRoute.LinkIndex],
			Gateway:    gwRoute.Gw.String(),
			Metric:     gwRoute.Priority,
			HasGateway: gwRoute.Gw != nil && !gwRoute.Gw.IsUnspecified(),
		}
		if s.DefaultRoute.HasGateway {
			mac, state := gatewayNeighbour(gwRoute.LinkIndex, gwRoute.Gw)
			s.GatewayMAC = mac
			s.GatewayNeigh = state
		}
	}
	return s, nil
}

// carrierUp decides whether the link has a live carrier. OperState up is the
// normal answer; some drivers leave it unknown, in which case the running flag
// is the best remaining signal.
func carrierUp(attrs *netlink.LinkAttrs) bool {
	switch attrs.OperState {
	case netlink.OperUp:
		return true
	case netlink.OperUnknown:
		return attrs.Flags&net.FlagRunning != 0
	default:
		return false
	}
}

// defaultRoute picks the IPv4 default route with the lowest metric.
func defaultRoute() (netlink.Route, bool) {
	routes, err := netlink.RouteList(nil, netlink.FAMILY_V4)
	if err != nil {
		return netlink.Route{}, false
	}
	var best netlink.Route
	found := false
	for _, r := range routes {
		if r.Gw == nil || r.Gw.IsUnspecified() {
			continue
		}
		if r.Dst != nil {
			ones, bits := r.Dst.Mask.Size()
			if ones != 0 || bits == 0 {
				continue
			}
		}
		if !found || r.Priority < best.Priority {
			best, found = r, true
		}
	}
	return best, found
}

// gatewayNeighbour looks up the gateway in the IPv4 neighbour table and
// returns its MAC and a normalised reachability state.
func gatewayNeighbour(linkIndex int, gw net.IP) (mac, state string) {
	state = NeighUnknown
	neighs, err := netlink.NeighList(linkIndex, netlink.FAMILY_V4)
	if err != nil {
		return "", state
	}
	for _, n := range neighs {
		if !n.IP.Equal(gw) {
			continue
		}
		if len(n.HardwareAddr) > 0 {
			mac = n.HardwareAddr.String()
		}
		return mac, neighState(n.State)
	}
	return "", state
}

func neighState(s int) string {
	switch s {
	case netlink.NUD_REACHABLE:
		return NeighReachable
	case netlink.NUD_STALE:
		return NeighStale
	case netlink.NUD_DELAY:
		return NeighDelay
	case netlink.NUD_PROBE:
		return NeighProbe
	case netlink.NUD_FAILED:
		return NeighFailed
	case netlink.NUD_INCOMPLETE:
		return NeighIncomplete
	case netlink.NUD_PERMANENT:
		return NeighPermanent
	case netlink.NUD_NOARP:
		return NeighNoARP
	default:
		return NeighUnknown
	}
}

// isWireless uses sysfs: a wireless interface has a wireless/ or phy80211/
// directory, which beats guessing from interface names.
func isWireless(name string) bool {
	for _, sub := range []string{"wireless", "phy80211"} {
		if _, err := os.Stat("/sys/class/net/" + name + "/" + sub); err == nil {
			return true
		}
	}
	return false
}

// resolvConfPath returns the file resolvers are read from. The
// LASTGASP_RESOLV_CONF environment override exists for the network-namespace
// lab (where /etc/resolv.conf is shared with the host) and for unusual setups
// that keep resolvers in a different file.
func resolvConfPath() string {
	if p := os.Getenv("LASTGASP_RESOLV_CONF"); p != "" {
		return p
	}
	return "/etc/resolv.conf"
}

// readResolvConf extracts nameserver entries from a resolv.conf file.
// Unreadable files simply yield no resolvers.
func readResolvConf(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	seen := map[string]bool{}
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		addr, err := netip.ParseAddr(fields[1])
		if err != nil {
			continue
		}
		a := addr.Unmap().String()
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}
