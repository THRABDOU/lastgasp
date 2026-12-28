// Package watch reads the host's network state without changing it:
// interfaces, addresses, default route, gateway neighbor entry and resolvers.
//
// Phase 1 only takes snapshots on demand. Phase 2 keeps the same types but
// turns the reads into netlink change events on a long-running loop.
package watch

import (
	"context"
	"net/netip"
	"time"
)

// Neighbor entry states, normalised across platforms from the kernel's NUD
// (neighbour unreachability detection) states.
const (
	NeighReachable  = "reachable"
	NeighStale      = "stale"
	NeighDelay      = "delay"
	NeighProbe      = "probe"
	NeighFailed     = "failed"
	NeighIncomplete = "incomplete"
	NeighPermanent  = "permanent"
	NeighNoARP      = "noarp"
	NeighUnknown    = "unknown"
)

// Iface is one network interface as the kernel sees it.
type Iface struct {
	// CaptureID is an OS device identity. Keep it out of serialized snapshots.
	CaptureID string   `json:"-"`
	Name      string   `json:"name"`
	Index     int      `json:"index"`
	Up        bool     `json:"up"`      // administratively up
	Carrier   bool     `json:"carrier"` // link beat / operstate up
	MAC       string   `json:"mac,omitempty"`
	MTU       int      `json:"mtu,omitempty"`
	Wireless  bool     `json:"wireless,omitempty"`
	Loopback  bool     `json:"loopback,omitempty"`
	Addrs     []string `json:"addrs,omitempty"` // CIDR prefixes
}

// DefaultRoute is the IPv4 default route, if there is one.
type DefaultRoute struct {
	Iface      string `json:"iface,omitempty"`
	Gateway    string `json:"gateway,omitempty"`
	Metric     int    `json:"metric,omitempty"`
	HasGateway bool   `json:"has_gateway"`
}

// Snapshot is a point-in-time read of the host's network state.
type Snapshot struct {
	At           time.Time    `json:"at"`
	Hostname     string       `json:"hostname,omitempty"`
	Platform     string       `json:"platform"`
	Interfaces   []Iface      `json:"interfaces"`
	DefaultRoute DefaultRoute `json:"default_route"`
	GatewayMAC   string       `json:"gateway_mac,omitempty"`
	GatewayNeigh string       `json:"gateway_neigh,omitempty"`
	DNS          []string     `json:"dns,omitempty"`
	// Partial is true when this platform cannot supply everything doctor
	// needs (for example no route or neighbor information). Doctor reports
	// those layers as unknown instead of guessing.
	Partial bool     `json:"partial,omitempty"`
	Notes   []string `json:"notes,omitempty"`
}

// Snapshotter is the injectable source of snapshots (fake in tests).
type Snapshotter interface {
	Snapshot(ctx context.Context) (Snapshot, error)
}

// SnapshotterFunc adapts a function to Snapshotter.
type SnapshotterFunc func(ctx context.Context) (Snapshot, error)

// Snapshot calls f.
func (f SnapshotterFunc) Snapshot(ctx context.Context) (Snapshot, error) { return f(ctx) }

// Active picks the interface doctor should test. Preference order:
// explicit override, the default-route interface, then the first non-loopback
// interface that is up and has an address.
func (s Snapshot) Active(override string) *Iface {
	if override != "" {
		for i := range s.Interfaces {
			if s.Interfaces[i].Name == override {
				return &s.Interfaces[i]
			}
		}
		return nil
	}
	if s.DefaultRoute.Iface != "" {
		for i := range s.Interfaces {
			if s.Interfaces[i].Name == s.DefaultRoute.Iface {
				return &s.Interfaces[i]
			}
		}
	}
	for i := range s.Interfaces {
		ifc := &s.Interfaces[i]
		if ifc.Loopback || !ifc.Up {
			continue
		}
		if len(ifc.Addrs) > 0 || ifc.Carrier {
			return ifc
		}
	}
	// Last resort: name a non-loopback interface that still has an address even
	// though it is down. When the cable is unplugged or Wi-Fi is disabled, the
	// default route disappears and the interface is down, but "lgc0 is down" is
	// a far more useful verdict than "no usable network interface".
	for i := range s.Interfaces {
		ifc := &s.Interfaces[i]
		if ifc.Loopback {
			continue
		}
		if len(ifc.Addrs) > 0 {
			return ifc
		}
	}
	return nil
}

// Gateway returns the default gateway address, or the zero value.
func (s Snapshot) Gateway() netip.Addr {
	addr, err := netip.ParseAddr(s.DefaultRoute.Gateway)
	if err != nil || addr.IsUnspecified() {
		return netip.Addr{}
	}
	return addr.Unmap()
}

// ClassifyAddrs splits an interface's prefixes into usable unicast addresses
// and link-local addresses (169.254.0.0/16, fe80::/10). A host with only
// link-local addresses has a self-assigned address, which means DHCP failed.
func ClassifyAddrs(ifc Iface) (usable, linkLocal []string) {
	for _, cidr := range ifc.Addrs {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			// Tolerate bare addresses in fixtures.
			addr, aerr := netip.ParseAddr(cidr)
			if aerr != nil {
				continue
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		addr := prefix.Addr().Unmap()
		switch {
		case addr.IsLinkLocalUnicast():
			linkLocal = append(linkLocal, cidr)
		case addr.IsGlobalUnicast():
			usable = append(usable, cidr)
		}
	}
	return usable, linkLocal
}

// Snapshot takes a fresh snapshot using the best provider for this platform.
func SnapshotNow(ctx context.Context) (Snapshot, error) {
	s, err := platformSnapshot(ctx)
	if err != nil {
		return s, err
	}
	if s.At.IsZero() {
		s.At = time.Now()
	}
	return s, nil
}
