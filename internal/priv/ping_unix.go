//go:build linux || darwin || freebsd || netbsd || openbsd

package priv

import "golang.org/x/net/icmp"

// NewPinger returns an ICMP pinger, preferring an unprivileged ping socket
// ("udp4", allowed on Linux when net.ipv4.ping_group_range covers the user)
// and falling back to a raw socket (needs CAP_NET_RAW / root). It returns nil
// when neither is available; doctor then simply skips ICMP and relies on TCP.
func NewPinger() Pinger {
	for _, network := range []string{"udp4", "ip4:icmp"} {
		if conn, err := icmp.ListenPacket(network, "0.0.0.0"); err == nil {
			return &icmpPinger{conn: conn}
		}
	}
	return nil
}
