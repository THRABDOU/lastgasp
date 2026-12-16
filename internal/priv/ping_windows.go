//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd

package priv

import "golang.org/x/net/icmp"

// NewPinger returns an ICMP pinger when the process can open a raw ICMP
// socket (normally only an elevated process can), otherwise nil. Doctor skips
// ICMP when the pinger is nil and still reaches a verdict from TCP and DNS.
func NewPinger() Pinger {
	conn, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return nil
	}
	return &icmpPinger{conn: conn}
}
