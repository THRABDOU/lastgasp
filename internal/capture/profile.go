package capture

import (
	"fmt"
	"strings"
)

// Profile decides which packets are worth keeping.
type Profile int

const (
	// ProfileMinimal is the default: ARP, DHCP, DNS, ICMP and ICMPv6 in full;
	// TCP SYN/FIN/RST headers only; everything else dropped. It keeps the
	// packets that explain a network fault and leaves the rest of the traffic
	// alone.
	ProfileMinimal Profile = iota
	// ProfileFull keeps every packet in full. It is for experts who need to
	// see everything, and it is opt-in because it is a privacy and disk
	// decision, not a technical one.
	ProfileFull
)

// Profile names used on the command line and in the manifest.
const (
	ProfileNameMinimal = "minimal"
	ProfileNameFull    = "full"
)

// ParseProfile reads a profile name.
func ParseProfile(s string) (Profile, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", ProfileNameMinimal, "default":
		return ProfileMinimal, nil
	case ProfileNameFull:
		return ProfileFull, nil
	default:
		return ProfileMinimal, fmt.Errorf("capture: unknown profile %q (want %q or %q)", s, ProfileNameMinimal, ProfileNameFull)
	}
}

// String returns the profile name.
func (p Profile) String() string {
	if p == ProfileFull {
		return ProfileNameFull
	}
	return ProfileNameMinimal
}

// Action is what the profile decided to do with one frame.
type Action int

const (
	// ActionDrop means the frame is not kept at all.
	ActionDrop Action = iota
	// ActionKeepFull means the whole frame is kept.
	ActionKeepFull
	// ActionKeepHeaders means only the link, network and transport headers
	// are kept; the payload is dropped.
	ActionKeepHeaders
)

// String returns the action name.
func (a Action) String() string {
	switch a {
	case ActionKeepFull:
		return "full"
	case ActionKeepHeaders:
		return "headers"
	default:
		return "drop"
	}
}

// Decision is the profile's verdict about one frame.
type Decision struct {
	// Action is what to do with the frame.
	Action Action
	// Keep is how many bytes of the frame are kept. It is the whole frame
	// for ActionKeepFull and the header length for ActionKeepHeaders.
	Keep int
	// Reason explains the decision in a few words, for the counters and for
	// the reader of a report.
	Reason string
	// Frame is the parsed view of the frame.
	Frame Frame
}

// Decide applies the profile to one Ethernet frame. The frame is returned
// unchanged when it is malformed: a frame that cannot be parsed is never
// evidence, so it is dropped.
func (p Profile) Decide(b []byte) Decision {
	f, ok := ParseFrame(b)
	if !ok {
		return Decision{Action: ActionDrop, Reason: "malformed"}
	}
	d := Decision{Frame: f}
	if p == ProfileFull {
		d.Action = ActionKeepFull
		d.Keep = len(b)
		d.Reason = "full profile"
		return d
	}

	switch {
	case f.ARP:
		d.Action = ActionKeepFull
		d.Keep = len(b)
		d.Reason = "arp"
	case f.IPVersion == 0:
		d.Action = ActionDrop
		d.Reason = "not ip"
	case f.IsUDP() && (f.HasUDPPort(PortDHCP) || f.HasUDPPort(PortDHCPClient) ||
		f.HasUDPPort(PortDHCPv6) || f.HasUDPPort(PortDHCPv6Srv)):
		d.Action = ActionKeepFull
		d.Keep = len(b)
		d.Reason = "dhcp"
	case f.IsUDP() && f.HasUDPPort(PortDNS):
		d.Action = ActionKeepFull
		d.Keep = len(b)
		d.Reason = "dns"
	case f.IsTCP() && f.HasTCPPort(PortDNS):
		d.Action = ActionKeepFull
		d.Keep = len(b)
		d.Reason = "dns"
	case f.Protocol == ProtoICMP || f.Protocol == ProtoICMPv6:
		d.Action = ActionKeepFull
		d.Keep = len(b)
		d.Reason = "icmp"
	case f.IsTCP() && f.TCPFlags&(TCPSYN|TCPFIN|TCPRST) != 0:
		d.Action = ActionKeepHeaders
		d.Keep = f.HeaderLen
		d.Reason = "tcp flags"
	default:
		d.Action = ActionDrop
		d.Reason = "not in profile"
	}
	return d
}
