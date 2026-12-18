// Package capture is the flight recorder: the profile that decides which
// packets are worth keeping, the in-memory ring they live in, the freeze
// windows an incident keeps, and the pcapng writer that turns a window into a
// file Wireshark can open.
//
// The package is pure Go on purpose. It never opens a socket and never needs
// privileges, so the report, the bundle and the replay path can import it and
// stay unprivileged by construction. The privileged socket lives in
// internal/priv and feeds frames in through Write.
package capture

import (
	"encoding/binary"
	"net/netip"
)

// EtherType values LastGasp cares about.
const (
	EtherTypeIPv4 = 0x0800
	EtherTypeARP  = 0x0806
	EtherTypeIPv6 = 0x86DD
	EtherTypeVLAN = 0x8100
	EtherTypeQinQ = 0x88A8
)

// IP protocol numbers.
const (
	ProtoICMP   = 1
	ProtoTCP    = 6
	ProtoUDP    = 17
	ProtoICMPv6 = 58
)

// TCP flag bits.
const (
	TCPFIN = 0x01
	TCPSYN = 0x02
	TCPRST = 0x04
)

// Well-known ports the profile reasons about.
const (
	PortDNS        = 53
	PortDHCP       = 67
	PortDHCPClient = 68
	PortDHCPv6     = 546
	PortDHCPv6Srv  = 547
)

// Frame is the parsed view of one link-layer frame. It is deliberately
// partial: only the fields the profile, the report and the redaction need.
type Frame struct {
	// Ethertype is the type of the payload after the link header, with any
	// VLAN tag already unwrapped.
	Ethertype uint16
	// VLAN reports whether the frame carried an 802.1Q tag.
	VLAN bool
	// ARP reports an ARP frame.
	ARP bool
	// IPVersion is 4, 6 or 0 when the frame is not IP.
	IPVersion int
	// Protocol is the transport protocol number (TCP, UDP, ICMP).
	Protocol uint8
	// SrcIP and DstIP are the IP addresses, when the frame is IP.
	SrcIP, DstIP netip.Addr
	// SrcPort and DstPort are the transport ports, for TCP and UDP.
	SrcPort, DstPort uint16
	// TCPFlags is the TCP flag byte, for TCP.
	TCPFlags uint8
	// HeaderLen is the number of bytes from the start of the frame that carry
	// the link, network and transport headers. It is what a "headers only"
	// packet keeps.
	HeaderLen int
	// PayloadLen is the number of bytes after the headers.
	PayloadLen int
	// DNSNames holds the query names of a DNS message, when the frame carries
	// one. It is used by the redaction pass, never by the profile.
	DNSNames []string
	// Offsets inside the frame, so a redactor can rewrite the bytes in
	// place without parsing the frame a second time.
	DstMacOff  int
	SrcMacOff  int
	IPOff      int
	SrcIPOff   int
	DstIPOff   int
	PayloadOff int
}

// IsTCP reports whether the frame carries TCP.
func (f Frame) IsTCP() bool { return f.IPVersion != 0 && f.Protocol == ProtoTCP }

// IsUDP reports whether the frame carries UDP.
func (f Frame) IsUDP() bool { return f.IPVersion != 0 && f.Protocol == ProtoUDP }

// HasTCPPort reports whether either transport port is p.
func (f Frame) HasTCPPort(p uint16) bool { return f.SrcPort == p || f.DstPort == p }

// HasUDPPort reports whether either transport port is p.
func (f Frame) HasUDPPort(p uint16) bool { return f.SrcPort == p || f.DstPort == p }

// ParseFrame parses an Ethernet frame. It returns false when the frame is too
// short or malformed to read; such a frame is never kept.
func ParseFrame(b []byte) (Frame, bool) {
	var f Frame
	if len(b) < 14 {
		return f, false
	}
	off := 14
	f.Ethertype = binary.BigEndian.Uint16(b[12:14])
	f.DstMacOff = 0
	f.SrcMacOff = 6
	// Unwrap one or two VLAN tags.
	for tags := 0; tags < 2; tags++ {
		if f.Ethertype != EtherTypeVLAN && f.Ethertype != EtherTypeQinQ {
			break
		}
		if len(b) < off+4 {
			return f, false
		}
		f.VLAN = true
		f.Ethertype = binary.BigEndian.Uint16(b[off+2 : off+4])
		off += 4
	}

	switch f.Ethertype {
	case EtherTypeARP:
		f.ARP = true
		f.HeaderLen = len(b)
		f.PayloadLen = 0
		f.IPOff = off
		return f, true
	case EtherTypeIPv4:
		parsed, ok := parseIPv4(b, off)
		if !ok {
			return f, false
		}
		parsed.DstMacOff, parsed.SrcMacOff = f.DstMacOff, f.SrcMacOff
		return parsed, true
	case EtherTypeIPv6:
		parsed, ok := parseIPv6(b, off)
		if !ok {
			return f, false
		}
		parsed.DstMacOff, parsed.SrcMacOff = f.DstMacOff, f.SrcMacOff
		return parsed, true
	default:
		// An unknown ethertype is not evidence for this tool, and a frame
		// with nothing after the header is not a frame at all.
		if len(b) <= off {
			return f, false
		}
		f.HeaderLen = len(b)
		return f, true
	}
}

func parseIPv4(b []byte, off int) (Frame, bool) {
	var f Frame
	if len(b) < off+20 {
		return f, false
	}
	if b[off]>>4 != 4 {
		return f, false
	}
	ihl := int(b[off]&0x0f) * 4
	if ihl < 20 || len(b) < off+ihl {
		return f, false
	}
	f.Ethertype = EtherTypeIPv4
	f.IPVersion = 4
	f.Protocol = b[off+9]
	f.SrcIP = netip.AddrFrom4([4]byte(b[off+12 : off+16]))
	f.DstIP = netip.AddrFrom4([4]byte(b[off+16 : off+20]))
	f.IPOff = off
	f.SrcIPOff = off + 12
	f.DstIPOff = off + 16
	return parseTransport(b, off+ihl, &f)
}

func parseIPv6(b []byte, off int) (Frame, bool) {
	var f Frame
	if len(b) < off+40 {
		return f, false
	}
	if b[off]>>4 != 6 {
		return f, false
	}
	f.Ethertype = EtherTypeIPv6
	f.IPVersion = 6
	f.SrcIP = netip.AddrFrom16([16]byte(b[off+8 : off+24]))
	f.DstIP = netip.AddrFrom16([16]byte(b[off+24 : off+40]))

	// Walk the extension header chain to the transport protocol.
	next := b[off+6]
	t := off + 40
	for hops := 0; hops < 8; hops++ {
		switch next {
		case 0, 43, 60, 135: // hop-by-hop, routing, destination options, mobility
			if len(b) < t+2 {
				return f, false
			}
			size := (int(b[t+1]) + 1) * 8
			next, t = b[t], t+size
			continue
		case 51: // authentication header
			if len(b) < t+2 {
				return f, false
			}
			size := (int(b[t+1]) + 2) * 4
			next, t = b[t], t+size
			continue
		case 44: // fragment header, always 8 bytes
			if len(b) < t+8 {
				return f, false
			}
			next, t = b[t], t+8
			continue
		}
		break
	}
	f.Protocol = next
	f.IPOff = off
	f.SrcIPOff = off + 8
	f.DstIPOff = off + 24
	return parseTransport(b, t, &f)
}

// parseTransport fills in the transport header of an IP frame.
func parseTransport(b []byte, t int, f *Frame) (Frame, bool) {
	switch f.Protocol {
	case ProtoTCP:
		if len(b) < t+20 {
			return *f, false
		}
		f.SrcPort = binary.BigEndian.Uint16(b[t : t+2])
		f.DstPort = binary.BigEndian.Uint16(b[t+2 : t+4])
		dataOff := int(b[t+12]>>4) * 4
		if dataOff < 20 || len(b) < t+dataOff {
			return *f, false
		}
		f.TCPFlags = b[t+13]
		f.HeaderLen = t + dataOff
		f.PayloadLen = len(b) - f.HeaderLen
	case ProtoUDP:
		if len(b) < t+8 {
			return *f, false
		}
		f.SrcPort = binary.BigEndian.Uint16(b[t : t+2])
		f.DstPort = binary.BigEndian.Uint16(b[t+2 : t+4])
		f.HeaderLen = t + 8
		f.PayloadLen = len(b) - f.HeaderLen
	default:
		// ICMP and anything else: the whole frame is kept or dropped as a
		// unit, so there is no meaningful header boundary.
		f.HeaderLen = len(b)
		f.PayloadLen = 0
	}
	if f.HeaderLen > len(b) {
		f.HeaderLen = len(b)
		f.PayloadLen = 0
	}
	f.PayloadOff = f.HeaderLen
	if f.IsUDP() && (f.SrcPort == PortDNS || f.DstPort == PortDNS) {
		f.DNSNames = dnsNames(b[f.PayloadOff:])
	}
	return *f, true
}

// dnsNames extracts the question names of a DNS message. It returns nil when
// the payload is not a DNS message this parser can read. Names are used for
// redaction, so a partial parse is better than none.
func dnsNames(payload []byte) []string {
	if len(payload) < 12 {
		return nil
	}
	// A DNS message over TCP starts with a two-byte length prefix.
	if len(payload) >= 14 && int(binary.BigEndian.Uint16(payload[:2])) == len(payload)-2 {
		payload = payload[2:]
	}
	if len(payload) < 12 {
		return nil
	}
	flags := binary.BigEndian.Uint16(payload[2:4])
	if flags&0x7800 == 0x7800 {
		// Not a standard query or response: not a DNS message we read.
		return nil
	}
	qd := int(binary.BigEndian.Uint16(payload[4:6]))
	if qd == 0 || qd > 16 {
		return nil
	}
	var names []string
	off := 12
	for i := 0; i < qd; i++ {
		name, next, ok := readDNSName(payload, off)
		if !ok {
			return names
		}
		if name != "" {
			names = append(names, name)
		}
		off = next + 4 // qtype + qclass
		if off > len(payload) {
			return names
		}
	}
	return names
}

// readDNSName reads one possibly compressed DNS name. It returns the dotted
// name, the offset just after the name in the *original* message (or after
// the first pointer), and whether the name was readable.
func readDNSName(msg []byte, off int) (string, int, bool) {
	var sb []byte
	origOff := off
	hops := 0
	for {
		if off < 0 || off >= len(msg) {
			return "", origOff, false
		}
		l := int(msg[off])
		switch {
		case l == 0:
			return string(sb), off + 1, true
		case l&0xc0 == 0xc0:
			// Compression pointer: two bytes, and the name ends here.
			if off+1 >= len(msg) {
				return "", origOff, false
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3fff)
			if hops == 0 {
				origOff = off + 2
			}
			hops++
			if hops > 8 || ptr >= len(msg) {
				return string(sb), origOff, hops <= 8
			}
			off = ptr
			continue
		case l&0xc0 != 0:
			return "", origOff, false
		}
		if off+1+l > len(msg) {
			return "", origOff, false
		}
		if len(sb) > 0 {
			sb = append(sb, '.')
		}
		sb = append(sb, msg[off+1:off+1+l]...)
		off += 1 + l
		if len(sb) > 255 {
			return "", origOff, false
		}
	}
}
