package capture

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Redactor replaces the identifying parts of a capture: MAC addresses, IP
// addresses, DNS query names, host names and Wi-Fi names.
//
// The replacements are deterministic — the same MAC always becomes the same
// pseudonym — so a redacted capture still tells you that two hosts were
// talking to each other, without telling you who they are. The text pass uses
// the same table, so a report and its capture agree.
type Redactor struct {
	mu    sync.Mutex
	macs  map[string]string
	ips   map[string]string
	names map[string]string
	extra map[string]string
}

// NewRedactor builds an empty redactor.
func NewRedactor() *Redactor {
	return &Redactor{
		macs:  map[string]string{},
		ips:   map[string]string{},
		names: map[string]string{},
		extra: map[string]string{},
	}
}

// MAC returns the pseudonym of a MAC address.
func (r *Redactor) MAC(mac string) string {
	mac = strings.TrimSpace(mac)
	if mac == "" {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if v, ok := r.macs[strings.ToLower(mac)]; ok {
		return v
	}
	sum := sha256.Sum256([]byte("mac:" + strings.ToLower(mac)))
	// A locally administered unicast address keeps the frame readable while
	// pointing at nobody. The multicast bit is kept: a broadcast address is
	// not identifying.
	b := []byte{0x02, sum[0], sum[1], sum[2], sum[3], sum[4]}
	if len(mac) >= 17 && (mac[0] == 'f' || mac[0] == 'F') {
		b[0] |= 0x01
	}
	v := formatMAC(b)
	r.macs[strings.ToLower(mac)] = v
	return v
}

// IP returns the pseudonym of an IP address. IPv4 addresses become addresses
// in 10.0.0.0/8, IPv6 addresses become unique local addresses.
func (r *Redactor) IP(ip string) string {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return ""
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	key := addr.String()
	if v, ok := r.ips[key]; ok {
		return v
	}
	sum := sha256.Sum256([]byte("ip:" + key))
	var v string
	if addr.Is4() {
		v = fmt.Sprintf("10.%d.%d.%d", sum[0], sum[1], sum[2])
	} else {
		var b [16]byte
		b[0] = 0xfd
		b[1] = 0x00
		copy(b[2:8], sum[:6])
		b[8] = 0x00
		b[9] = 0x01
		copy(b[10:16], sum[6:12])
		v = netip.AddrFrom16(b).String()
	}
	r.ips[key] = v
	return v
}

// Name returns the pseudonym of a DNS name, a host name or a Wi-Fi name.
func (r *Redactor) Name(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if v, ok := r.names[name]; ok {
		return v
	}
	sum := sha256.Sum256([]byte("name:" + name))
	v := "host-" + hex.EncodeToString(sum[:4])
	r.names[name] = v
	return v
}

// AddName registers a secret that must never appear in the output: a host
// name, a Wi-Fi name, a DNS suffix.
func (r *Redactor) AddName(name string) {
	if strings.TrimSpace(name) == "" {
		return
	}
	r.Name(name)
}

// AddText registers a literal secret that is replaced in every text field,
// whatever it looks like.
func (r *Redactor) AddText(secret string) {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.names[secret]; !ok {
		sum := sha256.Sum256([]byte("name:" + secret))
		r.names[secret] = "host-" + hex.EncodeToString(sum[:4])
	}
	r.extra[secret] = r.names[secret]
}

// Secrets returns every secret the redactor knows about, longest first. It is
// used by the leak test.
func (r *Redactor) Secrets() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for k := range r.macs {
		out = append(out, k)
	}
	for k := range r.ips {
		out = append(out, k)
	}
	for k := range r.names {
		out = append(out, k)
	}
	for k := range r.extra {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}

// Text replaces every known secret in a string. Addresses that appear only in
// the text — an IP in an error message, a MAC in a log line — are recognised
// and replaced too, so a redacted report cannot leak what a redacted capture
// already hides.
func (r *Redactor) Text(s string) string {
	if s == "" {
		return s
	}
	s = r.redactAddresses(s)
	r.mu.Lock()
	secrets := make([]string, 0, len(r.macs)+len(r.ips)+len(r.names)+len(r.extra))
	values := map[string]string{}
	for k, v := range r.macs {
		secrets = append(secrets, k)
		values[strings.ToLower(k)] = v
	}
	for k, v := range r.ips {
		secrets = append(secrets, k)
		values[k] = v
	}
	for k, v := range r.names {
		secrets = append(secrets, k)
		values[k] = v
	}
	for k, v := range r.extra {
		secrets = append(secrets, k)
		values[k] = v
	}
	r.mu.Unlock()

	sort.Slice(secrets, func(i, j int) bool {
		if len(secrets[i]) != len(secrets[j]) {
			return len(secrets[i]) > len(secrets[j])
		}
		return secrets[i] < secrets[j]
	})
	for _, sec := range secrets {
		if sec == "" {
			continue
		}
		repl := values[sec]
		if repl == "" {
			repl = values[strings.ToLower(sec)]
		}
		if repl == "" {
			continue
		}
		s = replaceFold(s, sec, repl)
	}
	return s
}

// macPattern and ipPattern find the addresses that appear in plain text.
var (
	macPattern  = regexp.MustCompile(`(?i)\b[0-9a-f]{2}(:[0-9a-f]{2}){5}\b`)
	ipPattern   = regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}\b`)
	ipv6Pattern = regexp.MustCompile(`(?i)[0-9a-f:.]*:[0-9a-f:.]*:[0-9a-f:.]*`)
)

// redactAddresses replaces MAC and IP addresses in text, whether they
// were seen in the capture or not.
func (r *Redactor) redactAddresses(s string) string {
	s = ipv6Pattern.ReplaceAllStringFunc(s, func(value string) string {
		addr := strings.TrimRight(value, ".")
		ip, err := netip.ParseAddr(addr)
		if err != nil || !ip.Is6() {
			return value
		}
		return r.IP(addr) + value[len(addr):]
	})
	for _, m := range macPattern.FindAllString(s, -1) {
		s = replaceFold(s, m, r.MAC(m))
	}
	for _, m := range ipPattern.FindAllString(s, -1) {
		s = replaceFold(s, m, r.IP(m))
	}
	return s
}

// replaceFold replaces every case-insensitive occurrence of old with repl.
func replaceFold(s, old, repl string) string {
	if old == "" {
		return s
	}
	var b strings.Builder
	lower := strings.ToLower(s)
	lowerOld := strings.ToLower(old)
	for {
		i := strings.Index(lower, lowerOld)
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:i])
		b.WriteString(repl)
		s = s[i+len(old):]
		lower = lower[i+len(old):]
	}
}

// Frame rewrites one frame in place: MAC addresses, IP addresses and DNS
// query names. The frame keeps its length, so the offsets in the capture stay
// valid.
func (r *Redactor) Frame(data []byte) []byte {
	if len(data) == 0 {
		return data
	}
	out := append([]byte(nil), data...)
	f, ok := ParseFrame(out)
	if !ok {
		return out
	}
	// MAC addresses.
	if f.SrcMacOff+6 <= len(out) {
		copy(out[f.SrcMacOff:f.SrcMacOff+6], parseMACBytes(r.MAC(formatMAC(out[f.SrcMacOff:f.SrcMacOff+6]))))
	}
	if f.DstMacOff+6 <= len(out) {
		copy(out[f.DstMacOff:f.DstMacOff+6], parseMACBytes(r.MAC(formatMAC(out[f.DstMacOff:f.DstMacOff+6]))))
	}
	switch {
	case f.ARP:
		r.redactARP(out, f)
	case f.IPVersion == 4:
		r.redactIPv4(out, f)
	case f.IPVersion == 6:
		r.redactIPv6(out, f)
	}
	// DHCP options can embed client identifiers, names, delegated prefixes
	// and relay messages. Retain the transport headers and packet length.
	if f.IsUDP() && (f.HasUDPPort(PortDHCPv6) || f.HasUDPPort(PortDHCPv6Srv) ||
		f.HasUDPPort(PortDHCP) || f.HasUDPPort(PortDHCPClient)) {
		clear(out[f.PayloadOff:])
		return out
	}
	if len(f.DNSNames) > 0 {
		for _, n := range f.DNSNames {
			r.Name(n)
		}
		r.redactDNS(out, f)
	}
	return out
}

// redactARP rewrites the addresses in an ARP frame.
func (r *Redactor) redactARP(b []byte, f Frame) {
	// Ethernet header (14), then htype(2) ptype(2) hlen(1) plen(1) oper(2).
	base := f.IPOff
	if base+8 > len(b) {
		return
	}
	oper := int(binary.BigEndian.Uint16(b[base+6 : base+8]))
	sha := base + 8
	spa := sha + 6
	tha := spa + 4
	tpa := tha + 6
	if tpa+4 > len(b) {
		return
	}
	if sha+6 <= len(b) {
		copy(b[sha:sha+6], parseMACBytes(r.MAC(formatMAC(b[sha:sha+6]))))
	}
	if tha+6 <= len(b) {
		copy(b[tha:tha+6], parseMACBytes(r.MAC(formatMAC(b[tha:tha+6]))))
	}
	if spa+4 <= len(b) {
		copy(b[spa:spa+4], parseIP4Bytes(r.IP(netip.AddrFrom4([4]byte(b[spa:spa+4])).String())))
	}
	if tpa+4 <= len(b) {
		copy(b[tpa:tpa+4], parseIP4Bytes(r.IP(netip.AddrFrom4([4]byte(b[tpa:tpa+4])).String())))
	}
	_ = oper
}

// redactIPv4 rewrites the addresses of an IPv4 frame.
func (r *Redactor) redactIPv4(b []byte, f Frame) {
	if f.SrcIPOff+4 <= len(b) {
		copy(b[f.SrcIPOff:f.SrcIPOff+4], parseIP4Bytes(r.IP(f.SrcIP.String())))
	}
	if f.DstIPOff+4 <= len(b) {
		copy(b[f.DstIPOff:f.DstIPOff+4], parseIP4Bytes(r.IP(f.DstIP.String())))
	}
}

// redactIPv6 rewrites the addresses of an IPv6 frame.
func (r *Redactor) redactIPv6(b []byte, f Frame) {
	if f.SrcIPOff+16 <= len(b) {
		copy(b[f.SrcIPOff:f.SrcIPOff+16], parseIP6Bytes(r.IP(f.SrcIP.String())))
	}
	if f.DstIPOff+16 <= len(b) {
		copy(b[f.DstIPOff:f.DstIPOff+16], parseIP6Bytes(r.IP(f.DstIP.String())))
	}
}

// redactDNS rewrites every known DNS name in the payload of a frame. The
// names are stored label by label on the wire, so the wire form of the name
// is searched for and replaced byte by byte: the message keeps its length and
// stays parseable.
func (r *Redactor) redactDNS(b []byte, f Frame) {
	if f.PayloadOff >= len(b) {
		return
	}
	payload := b[f.PayloadOff:]
	r.mu.Lock()
	names := make([]string, 0, len(r.names))
	for k := range r.names {
		names = append(names, k)
	}
	r.mu.Unlock()
	for _, name := range names {
		wire := dnsWireName(name)
		if wire == nil {
			continue
		}
		redacted := make([]byte, len(wire))
		copy(redacted, wire)
		rewriteWireLabels(redacted, name, r)
		replaceBytes(payload, wire, redacted)
	}
}

// rewriteWireLabels replaces the characters of every label of a name in its
// wire form, keeping the label lengths.
func rewriteWireLabels(wire []byte, name string, r *Redactor) {
	labels := strings.Split(name, ".")
	off := 0
	for _, label := range labels {
		if off >= len(wire) {
			return
		}
		l := int(wire[off])
		if l == 0 || off+1+l > len(wire) {
			return
		}
		copy(wire[off+1:off+1+l], pseudonymLabel(label))
		off += 1 + l
	}
	_ = r
}

// pseudonymLabel replaces a label with hex characters of the same length, so
// the wire format stays valid.
func pseudonymLabel(label string) []byte {
	sum := sha256.Sum256([]byte("label:" + label))
	hexed := hex.EncodeToString(sum[:])
	out := make([]byte, len(label))
	for i := range out {
		out[i] = hexed[i%len(hexed)]
	}
	return out
}

// dnsWireName encodes a name the way DNS encodes it on the wire.
func dnsWireName(name string) []byte {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return nil
	}
	var out []byte
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return nil
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0)
}

// replaceBytes replaces every occurrence of old in b with repl. Both must be
// the same length.
func replaceBytes(b, old, repl []byte) {
	if len(old) == 0 || len(old) != len(repl) {
		return
	}
	for i := 0; i+len(old) <= len(b); i++ {
		if string(b[i:i+len(old)]) == string(old) {
			copy(b[i:i+len(old)], repl)
		}
	}
}

func formatMAC(b []byte) string {
	if len(b) != 6 {
		return ""
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}

func parseMACBytes(s string) []byte {
	clean := strings.ReplaceAll(strings.TrimSpace(s), ":", "")
	clean = strings.ReplaceAll(clean, "-", "")
	if len(clean) != 12 {
		return []byte{0, 0, 0, 0, 0, 0}
	}
	out := make([]byte, 6)
	for i := 0; i < 6; i++ {
		v, err := hex.DecodeString(clean[i*2 : i*2+2])
		if err != nil {
			return []byte{0, 0, 0, 0, 0, 0}
		}
		out[i] = v[0]
	}
	return out
}

func parseIP4Bytes(s string) []byte {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return []byte{0, 0, 0, 0}
	}
	b := addr.As4()
	return b[:]
}

func parseIP6Bytes(s string) []byte {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return make([]byte, 16)
	}
	b := addr.As16()
	return b[:]
}
