package capture

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"
)

// --- frame builders ------------------------------------------------------------

func eth(dst, src [6]byte, ethertype uint16, payload []byte) []byte {
	b := make([]byte, 14+len(payload))
	copy(b[0:6], dst[:])
	copy(b[6:12], src[:])
	binary.BigEndian.PutUint16(b[12:14], ethertype)
	copy(b[14:], payload)
	return b
}

func ipv4(src, dst netip.Addr, proto byte, payload []byte) []byte {
	hdr := make([]byte, 20)
	hdr[0] = 0x45
	binary.BigEndian.PutUint16(hdr[2:4], uint16(20+len(payload)))
	hdr[8] = 64
	hdr[9] = proto
	s := src.As4()
	d := dst.As4()
	copy(hdr[12:16], s[:])
	copy(hdr[16:20], d[:])
	return append(hdr, payload...)
}

func udp(srcPort, dstPort uint16, payload []byte) []byte {
	hdr := make([]byte, 8)
	binary.BigEndian.PutUint16(hdr[0:2], srcPort)
	binary.BigEndian.PutUint16(hdr[2:4], dstPort)
	binary.BigEndian.PutUint16(hdr[4:6], uint16(8+len(payload)))
	return append(hdr, payload...)
}

func tcp(srcPort, dstPort uint16, flags byte, payload []byte) []byte {
	hdr := make([]byte, 20)
	binary.BigEndian.PutUint16(hdr[0:2], srcPort)
	binary.BigEndian.PutUint16(hdr[2:4], dstPort)
	hdr[12] = 5 << 4
	hdr[13] = flags
	return append(hdr, payload...)
}

func dnsQuery(name string) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], 0x1234)
	binary.BigEndian.PutUint16(msg[2:4], 0x0100) // standard query
	binary.BigEndian.PutUint16(msg[4:6], 1)      // one question
	msg = append(msg, dnsWireName(name)...)
	msg = append(msg, 0, 1, 0, 1) // qtype A, qclass IN
	return msg
}

var (
	macA = [6]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	macB = [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
)

var (
	ipA = netip.MustParseAddr("192.168.1.42")
	ipB = netip.MustParseAddr("192.168.1.1")
)

// --- profile -------------------------------------------------------------------

func TestProfileMinimalKeepsTheDiagnosticTraffic(t *testing.T) {
	arp := eth(macB, macA, EtherTypeARP, make([]byte, 28))
	dhcp := eth(macB, macA, EtherTypeIPv4, ipv4(ipA, ipB, ProtoUDP, udp(68, 67, []byte("dhcp"))))
	dns := eth(macB, macA, EtherTypeIPv4, ipv4(ipA, ipB, ProtoUDP, udp(53000, 53, dnsQuery("example.com"))))
	icmp := eth(macB, macA, EtherTypeIPv4, ipv4(ipA, ipB, ProtoICMP, []byte("echo")))
	syn := eth(macB, macA, EtherTypeIPv4, ipv4(ipA, ipB, ProtoTCP, tcp(51000, 443, TCPSYN, nil)))
	data := eth(macB, macA, EtherTypeIPv4, ipv4(ipA, ipB, ProtoTCP, tcp(51000, 443, 0x10, bytes.Repeat([]byte{7}, 64))))
	fin := eth(macB, macA, EtherTypeIPv4, ipv4(ipA, ipB, ProtoTCP, tcp(51000, 443, TCPFIN, bytes.Repeat([]byte{7}, 64))))
	other := eth(macB, macA, EtherTypeIPv4, ipv4(ipA, ipB, ProtoUDP, udp(1234, 5678, []byte("noise"))))

	cases := []struct {
		name   string
		frame  []byte
		want   Action
		reason string
	}{
		{"arp", arp, ActionKeepFull, "arp"},
		{"dhcp", dhcp, ActionKeepFull, "dhcp"},
		{"dns", dns, ActionKeepFull, "dns"},
		{"icmp", icmp, ActionKeepFull, "icmp"},
		{"tcp syn", syn, ActionKeepHeaders, "tcp flags"},
		{"tcp fin", fin, ActionKeepHeaders, "tcp flags"},
		{"tcp payload", data, ActionDrop, "not in profile"},
		{"other udp", other, ActionDrop, "not in profile"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := ProfileMinimal.Decide(tc.frame)
			if d.Action != tc.want {
				t.Fatalf("action = %v, want %v (reason %q)", d.Action, tc.want, d.Reason)
			}
			if d.Reason != tc.reason {
				t.Fatalf("reason = %q, want %q", d.Reason, tc.reason)
			}
			switch d.Action {
			case ActionKeepFull:
				if d.Keep != len(tc.frame) {
					t.Fatalf("keep = %d, want %d", d.Keep, len(tc.frame))
				}
			case ActionKeepHeaders:
				if d.Keep != 14+20+20 {
					t.Fatalf("keep = %d, want the headers only (54)", d.Keep)
				}
			}
		})
	}
}

func TestProfileFullKeepsEverything(t *testing.T) {
	frame := eth(macB, macA, EtherTypeIPv4, ipv4(ipA, ipB, ProtoUDP, udp(1234, 5678, []byte("noise"))))
	d := ProfileFull.Decide(frame)
	if d.Action != ActionKeepFull || d.Keep != len(frame) {
		t.Fatalf("full profile dropped the frame: %+v", d)
	}
}

func TestParseFrameRejectsGarbage(t *testing.T) {
	for _, b := range [][]byte{nil, {1, 2, 3}, bytes.Repeat([]byte{0xff}, 14), {0x45, 0x00, 0x00, 0x14}} {
		if _, ok := ParseFrame(b); ok {
			t.Fatalf("ParseFrame accepted %d bytes of garbage", len(b))
		}
	}
}

func TestParseFrameReadsTheDNSName(t *testing.T) {
	frame := eth(macB, macA, EtherTypeIPv4, ipv4(ipA, ipB, ProtoUDP, udp(53000, 53, dnsQuery("secret.example.com"))))
	f, ok := ParseFrame(frame)
	if !ok {
		t.Fatal("ParseFrame rejected a DNS frame")
	}
	if len(f.DNSNames) != 1 || f.DNSNames[0] != "secret.example.com" {
		t.Fatalf("DNS names = %v", f.DNSNames)
	}
}

// --- ring ----------------------------------------------------------------------

func TestRingEvictsByAge(t *testing.T) {
	now := time.Unix(1700000000, 0)
	r := NewRing(RingConfig{MaxBytes: 1 << 20, MaxAge: time.Minute}, func() time.Time { return now })
	for i := 0; i < 10; i++ {
		at := now.Add(time.Duration(i) * 10 * time.Second)
		r.Write(Packet{At: at, Data: []byte("payload"), OrigLen: 7})
	}
	// The first frames are older than the age budget.
	if r.Len() != 7 {
		t.Fatalf("ring holds %d packets, want 7", r.Len())
	}
	if !r.Oldest().Equal(now.Add(30 * time.Second)) {
		t.Fatalf("the oldest packet is at %v, want %v", r.Oldest(), now.Add(30*time.Second))
	}
	st := r.Stats()
	if st.Evicted == 0 {
		t.Fatal("evicted counter stayed at zero")
	}
	if st.Kept != 10 {
		t.Fatalf("kept = %d, want 10", st.Kept)
	}
}

func TestRingEvictsByBytes(t *testing.T) {
	now := time.Unix(1700000000, 0)
	r := NewRing(RingConfig{MaxBytes: 1000, MaxAge: time.Hour}, func() time.Time { return now })
	for i := 0; i < 20; i++ {
		r.Write(Packet{At: now.Add(time.Duration(i) * time.Second), Data: bytes.Repeat([]byte{1}, 100), OrigLen: 100})
	}
	if r.Stats().Bytes > 1000 {
		t.Fatalf("ring holds %d bytes, want at most 1000", r.Stats().Bytes)
	}
	if r.Len() == 0 {
		t.Fatal("ring is empty")
	}
}

func TestRingRangeIsOrdered(t *testing.T) {
	now := time.Unix(1700000000, 0)
	r := NewRing(RingConfig{}, func() time.Time { return now })
	for i := 0; i < 20; i++ {
		r.Write(Packet{At: now.Add(time.Duration(i) * time.Second), Data: []byte{byte(i)}, OrigLen: 1})
	}
	got := r.Range(now.Add(5*time.Second), now.Add(10*time.Second))
	if len(got) != 6 {
		t.Fatalf("range returned %d packets, want 6", len(got))
	}
	for i := 1; i < len(got); i++ {
		if got[i].At.Before(got[i-1].At) {
			t.Fatal("range is not ordered")
		}
	}
}

// --- freeze window -------------------------------------------------------------

func TestFreezeKeepsTheWindow(t *testing.T) {
	now := time.Unix(1700000000, 0)
	r := NewRing(RingConfig{}, func() time.Time { return now })
	for i := 0; i < 100; i++ {
		at := now.Add(time.Duration(i) * time.Second)
		r.Write(Packet{At: at, Data: []byte{byte(i)}, OrigLen: 1})
	}
	f := r.Freeze(now.Add(20*time.Second), now.Add(40*time.Second), FreezeConfig{})
	if len(f.Packets) != 21 {
		t.Fatalf("freeze kept %d packets, want 21", len(f.Packets))
	}
	if f.Capped {
		t.Fatal("a small window was capped")
	}
	if f.From != now.Add(20*time.Second) || f.To != now.Add(40*time.Second) {
		t.Fatalf("window bounds = %v..%v", f.From, f.To)
	}
}

func TestFreezeCapsLongIncidentsAndSaysWhatWasCut(t *testing.T) {
	now := time.Unix(1700000000, 0)
	r := NewRing(RingConfig{}, func() time.Time { return now })
	for i := 0; i < 100; i++ {
		at := now.Add(time.Duration(i) * time.Second)
		r.Write(Packet{At: at, Data: bytes.Repeat([]byte{byte(i)}, 100), OrigLen: 100})
	}
	f := r.Freeze(now, now.Add(99*time.Second), FreezeConfig{MaxBytes: 2000})
	if !f.Capped {
		t.Fatal("a long window was not capped")
	}
	if f.CutPackets == 0 || f.CutBytes == 0 {
		t.Fatalf("nothing was reported as cut: %+v", f)
	}
	if f.Bytes > 2000 {
		t.Fatalf("capped window holds %d bytes, want at most 2000", f.Bytes)
	}
	// The head and the tail are kept.
	if f.Packets[0].At != now {
		t.Fatalf("the head was dropped: first packet at %v", f.Packets[0].At)
	}
	last := f.Packets[len(f.Packets)-1]
	if !last.At.Equal(now.Add(99 * time.Second)) {
		t.Fatalf("the tail was dropped: last packet at %v", last.At)
	}
	if f.Note() == "" {
		t.Fatal("the cut is not explained")
	}
}

// --- pcapng --------------------------------------------------------------------

func TestPcapngRoundTrip(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	frames := []Packet{
		{At: now, Data: eth(macB, macA, EtherTypeIPv4, ipv4(ipA, ipB, ProtoICMP, []byte("echo"))), OrigLen: 42, Iface: "eth0"},
		{At: now.Add(time.Second), Data: eth(macB, macA, EtherTypeARP, make([]byte, 28)), OrigLen: 42, Iface: "Wi-Fi"},
	}
	var buf bytes.Buffer
	if err := WritePcapng(&buf, frames, PcapngOptions{Interface: "eth0", Comment: "test"}); err != nil {
		t.Fatalf("WritePcapng: %v", err)
	}
	back, err := ReadPcapng(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("ReadPcapng: %v", err)
	}
	if len(back) != len(frames) {
		t.Fatalf("read %d packets, want %d", len(back), len(frames))
	}
	for i := range back {
		if back[i].Iface != frames[i].Iface {
			t.Fatalf("packet %d: interface %q, want %q", i, back[i].Iface, frames[i].Iface)
		}
		if !back[i].At.Equal(frames[i].At) {
			t.Fatalf("packet %d: at %v, want %v", i, back[i].At, frames[i].At)
		}
		if !bytes.Equal(back[i].Data, frames[i].Data) {
			t.Fatalf("packet %d: data differs", i)
		}
		if back[i].OrigLen != frames[i].OrigLen {
			t.Fatalf("packet %d: length %d, want %d", i, back[i].OrigLen, frames[i].OrigLen)
		}
	}
}

func TestPcapngIsPlatformIndependent(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	pkt := Packet{
		At:      now,
		Data:    eth(macB, macA, EtherTypeARP, make([]byte, 28)),
		OrigLen: 42,
		Iface:   "eth0",
		Note:    "arp",
	}
	write := func() []byte {
		var buf bytes.Buffer
		if err := WritePcapng(&buf, []Packet{pkt}, PcapngOptions{Interface: "eth0", Comment: "test"}); err != nil {
			t.Fatalf("WritePcapng: %v", err)
		}
		return buf.Bytes()
	}
	first, second := write(), write()
	if !bytes.Equal(first, second) {
		t.Fatal("two writes of the same packets differ")
	}
	// The bytes must not embed the machine that wrote them, or two people
	// exporting the same incident would get different hashes.
	for _, host := range []string{runtime.GOOS, runtime.GOARCH} {
		if bytes.Contains(first, []byte(host)) {
			t.Errorf("pcapng embeds host value %q", host)
		}
	}
}

func TestPcapngRejectsOverflowingTimestampResolution(t *testing.T) {
	// A section header followed by an interface description whose if_tsresol
	// option says 10^-64 seconds. gopacket's ng reader overflows its internal
	// divisor to zero and panics with integer divide by zero; ReadPcapng must
	// return an error instead of panicking on this hostile bundle input.
	le := binary.LittleEndian
	shb := make([]byte, 28)
	le.PutUint32(shb[0:], 0x0a0d0d0a)
	le.PutUint32(shb[4:], uint32(len(shb)))
	le.PutUint32(shb[8:], 0x1a2b3c4d)
	le.PutUint16(shb[12:], 1)
	le.PutUint64(shb[16:], ^uint64(0))
	le.PutUint32(shb[24:], uint32(len(shb)))

	idb := make([]byte, 32)
	le.PutUint32(idb[0:], 1) // interface description block
	le.PutUint32(idb[4:], uint32(len(idb)))
	le.PutUint16(idb[8:], 1)  // Ethernet
	le.PutUint16(idb[10:], 0) // reserved
	le.PutUint32(idb[12:], 0) // snaplen unlimited
	le.PutUint16(idb[16:], 9) // if_tsresol
	le.PutUint16(idb[18:], 1)
	idb[20] = 64 // 10^-64 seconds overflows uint64 to zero
	// idb[21] is the padding byte, idb[22:26] is opt_endofopt.
	le.PutUint32(idb[28:], uint32(len(idb)))

	_, err := ReadPcapng(bytes.NewReader(append(shb, idb...)))
	if err == nil {
		t.Fatal("ReadPcapng accepted an overflowing timestamp resolution")
	}
	if !strings.Contains(err.Error(), "pcapng") {
		t.Fatalf("error = %v, want a pcapng parse error", err)
	}
}

func TestPcapngKeepsTheOriginalLengthOfTruncatedPackets(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	full := eth(macB, macA, EtherTypeIPv4, ipv4(ipA, ipB, ProtoTCP, tcp(51000, 443, TCPSYN, bytes.Repeat([]byte{9}, 100))))
	pkt := Packet{At: now, Data: full[:54], OrigLen: len(full)}
	var buf bytes.Buffer
	if err := WritePcapng(&buf, []Packet{pkt}, PcapngOptions{}); err != nil {
		t.Fatalf("WritePcapng: %v", err)
	}
	back, err := ReadPcapng(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("ReadPcapng: %v", err)
	}
	if len(back) != 1 {
		t.Fatalf("read %d packets, want 1", len(back))
	}
	if back[0].OrigLen != len(full) {
		t.Fatalf("original length = %d, want %d", back[0].OrigLen, len(full))
	}
	if len(back[0].Data) != 54 {
		t.Fatalf("kept %d bytes, want 54", len(back[0].Data))
	}
}

// --- redaction -----------------------------------------------------------------

func TestRedactIPv6AndDHCPIdentifiers(t *testing.T) {
	r := NewRedactor()
	addr := "2001:db8:abcd::1234"
	text := r.Text("prefix 2001:DB8:ABCD::1234/64, endpoint [" + addr + "]:443")
	if strings.Count(text, r.IP(addr)) != 2 || !strings.Contains(text, "/64") || !strings.Contains(text, "]:443") {
		t.Fatalf("incorrect IPv6 redaction: %s", text)
	}
	payload := []byte{1, 1, 2, 3, 0, 1, 0, 10, 0, 3, 0, 1, 1, 2, 3, 4, 5, 6}
	ip6 := make([]byte, 40)
	ip6[0], ip6[6], ip6[7] = 0x60, ProtoUDP, 64
	copy(ip6[8:24], netip.MustParseAddr(addr).AsSlice())
	copy(ip6[24:], netip.MustParseAddr("ff02::1:2").AsSlice())
	ip6 = append(ip6, udp(546, 547, payload)...)
	frame := eth(macB, macA, EtherTypeIPv6, ip6)
	redacted := r.Frame(frame)
	f, ok := ParseFrame(redacted)
	if !ok || f.SrcIP.String() != r.IP(addr) || !bytes.Equal(redacted[f.PayloadOff:], make([]byte, len(payload))) {
		t.Fatal("DHCPv6 identifiers survived redaction")
	}
}

func TestRedactRemovesTheSecretsFromTheFrame(t *testing.T) {
	frame := eth(macB, macA, EtherTypeIPv4, ipv4(ipA, ipB, ProtoUDP, udp(53000, 53, dnsQuery("secret.example.com"))))
	r := NewRedactor()
	out := r.Frame(frame)
	if bytes.Contains(out, []byte("secret")) {
		t.Fatal("the DNS name survived redaction")
	}
	if bytes.Contains(out, []byte("example")) {
		t.Fatal("the DNS name survived redaction")
	}
	// The MAC and the IP are replaced too.
	if bytes.Contains(out, macA[:]) {
		t.Fatal("the source MAC survived redaction")
	}
	if bytes.Contains(out, ipA.AsSlice()) {
		t.Fatal("the source IP survived redaction")
	}
	// The frame still parses and still has the same length.
	if len(out) != len(frame) {
		t.Fatalf("the frame changed length: %d, want %d", len(out), len(frame))
	}
	f, ok := ParseFrame(out)
	if !ok {
		t.Fatal("the redacted frame no longer parses")
	}
	if f.SrcIP.String() == ipA.String() {
		t.Fatal("the source IP is unchanged")
	}
}

func TestRedactTextReplacesEveryKnownSecret(t *testing.T) {
	r := NewRedactor()
	r.AddName("MySecretWiFi")
	r.AddText("host.example.com")
	text := "connected to MySecretWiFi from 192.168.1.42 (host.example.com)"
	out := r.Text(text)
	for _, secret := range []string{"MySecretWiFi", "192.168.1.42", "host.example.com"} {
		if bytes.Contains([]byte(out), []byte(secret)) {
			t.Fatalf("the secret %q survived: %s", secret, out)
		}
	}
}

func TestRedactIsStable(t *testing.T) {
	r := NewRedactor()
	a := r.MAC("aa:bb:cc:dd:ee:ff")
	b := r.MAC("AA:BB:CC:DD:EE:FF")
	if a != b {
		t.Fatalf("the same MAC got two pseudonyms: %s and %s", a, b)
	}
	if r.MAC("aa:bb:cc:dd:ee:01") == a {
		t.Fatal("two different MACs got the same pseudonym")
	}
}
