package capture

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

// fuzzFrames returns a valid frame for each protocol the capture path
// understands. They double as seed corpora and as the fixed prefix for the
// redactor fuzz target.
func fuzzFrames() [][]byte {
	arp := make([]byte, 28)
	arp[6], arp[7] = 1, 0x02 // Ethernet/IPv4
	arp[8], arp[9] = 6, 4
	copy(arp[10:14], macA[:])
	copy(arp[14:18], ipA.AsSlice())
	copy(arp[24:28], ipB.AsSlice())

	dhcp := make([]byte, 240)
	dhcp[0] = 1 // BOOTREQUEST
	dhcp[1], dhcp[2], dhcp[3] = 6, 1, 0x12
	copy(dhcp[28:34], macA[:])
	dhcp[236], dhcp[237], dhcp[238], dhcp[239] = 0x63, 0x82, 0x53, 0x63 // magic cookie

	// An IPv6/UDP/DNS frame so the IPv6 parser and redactor are fuzzed too.
	ip6 := make([]byte, 40)
	ip6[0] = 0x60
	ip6[5] = 17 // UDP next header
	ip6[6] = 64
	copy(ip6[8:24], netip.MustParseAddr("fd00::42").AsSlice())
	copy(ip6[24:40], netip.MustParseAddr("fd00::1").AsSlice())
	ip6 = append(ip6, udp(53000, 53, dnsQuery("secret.example.com"))...)

	return [][]byte{
		nil,
		[]byte("not a frame at all"),
		eth(macB, macA, EtherTypeARP, arp),
		eth(macB, macA, EtherTypeIPv4, ipv4(ipA, ipB, ProtoUDP, udp(68, 67, dhcp))),
		eth(macB, macA, EtherTypeIPv4, ipv4(ipA, ipB, ProtoUDP, udp(53000, 53, dnsQuery("secret.example.com")))),
		eth(macB, macA, EtherTypeIPv4, ipv4(ipA, ipB, ProtoTCP, tcp(51000, 443, TCPSYN, nil))),
		eth(macB, macA, EtherTypeIPv4, ipv4(ipA, ipB, ProtoTCP, tcp(51000, 443, TCPFIN, bytes.Repeat([]byte{7}, 64)))),
		eth(macB, macA, EtherTypeIPv4, ipv4(ipA, ipB, ProtoICMP, []byte("echo"))),
		eth(macB, macA, EtherTypeIPv6, ip6),
	}
}

func FuzzParseFrame(f *testing.F) {
	for _, seed := range fuzzFrames() {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fr, ok := ParseFrame(data)
		if !ok {
			return
		}
		// A frame that parsed must be internally consistent: its addresses are
		// printable and its offsets are inside the input.
		if fr.SrcMacOff < 0 || fr.DstMacOff < 0 || fr.SrcMacOff+6 > len(data)+14 {
			t.Fatalf("implausible MAC offsets %d/%d for %d bytes", fr.SrcMacOff, fr.DstMacOff, len(data))
		}
		if fr.IPVersion != 0 && fr.IPVersion != 4 && fr.IPVersion != 6 {
			t.Fatalf("unexpected IP version %d", fr.IPVersion)
		}
		_ = fr.SrcIP.String()
		_ = fr.DstIP.String()
		// Summaries and profile decisions must survive every parsed frame.
		_ = ProfileMinimal.Decide(data)
		_ = ProfileFull.Decide(data)
		_ = ProfileMinimal.String()
		_ = ProfileFull.String()
	})
}

func FuzzReadPcapng(f *testing.F) {
	var buf bytes.Buffer
	pkts := []Packet{
		{At: time.Unix(1700000000, 0).UTC(), Data: eth(macB, macA, EtherTypeIPv4, ipv4(ipA, ipB, ProtoUDP, udp(53000, 53, dnsQuery("a.example")))), OrigLen: 80},
		{At: time.Unix(1700000001, 0).UTC(), Data: eth(macB, macA, EtherTypeARP, make([]byte, 28)), OrigLen: 42},
	}
	if err := WritePcapng(&buf, pkts, PcapngOptions{Interface: "eth0"}); err != nil {
		f.Fatalf("seed pcapng: %v", err)
	}
	valid := buf.Bytes()
	f.Add(valid)
	f.Add([]byte{})
	f.Add([]byte("not a pcapng file"))
	f.Add(valid[:len(valid)/2])
	// A block header that claims a huge length.
	f.Add([]byte{0x0a, 0x0d, 0x0d, 0x0a, 0xff, 0xff, 0xff, 0xff, 0x1a, 0x2b, 0x3c, 0x4d})

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip("pcapng fuzz input too large")
		}
		out, err := ReadPcapng(bytes.NewReader(data))
		if err != nil {
			return
		}
		// Every returned packet must summarize without panicking.
		for _, p := range out {
			_ = Summarize(p)
		}
	})
}

func FuzzRedactorFrame(f *testing.F) {
	for _, seed := range fuzzFrames() {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<16 {
			t.Skip("frame fuzz input too large")
		}
		newRedactor := func() *Redactor {
			r := NewRedactor()
			r.AddName("secret.example.com")
			r.AddText("host.example.com")
			r.IP(ipA.String())
			r.IP(ipB.String())
			r.MAC("aa:bb:cc:dd:ee:ff")
			return r
		}
		in := append([]byte(nil), data...)
		_, parsedIn := ParseFrame(in)
		out := newRedactor().Frame(in)
		// Frame never changes the length or the caller's slice.
		if !bytes.Equal(in, data) {
			t.Fatal("Frame mutated its input")
		}
		if len(out) != len(data) {
			t.Fatalf("Frame changed the length: %d -> %d", len(data), len(out))
		}
		// A frame that parsed before still parses after, and one that did not
		// is returned untouched.
		if _, parsedOut := ParseFrame(out); parsedOut != parsedIn {
			t.Fatalf("parse result changed after redaction: %v -> %v", parsedIn, parsedOut)
		}
		if !parsedIn && !bytes.Equal(out, data) {
			t.Fatal("unparseable frame was rewritten")
		}
		// The redactor is deterministic: a fresh redactor with the same
		// secrets produces the same bytes.
		out2 := newRedactor().Frame(data)
		if !bytes.Equal(out, out2) {
			t.Fatal("redaction is not deterministic")
		}
	})
}
