package bundle

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/lanpus/lastgasp/internal/capture"
	"github.com/lanpus/lastgasp/internal/diagnose"
	"github.com/lanpus/lastgasp/internal/event"
	"github.com/lanpus/lastgasp/internal/store"
)

// --- frames for the demo bundle --------------------------------------------------
//
// Every address and name below is a documentation value (RFC 5737 / RFC 2606 /
// locally administered MAC). No real host contributed to this file.

var (
	demoMacA   = [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55} // client
	demoMacB   = [6]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff} // gateway
	demoMacAll = [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
)

func demoEth(dst, src [6]byte, ethertype uint16, payload []byte) []byte {
	b := make([]byte, 14+len(payload))
	copy(b[0:6], dst[:])
	copy(b[6:12], src[:])
	binary.BigEndian.PutUint16(b[12:14], ethertype)
	copy(b[14:], payload)
	return b
}

func demoIPv4(src, dst netip.Addr, proto byte, payload []byte) []byte {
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

func demoUDP(srcPort, dstPort uint16, payload []byte) []byte {
	hdr := make([]byte, 8)
	binary.BigEndian.PutUint16(hdr[0:2], srcPort)
	binary.BigEndian.PutUint16(hdr[2:4], dstPort)
	binary.BigEndian.PutUint16(hdr[4:6], uint16(8+len(payload)))
	return append(hdr, payload...)
}

func demoTCP(srcPort, dstPort uint16, flags byte, payload []byte) []byte {
	hdr := make([]byte, 20)
	binary.BigEndian.PutUint16(hdr[0:2], srcPort)
	binary.BigEndian.PutUint16(hdr[2:4], dstPort)
	hdr[12] = 5 << 4
	hdr[13] = flags
	return append(hdr, payload...)
}

func demoDNSQuery(name string) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], 0x1a2b)
	binary.BigEndian.PutUint16(msg[2:4], 0x0100)
	binary.BigEndian.PutUint16(msg[4:6], 1)
	for _, label := range strings.Split(name, ".") {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0, 0, 1, 0, 1)
	return msg
}

func demoARP(isReply bool) []byte {
	p := make([]byte, 28)
	binary.BigEndian.PutUint16(p[0:2], 1) // Ethernet
	binary.BigEndian.PutUint16(p[2:4], 0x0800)
	p[4], p[5] = 6, 4
	op := uint16(1)
	if isReply {
		op = 2
	}
	binary.BigEndian.PutUint16(p[6:8], op)
	copy(p[8:14], demoMacA[:])
	copy(p[14:18], netip.MustParseAddr("192.168.1.42").AsSlice())
	if isReply {
		copy(p[18:24], demoMacB[:])
		copy(p[24:28], netip.MustParseAddr("192.168.1.1").AsSlice())
	} else {
		copy(p[24:28], netip.MustParseAddr("192.168.1.1").AsSlice())
	}
	return p
}

// demoBundle builds the deterministic upstream-blackhole incident that ships
// as examples/demo.gasp. Nothing here reads the clock, the host name or the
// environment, so two builds are byte-identical.
func demoBundle() (*Bundle, Options) {
	base := time.Date(2026, 12, 1, 3, 12, 0, 0, time.UTC)
	at := func(sec float64) time.Time {
		return base.Add(time.Duration(sec * float64(time.Second))).UTC()
	}
	const iface = "eth0"
	const gateway = "192.168.1.1"

	events := []event.Event{
		event.New(at(0), iface, event.LayerLink, event.KindLinkState, map[string]any{"up": true, "carrier": true}),
		event.New(at(0), iface, event.LayerAddress, event.KindAddressState, map[string]any{"usable": []string{"192.168.1.42/24"}, "link_local": []string{}}),
		event.New(at(0), iface, event.LayerGateway, event.KindGatewayState, map[string]any{"ip": gateway, "mac": "aa:bb:cc:dd:ee:ff", "neigh": "reachable", "resolved": true}),
		event.New(at(1), iface, event.LayerGateway, event.KindProbeOK, map[string]any{"role": "gateway", "proto": "icmp", "target": gateway, "ok": true, "latency_ms": 1.2}),
		event.New(at(2), iface, event.LayerInternet, event.KindProbeFail, map[string]any{"role": "internet", "proto": "tcp", "target": "1.1.1.1:443", "ok": false, "class": "timeout"}),
		event.New(at(2), iface, event.LayerInternet, event.KindProbeFail, map[string]any{"role": "internet", "proto": "tcp", "target": "8.8.8.8:443", "ok": false, "class": "timeout"}),
		event.New(at(3), iface, event.LayerDNS, event.KindProbeFail, map[string]any{"role": "dns-configured", "proto": "dns-udp", "target": "192.168.1.1:53", "ok": false, "class": "timeout"}),
		event.New(at(3), iface, event.LayerDNS, event.KindProbeFail, map[string]any{"role": "dns-public", "proto": "dns-udp", "target": "1.1.1.1:53", "ok": false, "class": "timeout"}),
		event.New(at(7), iface, event.LayerGateway, event.KindProbeOK, map[string]any{"role": "gateway", "proto": "icmp", "target": gateway, "ok": true, "latency_ms": 1.3}),
		event.New(at(7), iface, event.LayerInternet, event.KindProbeFail, map[string]any{"role": "internet", "proto": "tcp", "target": "1.1.1.1:443", "ok": false, "class": "timeout"}),
		event.New(at(7), iface, event.LayerInternet, event.KindProbeFail, map[string]any{"role": "internet", "proto": "tcp", "target": "8.8.8.8:443", "ok": false, "class": "timeout"}),
		event.New(at(10), iface, event.LayerGateway, event.KindProbeOK, map[string]any{"role": "gateway", "proto": "icmp", "target": gateway, "ok": true, "latency_ms": 1.1}),
		event.New(at(10), iface, event.LayerInternet, event.KindProbeFail, map[string]any{"role": "internet", "proto": "tcp", "target": "1.1.1.1:443", "ok": false, "class": "timeout"}),
	}

	verdict := diagnose.Evaluate(events)
	verdict.IncidentID = fmt.Sprintf("inc-%d-internet", base.UnixMilli())
	verdictJSON, err := json.Marshal(verdict)
	if err != nil {
		panic("demo bundle: encode verdict: " + err.Error())
	}

	id := verdict.IncidentID
	incident := store.Incident{
		ID:            id,
		Kind:          store.KindOutage,
		Layer:         "internet",
		Phase:         store.IncidentRecovered,
		StartedAt:     at(2),
		DropStartedAt: at(2),
		LastFailureAt: at(10),
		EndedAt:       at(10),
		ClosedAt:      at(12),
		Drops:         1,
		CloseReason:   "recovered",
		WindowFrom:    at(0),
		WindowTo:      at(10),
		Network:       "eth0|192.168.1.1|aa:bb:cc:dd:ee:ff",
		Verdict:       verdictJSON,
		UpdatedAt:     at(12),
	}

	clientIP := netip.MustParseAddr("192.168.1.42")
	gwIP := netip.MustParseAddr(gateway)
	publicIP := netip.MustParseAddr("1.1.1.1")
	otherDNS := netip.MustParseAddr("8.8.8.8")

	packet := func(sec float64, frame []byte, note string) capture.Packet {
		return capture.Packet{At: at(sec), Data: frame, OrigLen: len(frame), Iface: iface, Note: note, Profile: "minimal profile"}
	}
	packets := []capture.Packet{
		// ARP: who has the gateway?
		packet(0.2, demoEth(demoMacAll, demoMacA, capture.EtherTypeARP, demoARP(false)), "arp"),
		// ARP: the gateway answers; the local segment is healthy.
		packet(0.3, demoEth(demoMacA, demoMacB, capture.EtherTypeARP, demoARP(true)), "arp"),
		// ICMP echo to the gateway: 1.2 ms, perfect.
		packet(1.0, demoEth(demoMacB, demoMacA, capture.EtherTypeIPv4, demoIPv4(clientIP, gwIP, capture.ProtoICMP, []byte{8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01})), "icmp"),
		// TCP SYN to a public address: no answer ever comes back.
		packet(2.0, demoEth(demoMacB, demoMacA, capture.EtherTypeIPv4, demoIPv4(clientIP, publicIP, capture.ProtoTCP, demoTCP(51000, 443, capture.TCPSYN, nil))), "tcp syn"),
		// The resolver query that times out behind the dead upstream.
		packet(2.1, demoEth(demoMacB, demoMacA, capture.EtherTypeIPv4, demoIPv4(clientIP, gwIP, capture.ProtoUDP, demoUDP(53000, 53, demoDNSQuery("portal.example.com")))), "dns"),
		// Retransmission of the SYN.
		packet(3.0, demoEth(demoMacB, demoMacA, capture.EtherTypeIPv4, demoIPv4(clientIP, publicIP, capture.ProtoTCP, demoTCP(51000, 443, capture.TCPSYN, nil))), "tcp syn"),
		// Second public target: same silence.
		packet(5.0, demoEth(demoMacB, demoMacA, capture.EtherTypeIPv4, demoIPv4(clientIP, otherDNS, capture.ProtoTCP, demoTCP(51004, 443, capture.TCPSYN, nil))), "tcp syn"),
		// Public DNS over UDP is just as dead: the path beyond the router is gone.
		packet(5.1, demoEth(demoMacB, demoMacA, capture.EtherTypeIPv4, demoIPv4(clientIP, publicIP, capture.ProtoUDP, demoUDP(53001, 53, demoDNSQuery("portal.example.com")))), "dns"),
	}

	b := &Bundle{Incident: incident, Events: events, Packets: packets, HasCapture: true}
	opts := Options{
		CreatedAt: at(15),
		Tool:      "lastgasp v1.0.0-demo",
		Host:      HostInfo{OS: "linux", Arch: "amd64", Version: "v1.0.0-demo"},
		Notes: []string{
			"Sample incident shipped with LastGasp for demos and offline tests.",
			"All addresses, MACs and names are documentation values (RFC 5737, RFC 2606, locally administered MAC).",
			"Upstream blackhole: the router answers at 1.2 ms, everything beyond it times out.",
		},
	}
	return b, opts
}

// buildDemoBundle returns the exact bytes of examples/demo.gasp.
func buildDemoBundle(t *testing.T) ([]byte, *Bundle, Options) {
	t.Helper()
	b, opts := demoBundle()
	report, err := ReportHTML(b, opts)
	if err != nil {
		t.Fatalf("demo report: %v", err)
	}
	b.Report = report
	var buf bytes.Buffer
	if err := Write(&buf, b, opts); err != nil {
		t.Fatalf("demo bundle write: %v", err)
	}
	return buf.Bytes(), b, opts
}

// describeBundleDiff explains how two .gasp archives differ: which entry
// changed, whether its uncompressed content changed or only the compressed
// bytes, and where the first content byte differs.
func describeBundleDiff(committed, fresh []byte) string {
	za, errA := zip.NewReader(bytes.NewReader(committed), int64(len(committed)))
	zb, errB := zip.NewReader(bytes.NewReader(fresh), int64(len(fresh)))
	if errA != nil || errB != nil {
		return fmt.Sprintf("zip open: committed err=%v, fresh err=%v", errA, errB)
	}
	read := func(f *zip.File) []byte {
		rc, err := f.Open()
		if err != nil {
			return nil
		}
		defer rc.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(rc)
		return buf.Bytes()
	}
	byA := map[string]*zip.File{}
	byB := map[string]*zip.File{}
	var names []string
	for _, f := range za.File {
		byA[f.Name] = f
		names = append(names, f.Name)
	}
	for _, f := range zb.File {
		byB[f.Name] = f
		if _, ok := byA[f.Name]; !ok {
			names = append(names, f.Name)
		}
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		fa, oka := byA[n]
		fb, okb := byB[n]
		if !oka || !okb {
			fmt.Fprintf(&b, "  %s: only in committed=%v only in fresh=%v\n", n, oka, okb)
			continue
		}
		da, db := read(fa), read(fb)
		same := bytes.Equal(da, db)
		fmt.Fprintf(&b, "  %s: content equal=%v (uncompressed %d vs %d, crc %08x vs %08x, compressed %d vs %d)\n",
			n, same, fa.UncompressedSize64, fb.UncompressedSize64, fa.CRC32, fb.CRC32, fa.CompressedSize64, fb.CompressedSize64)
		if !same {
			n := len(da)
			if len(db) < n {
				n = len(db)
			}
			off := n
			for i := 0; i < n; i++ {
				if da[i] != db[i] {
					off = i
					break
				}
			}
			lo := off - 40
			if lo < 0 {
				lo = 0
			}
			hiA, hiB := off+40, off+40
			if hiA > len(da) {
				hiA = len(da)
			}
			if hiB > len(db) {
				hiB = len(db)
			}
			if lo > hiA {
				lo = hiA
			}
			fmt.Fprintf(&b, "    first diff at %d:\n    committed: %q\n    fresh:     %q\n", off, da[lo:hiA], db[lo:hiB])
		}
	}
	return b.String()
}

func TestDemoBundleIsDeterministicAndCommitted(t *testing.T) {
	fresh, _, opts := buildDemoBundle(t)
	// A second build must be byte-identical.
	again, _, _ := buildDemoBundle(t)
	if !bytes.Equal(fresh, again) {
		t.Fatal("demo bundle is not deterministic: two builds differ")
	}

	path := filepath.Join("..", "..", "examples", "demo.gasp")
	if os.Getenv("UPDATE_EXAMPLES") == "1" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, fresh, 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
		t.Logf("wrote %s (%d bytes)", path, len(fresh))
	}
	committed, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read committed examples/demo.gasp: %v (run UPDATE_EXAMPLES=1 go test ./internal/bundle -run TestDemoBundle)", err)
	}
	if !bytes.Equal(committed, fresh) {
		t.Fatalf("examples/demo.gasp is out of date (%d bytes on disk, %d freshly built).\nRun: UPDATE_EXAMPLES=1 go test ./internal/bundle -run TestDemoBundle\n%s",
			len(committed), len(fresh), describeBundleDiff(committed, fresh))
	}

	b, err := ReadFile(path, Limits{})
	if err != nil {
		t.Fatalf("committed demo bundle does not open: %v", err)
	}
	var v diagnose.Verdict
	if err := json.Unmarshal(b.Incident.Verdict, &v); err != nil {
		t.Fatalf("decode demo verdict: %v", err)
	}
	if v.BrokenLayer != "internet" || v.Status != diagnose.StatusBroken || v.Confidence != diagnose.High {
		t.Errorf("demo verdict = %s/%s/%s, want internet/broken/high (%s)", v.BrokenLayer, v.Status, v.Confidence, v.Verdict)
	}
	for _, want := range []string{"beyond the router", "upstream"} {
		if !strings.Contains(v.Verdict, want) {
			t.Errorf("demo verdict sentence %q does not contain %q", v.Verdict, want)
		}
	}
	for _, layer := range []string{"link", "address", "gateway"} {
		found := false
		for _, r := range v.RuledOut {
			if r == layer {
				found = true
			}
		}
		if !found {
			t.Errorf("demo verdict ruled_out %v is missing %q", v.RuledOut, layer)
		}
	}
	if v.NextStep == "" || len(v.Evidence) == 0 {
		t.Errorf("demo verdict lacks next_step or evidence: %+v", v)
	}
	if b.Incident.ID != v.IncidentID || b.Incident.Phase != store.IncidentRecovered {
		t.Errorf("demo incident = %q/%q, verdict id %q", b.Incident.ID, b.Incident.Phase, v.IncidentID)
	}
	if b.Manifest.CreatedAt != opts.CreatedAt {
		t.Errorf("manifest created_at = %v, want %v", b.Manifest.CreatedAt, opts.CreatedAt)
	}
	if b.Manifest.Host.Hostname != "" {
		t.Errorf("demo manifest names a host: %q", b.Manifest.Host.Hostname)
	}
	if b.Manifest.Tool != opts.Tool || b.Manifest.Redacted {
		t.Errorf("demo manifest tool/redacted = %q/%v", b.Manifest.Tool, b.Manifest.Redacted)
	}
	if !b.HasCapture || len(b.Packets) != 8 {
		t.Errorf("demo capture: has=%v packets=%d, want true/8", b.HasCapture, len(b.Packets))
	}
	if len(b.Report) == 0 || !bytes.Contains(b.Report, []byte("Upstream blackhole")) && !bytes.Contains(b.Report, []byte("beyond the router")) {
		t.Errorf("demo report does not explain the verdict (%d bytes)", len(b.Report))
	}
	// Replay from the bundle tells the same story.
	rep := NewReplay(b)
	if len(rep.Steps()) != len(b.Events) {
		t.Errorf("replay steps = %d, want %d", len(rep.Steps()), len(b.Events))
	}
	states := rep.StatesAt(b.Events[len(b.Events)-1].At)
	byLayer := map[string]string{}
	for _, s := range states {
		byLayer[s.Layer] = s.State
	}
	if byLayer["internet"] != StateDown {
		t.Errorf("internet state at end of demo = %q, want down (states: %v)", byLayer["internet"], byLayer)
	}
	if byLayer["gateway"] != StateUp {
		t.Errorf("gateway state at end of demo = %q, want up", byLayer["gateway"])
	}
}

func TestDemoBundleRedactsCleanly(t *testing.T) {
	_, b, opts := buildDemoBundle(t)
	red, err := Redact(b, RedactOptions{Host: opts.Host})
	if err != nil {
		t.Fatalf("redact demo: %v", err)
	}
	redOpts := opts
	redOpts.Redacted = true
	redOpts.Notes = nil
	report, err := ReportHTML(red, redOpts)
	if err != nil {
		t.Fatalf("redacted demo report: %v", err)
	}
	red.Report = report
	var buf bytes.Buffer
	if err := Write(&buf, red, redOpts); err != nil {
		t.Fatalf("write redacted demo: %v", err)
	}
	back, err := Read(bytes.NewReader(buf.Bytes()), int64(buf.Len()), Limits{})
	if err != nil {
		t.Fatalf("read redacted demo: %v", err)
	}
	if !back.Manifest.Redacted {
		t.Error("redacted demo manifest says redacted=false")
	}
	all := string(back.Report)
	for _, ev := range back.Events {
		evJSON, _ := json.Marshal(ev)
		all += string(evJSON)
	}
	for _, secret := range []string{"192.168.1.42", "192.168.1.1", "aa:bb:cc:dd:ee:ff", "portal.example.com", "example.com"} {
		if strings.Contains(all, secret) {
			t.Errorf("redacted demo still contains %q", secret)
		}
	}
}
