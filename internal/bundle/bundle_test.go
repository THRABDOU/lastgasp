package bundle

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lanpus/lastgasp/internal/capture"
	"github.com/lanpus/lastgasp/internal/event"
	"github.com/lanpus/lastgasp/internal/store"
)

// --- fixtures ------------------------------------------------------------------

func testIncident() store.Incident {
	verdict := `{"broken_layer":"link","status":"broken","confidence":"high",` +
		`"verdict":"Most likely the link is down.","evidence":[{"at":"2026-01-02T15:04:05Z",` +
		`"layer":"link","kind":"link.state","detail":"carrier lost","ref":"ev-1"}],` +
		`"ruled_out":["address"],"next_step":"Check the cable.","coverage_gap":false}`
	return store.Incident{
		ID:            "inc-1767366245000-link",
		Kind:          store.KindOutage,
		Layer:         "link",
		Phase:         store.IncidentRecovered,
		StartedAt:     time.UnixMilli(1767366245000).UTC(),
		DropStartedAt: time.UnixMilli(1767366245000).UTC(),
		LastFailureAt: time.UnixMilli(1767366250000).UTC(),
		EndedAt:       time.UnixMilli(1767366250000).UTC(),
		ClosedAt:      time.UnixMilli(1767366280000).UTC(),
		Drops:         1,
		WindowFrom:    time.UnixMilli(1767366245000).UTC(),
		WindowTo:      time.UnixMilli(1767366250000).UTC(),
		Network:       "eth0|192.168.1.1|aa:bb:cc:dd:ee:ff",
		Verdict:       json.RawMessage(verdict),
	}
}

func testEvents() []event.Event {
	return []event.Event{
		{
			At:    time.UnixMilli(1767366245000).UTC(),
			Iface: "eth0",
			Layer: event.LayerLink,
			Kind:  event.KindLinkState,
			Data:  map[string]any{"up": false, "carrier": false},
		},
		{
			At:    time.UnixMilli(1767366246000).UTC(),
			Iface: "eth0",
			Layer: event.LayerInternet,
			Kind:  event.KindProbeFail,
			Data: map[string]any{
				"layer": "internet", "role": "internet", "proto": "tcp",
				"target": "1.1.1.1:443", "ok": false, "error": "timeout",
			},
		},
	}
}

func testPacket() capture.Packet {
	// Ethernet + IPv4 + UDP + DNS query for secret.example.com.
	payload := []byte{
		0x45, 0x00, 0x00, 0x3c, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00,
		192, 168, 1, 42,
		192, 168, 1, 1,
		0xd4, 0x30, 0x00, 0x35, 0x00, 0x22, 0x00, 0x00,
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x06, 's', 'e', 'c', 'r', 'e', 't',
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm',
		0x00, 0x00, 0x01, 0x00, 0x01,
	}
	frame := make([]byte, 14+len(payload))
	copy(frame[0:6], []byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55})
	copy(frame[6:12], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	frame[12] = 0x08
	frame[13] = 0x00
	copy(frame[14:], payload)
	return capture.Packet{
		At:      time.UnixMilli(1767366244000).UTC(),
		Data:    frame,
		OrigLen: len(frame),
		Iface:   "eth0",
		Note:    "dns",
	}
}

// --- round trip ----------------------------------------------------------------

func TestWriteReadRoundTrip(t *testing.T) {
	packet := testPacket()
	packet.Profile = "full profile"
	b := &Bundle{
		Incident:   testIncident(),
		Events:     testEvents(),
		Packets:    []capture.Packet{packet},
		HasCapture: true,
	}
	opts := Options{Tool: "lastgasp test", Host: HostInfo{Hostname: "pi", OS: "linux"}}
	report, err := ReportHTML(b, opts)
	if err != nil {
		t.Fatalf("ReportHTML: %v", err)
	}
	b.Report = report

	var buf bytes.Buffer
	if err := Write(&buf, b, opts); err != nil {
		t.Fatalf("Write: %v", err)
	}
	back, err := Read(bytes.NewReader(buf.Bytes()), int64(buf.Len()), Limits{})
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if back.Incident.ID != b.Incident.ID {
		t.Fatalf("incident id = %q, want %q", back.Incident.ID, b.Incident.ID)
	}
	if len(back.Events) != len(b.Events) {
		t.Fatalf("read %d events, want %d", len(back.Events), len(b.Events))
	}
	if len(back.Packets) != 1 {
		t.Fatalf("read %d packets, want 1", len(back.Packets))
	}
	if !bytes.Equal(back.Packets[0].Data, b.Packets[0].Data) {
		t.Fatal("the packet changed on the way through the bundle")
	}
	if back.Packets[0].Profile != packet.Profile || back.Packets[0].Iface != packet.Iface {
		t.Fatal("capture profile or interface lost in the bundle")
	}
	if len(back.Report) == 0 {
		t.Fatal("the report is missing")
	}
	if back.Manifest.Format != Format {
		t.Fatalf("manifest format = %q", back.Manifest.Format)
	}
	if len(back.Manifest.Files) != 4 {
		t.Fatalf("the manifest lists %d files, want 4", len(back.Manifest.Files))
	}
	for _, f := range back.Manifest.Files {
		if f.SHA256 == "" || f.Bytes == 0 {
			t.Fatalf("file %s has no hash or no size", f.Name)
		}
	}
}

func TestReadRejectsAnUnknownFormat(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	fw, _ := zw.Create(EntryManifest)
	fw.Write([]byte(`{"format":"lastgasp.bundle.v99"}`))
	zw.Close()
	if _, err := Read(bytes.NewReader(buf.Bytes()), int64(buf.Len()), Limits{}); err == nil {
		t.Fatal("an unknown format was accepted")
	}
}

func TestReadRejectsAHashMismatch(t *testing.T) {
	b := &Bundle{Incident: testIncident(), Events: testEvents()}
	opts := Options{}
	var buf bytes.Buffer
	if err := Write(&buf, b, opts); err != nil {
		t.Fatalf("Write: %v", err)
	}
	// Rewrite the archive with one byte changed in the incident.
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatalf("zip: %v", err)
	}
	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	for _, f := range zr.File {
		rc, _ := f.Open()
		data := make([]byte, f.UncompressedSize64)
		rc.Read(data)
		rc.Close()
		if f.Name == EntryIncident {
			data = append(data, ' ')
		}
		fw, _ := zw.Create(f.Name)
		fw.Write(data)
	}
	zw.Close()
	if _, err := Read(bytes.NewReader(out.Bytes()), int64(out.Len()), Limits{}); err == nil {
		t.Fatal("a bundle with a changed file was accepted")
	}
}

func TestReadRejectsAnUnsafeEntryName(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	fw, _ := zw.Create(EntryManifest)
	fw.Write([]byte(`{"format":"lastgasp.bundle.v1"}`))
	evil, _ := zw.Create("../escape.txt")
	evil.Write([]byte("gotcha"))
	zw.Close()
	if _, err := Read(bytes.NewReader(buf.Bytes()), int64(buf.Len()), Limits{}); err == nil {
		t.Fatal("a bundle with an unsafe entry name was accepted")
	}
}

func TestReadRejectsAZipBomb(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	fw, _ := zw.Create(EntryEvents)
	// 4 MiB of zeros compress to a few kilobytes.
	fw.Write(make([]byte, 4<<20))
	zw.Close()
	_, err := Read(bytes.NewReader(buf.Bytes()), int64(buf.Len()), Limits{MaxRatio: 10, MaxFileBytes: 8 << 20})
	if err == nil {
		t.Fatal("a zip bomb was accepted")
	}
	if !strings.Contains(err.Error(), "compressed") {
		t.Fatalf("the error does not mention the compression ratio: %v", err)
	}
}

func TestReadRejectsAnOversizedFile(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	fw, _ := zw.Create(EntryEvents)
	fw.Write(make([]byte, 1<<20))
	zw.Close()
	if _, err := Read(bytes.NewReader(buf.Bytes()), int64(buf.Len()), Limits{MaxFileBytes: 1024}); err == nil {
		t.Fatal("an oversized file was accepted")
	}
}

// --- redaction -----------------------------------------------------------------

// zipText returns every entry of a bundle as text.
func zipText(t *testing.T, data []byte) map[string]string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("zip: %v", err)
	}
	out := map[string]string{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s: %v", f.Name, err)
		}
		var buf bytes.Buffer
		buf.ReadFrom(rc)
		rc.Close()
		out[f.Name] = buf.String()
	}
	return out
}

func TestRedactedBundleLeaksNothing(t *testing.T) {
	packet := testPacket()
	packet.Iface = "PrivateAdapter"
	b := &Bundle{
		Incident:   testIncident(),
		Events:     testEvents(),
		Packets:    []capture.Packet{packet},
		HasCapture: true,
	}
	opts := Options{Tool: "lastgasp test", Host: HostInfo{Hostname: "my-pi", OS: "linux"}}
	report, err := ReportHTML(b, opts)
	if err != nil {
		t.Fatalf("ReportHTML: %v", err)
	}
	b.Report = report

	redacted, err := Redact(b, RedactOptions{
		Host:  HostInfo{Hostname: "my-pi"},
		Extra: []string{"MySecretWiFi"},
	})
	if err != nil {
		t.Fatalf("Redact: %v", err)
	}
	report, err = ReportHTML(redacted, redactedOpts(opts))
	if err != nil {
		t.Fatalf("ReportHTML: %v", err)
	}
	redacted.Report = report
	redacted.Manifest.Redacted = true

	var buf bytes.Buffer
	if err := Write(&buf, redacted, redactedOpts(opts)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	entries := zipText(t, buf.Bytes())

	secrets := []string{
		"PrivateAdapter",
		"my-pi",
		"MySecretWiFi",
		"aa:bb:cc:dd:ee:ff",
		"192.168.1.42",
		"192.168.1.1",
		"secret.example.com",
		"secret",
	}
	for name, content := range entries {
		for _, secret := range secrets {
			if strings.Contains(content, secret) {
				t.Fatalf("%s still contains %q", name, secret)
			}
		}
	}
	// The report must still be a report.
	if !strings.Contains(entries[EntryReport], "LastGasp incident") {
		t.Fatal("the report lost its heading")
	}
	// The capture must still be a capture.
	back, err := Read(bytes.NewReader(buf.Bytes()), int64(buf.Len()), Limits{})
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if len(back.Packets) != 1 {
		t.Fatalf("the redacted bundle has %d packets, want 1", len(back.Packets))
	}
	if !strings.Contains(string(back.Packets[0].Data), "\x06") {
		t.Fatal("the DNS label was removed instead of replaced")
	}
}

// redactedOpts returns the options a redacted report is rendered with: the
// host name is gone.
func redactedOpts(opts Options) Options {
	opts.Host.Hostname = ""
	opts.Redacted = true
	return opts
}

func TestUnredactedBundleKeepsTheSecrets(t *testing.T) {
	b := &Bundle{
		Incident:   testIncident(),
		Events:     testEvents(),
		Packets:    []capture.Packet{testPacket()},
		HasCapture: true,
	}
	opts := Options{}
	report, err := ReportHTML(b, opts)
	if err != nil {
		t.Fatalf("ReportHTML: %v", err)
	}
	b.Report = report
	var buf bytes.Buffer
	if err := Write(&buf, b, opts); err != nil {
		t.Fatalf("Write: %v", err)
	}
	entries := zipText(t, buf.Bytes())
	if !strings.Contains(entries[EntryIncident], "aa:bb:cc:dd:ee:ff") {
		t.Fatal("the unredacted bundle lost the gateway MAC")
	}
}

// --- report --------------------------------------------------------------------

func TestReportIsSelfContained(t *testing.T) {
	b := &Bundle{
		Incident:   testIncident(),
		Events:     testEvents(),
		Packets:    []capture.Packet{testPacket()},
		HasCapture: true,
	}
	report, err := ReportHTML(b, Options{Host: HostInfo{Hostname: "pi"}})
	if err != nil {
		t.Fatalf("ReportHTML: %v", err)
	}
	html := string(report)
	for _, bad := range []string{"http://", "https://", "<script", "src=\""} {
		if strings.Contains(html, bad) {
			t.Fatalf("the report is not self-contained: it contains %q", bad)
		}
	}
	if !strings.Contains(html, "Most likely the link is down.") {
		t.Fatal("the report does not carry the verdict")
	}
}

// --- replay --------------------------------------------------------------------

func TestReplayScrubsToAMoment(t *testing.T) {
	b := &Bundle{
		Incident:   testIncident(),
		Events:     testEvents(),
		Packets:    []capture.Packet{testPacket()},
		HasCapture: true,
	}
	r := NewReplay(b)
	if len(r.Steps()) != 2 {
		t.Fatalf("the replay has %d steps, want 2", len(r.Steps()))
	}
	states := r.StatesAt(time.UnixMilli(1767366246000).UTC())
	if len(states) != 6 {
		t.Fatalf("the ladder has %d layers, want 6", len(states))
	}
	if states[0].State != StateDown {
		t.Fatalf("the link state is %q, want %q", states[0].State, StateDown)
	}
	if states[3].State != StateDown {
		t.Fatalf("the internet state is %q, want %q", states[3].State, StateDown)
	}
	if states[5].State != StateUnknown {
		t.Fatalf("the app state is %q, want %q", states[5].State, StateUnknown)
	}
	pkts := r.PacketsAround(time.UnixMilli(1767366244000).UTC(), time.Minute)
	if len(pkts) != 1 {
		t.Fatalf("the window holds %d packets, want 1", len(pkts))
	}
}

func TestWriteFileAndReadFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "case.gasp")
	b := &Bundle{Incident: testIncident(), Events: testEvents()}
	if err := WriteFile(path, b, Options{}); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("stat: %v", err)
	}
	back, err := ReadFile(path, Limits{})
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if back.Incident.ID != b.Incident.ID {
		t.Fatalf("incident id = %q", back.Incident.ID)
	}
}
