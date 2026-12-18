package cli

import (
	"archive/zip"
	"bytes"
	"context"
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

// dnsFrame builds an Ethernet frame with a DNS query for name.
func dnsFrame(name string, srcIP [4]byte, srcMAC [6]byte) []byte {
	q := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
	for _, label := range strings.Split(name, ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0x00, 0x00, 0x01, 0x00, 0x01)
	udp := make([]byte, 8)
	udp[0], udp[1] = 0xd4, 0x30
	udp[2], udp[3] = 0x00, 0x35
	udp[4] = byte((8 + len(q)) >> 8)
	udp[5] = byte(8 + len(q))
	ip := make([]byte, 20)
	ip[0] = 0x45
	ip[2] = byte((20 + len(udp) + len(q)) >> 8)
	ip[3] = byte(20 + len(udp) + len(q))
	ip[8] = 64
	ip[9] = 17
	copy(ip[12:16], srcIP[:])
	copy(ip[16:20], []byte{192, 168, 1, 1})
	payload := append(append(ip, udp...), q...)
	frame := make([]byte, 14+len(payload))
	copy(frame[0:6], []byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55})
	copy(frame[6:12], srcMAC[:])
	frame[12], frame[13] = 0x08, 0x00
	copy(frame[14:], payload)
	return frame
}

// phase4Store writes an incident, its events and its capture into a database
// and returns the database path and the capture path.
func phase4Store(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "lastgasp.db")
	s, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	now := time.Unix(1767366245, 0).UTC()
	inc := incidentFixture(now)
	inc.Network = "eth0|192.168.1.1|aa:bb:cc:dd:ee:ff"
	if err := s.UpsertIncident(context.Background(), inc); err != nil {
		t.Fatalf("upsert incident: %v", err)
	}
	s.Append(event.New(now.Add(-30*time.Second), "eth0", event.LayerLink, event.KindLinkState, map[string]any{
		"up": false, "carrier": false,
	}))
	s.Append(event.New(now.Add(-20*time.Second), "eth0", event.LayerInternet, event.KindProbeFail, map[string]any{
		"layer": "internet", "role": "internet", "proto": "tcp", "target": "1.1.1.1:443",
		"ok": false, "error": "timeout",
	}))
	if _, err := s.Flush(context.Background()); err != nil {
		t.Fatalf("flush: %v", err)
	}

	frame := dnsFrame("secret.example.com", [4]byte{192, 168, 1, 42}, [6]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	capturePath := filepath.Join(dir, "capture.pcapng")
	f, err := os.Create(capturePath)
	if err != nil {
		t.Fatalf("create capture: %v", err)
	}
	pkts := []capture.Packet{{
		At:      now.Add(-40 * time.Second),
		Data:    frame,
		OrigLen: len(frame),
		Iface:   "eth0",
		Note:    "dns",
	}}
	if err := capture.WritePcapng(f, pkts, capture.PcapngOptions{Interface: "eth0"}); err != nil {
		t.Fatalf("write capture: %v", err)
	}
	f.Close()

	if err := s.UpsertEvidence(context.Background(), store.Evidence{
		IncidentID: inc.ID,
		Kind:       store.EvidenceCapture,
		Path:       capturePath,
		Bytes:      1,
		From:       now.Add(-2 * time.Minute),
		To:         now.Add(2 * time.Minute),
		Packets:    1,
		CreatedAt:  now,
	}); err != nil {
		t.Fatalf("upsert evidence: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
	return dbPath, capturePath
}

// --- tests --------------------------------------------------------------------

func TestHelpListsPhaseFourCommands(t *testing.T) {
	out, err := runCLI("--help")
	if err != nil {
		t.Fatalf("--help: %v", err)
	}
	for _, cmd := range []string{"export", "open"} {
		if !strings.Contains(out, "  "+cmd+" ") {
			t.Errorf("root help missing command %q:\n%s", cmd, out)
		}
	}
}

func TestExportWritesABundle(t *testing.T) {
	dbPath, _ := phase4Store(t)
	dir := t.TempDir()
	outPath := filepath.Join(dir, "case.gasp")
	out, err := runCLI("export", "inc-1766000000000-internet", "--db", dbPath, "--out", outPath)
	if err != nil {
		t.Fatalf("export: %v (%s)", err, out)
	}
	if !strings.Contains(out, "wrote "+outPath) {
		t.Fatalf("unexpected output: %s", out)
	}
	if _, err := os.Stat(outPath); err != nil {
		t.Fatalf("the bundle was not written: %v", err)
	}
	entries := bundleEntries(t, outPath)
	for _, name := range []string{"manifest.json", "incident.json", "events.jsonl", "capture.pcapng", "report.html"} {
		if _, ok := entries[name]; !ok {
			t.Fatalf("the bundle has no %s", name)
		}
	}
}

func TestExportRedactLeaksNothing(t *testing.T) {
	dbPath, _ := phase4Store(t)
	outPath := filepath.Join(t.TempDir(), "case.gasp")
	out, err := runCLI("export", "inc-1766000000000-internet", "--db", dbPath, "--out", outPath, "--redact")
	if err != nil {
		t.Fatalf("export: %v (%s)", err, out)
	}
	entries := bundleEntries(t, outPath)
	for _, secret := range []string{"secret.example.com", "192.168.1.42", "aa:bb:cc:dd:ee:ff"} {
		for name, content := range entries {
			if strings.Contains(content, secret) {
				t.Fatalf("%s still contains %q", name, secret)
			}
		}
	}
}

func TestExportUnknownIncidentIsAUsageError(t *testing.T) {
	dbPath, _ := phase4Store(t)
	_, err := runCLI("export", "no-such-incident", "--db", dbPath, "--out", filepath.Join(t.TempDir(), "x.gasp"))
	if err == nil {
		t.Fatal("exporting an unknown incident succeeded")
	}
	if code := exitCodeOf(t, err); code != ExitUsage {
		t.Fatalf("exit code = %d, want %d", code, ExitUsage)
	}
}

func TestOpenReplaysTheBundle(t *testing.T) {
	dbPath, _ := phase4Store(t)
	outPath := filepath.Join(t.TempDir(), "case.gasp")
	if _, err := runCLI("export", "inc-1766000000000-internet", "--db", dbPath, "--out", outPath); err != nil {
		t.Fatalf("export: %v", err)
	}
	out, err := runCLI("open", outPath, "--color", "never")
	if err != nil {
		t.Fatalf("open: %v (%s)", err, out)
	}
	for _, want := range []string{"Bundle inc-1766000000000-internet", "Verdict", "Timeline", "link.state", "probe.fail"} {
		if !strings.Contains(out, want) {
			t.Errorf("the replay does not mention %q:\n%s", want, out)
		}
	}
}

func TestOpenScrubsToAMoment(t *testing.T) {
	dbPath, _ := phase4Store(t)
	outPath := filepath.Join(t.TempDir(), "case.gasp")
	if _, err := runCLI("export", "inc-1766000000000-internet", "--db", dbPath, "--out", outPath); err != nil {
		t.Fatalf("export: %v", err)
	}
	out, err := runCLI("open", outPath, "--color", "never", "--at", "2026-01-01T12:00:00Z")
	if err != nil {
		t.Fatalf("open: %v (%s)", err, out)
	}
	if !strings.Contains(out, "At 2026-01-01T12:00:00Z") {
		t.Errorf("the replay does not show the moment:\n%s", out)
	}
	for _, layer := range []string{"link", "address", "gateway", "internet", "dns", "app"} {
		if !strings.Contains(out, layer) {
			t.Errorf("the ladder does not show %q:\n%s", layer, out)
		}
	}
}

func TestOpenJSONIsMachineReadable(t *testing.T) {
	dbPath, _ := phase4Store(t)
	outPath := filepath.Join(t.TempDir(), "case.gasp")
	if _, err := runCLI("export", "inc-1766000000000-internet", "--db", dbPath, "--out", outPath); err != nil {
		t.Fatalf("export: %v", err)
	}
	out, err := runCLI("open", outPath, "--json")
	if err != nil {
		t.Fatalf("open: %v (%s)", err, out)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("the replay is not JSON: %v\n%s", err, out)
	}
	if payload["schema"] != "lastgasp.replay.v1" {
		t.Fatalf("unexpected schema %v", payload["schema"])
	}
}

func TestOpenRejectsGarbage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "broken.gasp")
	if err := os.WriteFile(path, []byte("this is not a bundle"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	_, err := runCLI("open", path)
	if err == nil {
		t.Fatal("opening a broken bundle succeeded")
	}
	if code := exitCodeOf(t, err); code != ExitUsage {
		t.Fatalf("exit code = %d, want %d", code, ExitUsage)
	}
}

func TestOpenWritesTheHTMLReport(t *testing.T) {
	dbPath, _ := phase4Store(t)
	outPath := filepath.Join(t.TempDir(), "case.gasp")
	if _, err := runCLI("export", "inc-1766000000000-internet", "--db", dbPath, "--out", outPath); err != nil {
		t.Fatalf("export: %v", err)
	}
	htmlPath := filepath.Join(t.TempDir(), "report.html")
	out, err := runCLI("open", outPath, "--html", htmlPath)
	if err != nil {
		t.Fatalf("open: %v (%s)", err, out)
	}
	data, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	if !bytes.Contains(data, []byte("<!doctype html>")) {
		t.Fatal("the report is not HTML")
	}
}

// bundleEntries reads every entry of a bundle as text.
func bundleEntries(t *testing.T, path string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read bundle: %v", err)
	}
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
