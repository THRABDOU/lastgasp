//go:build linux

package lab

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/lanpus/lastgasp/internal/capture"
	"github.com/lanpus/lastgasp/internal/daemon"
	"github.com/lanpus/lastgasp/internal/store"
)

// TestLabCaptureFlightRecorder is the Phase 4 exit gate on a real Linux
// kernel: the privileged packet socket captures real frames in a network
// namespace, an incident freezes the packets of its window into a pcapng with
// a recorded hash, the bundle exported from it replays unprivileged, and the
// redacted bundle leaks none of the lab's addresses or names.
func TestLabCaptureFlightRecorder(t *testing.T) {
	l := newLab(t)
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "lastgasp.db")
	evDir := filepath.Join(dir, "evidence")
	p := l.startServeExtra(t, dbPath,
		"--capture",
		"--capture-iface", "lgc0",
		"--capture-profile", "minimal",
		"--capture-dir", evDir,
		"--capture-ring-bytes", "4194304",
		"--capture-after", "3s",
	)
	t.Logf("serve API at %s, capture evidence in %s", p.api, evDir)

	// --- the ring fills with real traffic ----------------------------------
	// Wait until the daemon has probed the gateway (so ARP has resolved its
	// MAC) as well as for the capture ring to hold real frames.
	st := waitStatus(t, 30*time.Second, "the flight recorder to keep real packets in its ring and the gateway to resolve",
		func() (daemon.Status, int) { return l.status(t, p.api) },
		func(s daemon.Status) bool {
			if s.Capture == nil || !s.Capture.Enabled || !s.Capture.Running ||
				s.Capture.Interface != "lgc0" || s.Capture.Profile != "minimal" ||
				s.Capture.Ring.Kept < 5 || s.Capture.Errors != 0 {
				return false
			}
			for _, n := range s.Networks {
				if n.Iface == "lgc0" && n.GatewayIP == gatewayIP && n.GatewayMAC != "" {
					return true
				}
			}
			return false
		})
	t.Logf("capture ring: seen=%d kept=%d filtered=%d bytes=%d packets=%d segments=%d",
		st.Capture.Ring.Seen, st.Capture.Ring.Kept, st.Capture.Ring.Filtered,
		st.Capture.Ring.Bytes, st.Capture.Ring.Packets, st.Capture.Ring.Segments)
	if st.Capture.Ring.Seen < st.Capture.Ring.Kept {
		t.Errorf("ring kept %d of %d seen frames", st.Capture.Ring.Kept, st.Capture.Ring.Seen)
	}
	if st.Capture.Ring.Oldest.IsZero() || st.Capture.Ring.Newest.IsZero() {
		t.Errorf("ring has no time bounds: %+v", st.Capture.Ring)
	}

	gwMAC := ""
	for _, n := range st.Networks {
		if n.Iface == "lgc0" && n.GatewayIP == gatewayIP && n.GatewayMAC != "" {
			gwMAC = n.GatewayMAC
		}
	}
	if gwMAC == "" {
		t.Fatalf("the lab did not observe the gateway MAC (networks: %+v)", st.Networks)
	}

	// --- a real incident freezes its window -------------------------------
	l.ip(l.nsClient, "link", "set", "lgc0", "down")
	inc := l.waitIncidents(t, p.api, 30*time.Second, "a link incident", func(inc store.Incident) bool {
		return inc.Layer == "link" && inc.Phase == store.IncidentOpen
	})
	t.Logf("incident open: %s", inc.ID)

	l.ip(l.nsClient, "link", "set", "lgc0", "up")
	l.ip(l.nsClient, "route", "replace", "192.168.1.0/24", "dev", "lgc0", "src", "192.168.1.42")
	l.ip(l.nsClient, "route", "replace", "default", "via", gatewayIP, "dev", "lgc0")

	closed := l.waitIncidents(t, p.api, 90*time.Second, "the incident to recover and freeze its capture",
		func(got store.Incident) bool {
			return got.ID == inc.ID && got.Phase == store.IncidentRecovered
		})
	t.Logf("incident recovered: %s", closed.ID)

	waitStatus(t, 20*time.Second, "the frozen capture file to be written",
		func() (daemon.Status, int) { return l.status(t, p.api) },
		func(s daemon.Status) bool {
			return s.Capture != nil && s.Capture.Files >= 1
		})

	// Stop the daemon before reading the database.
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM serve: %v", err)
	}
	if err := p.wait(t, 10*time.Second); err != nil {
		t.Fatalf("serve exit after SIGTERM: %v\nstderr:\n%s", err, p.stderr.String())
	}

	// --- the evidence row and the pcapng on disk ---------------------------
	ro, err := store.OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("open lab db read-only: %v", err)
	}
	rows, err := ro.EvidenceForIncident(t.Context(), inc.ID)
	ro.Close()
	if err != nil {
		t.Fatalf("EvidenceForIncident: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("evidence rows for %s = %d, want 1: %+v", inc.ID, len(rows), rows)
	}
	ev := rows[0]
	if !ev.To.Equal(closed.ClosedAt.Add(3 * time.Second)) {
		t.Fatalf("expected the full follow-up period after closure, got %s to %s", closed.ClosedAt, ev.To)
	}
	if ev.Kind != store.EvidenceCapture || ev.SHA256 == "" || ev.Bytes == 0 || ev.Packets == 0 {
		t.Fatalf("evidence row looks incomplete: %+v", ev)
	}
	data, err := os.ReadFile(ev.Path)
	if err != nil {
		t.Fatalf("read frozen capture %s: %v", ev.Path, err)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != ev.SHA256 {
		t.Errorf("frozen capture hash = %s, row says %s", got, ev.SHA256)
	}
	if int64(len(data)) != ev.Bytes {
		t.Errorf("frozen capture is %d bytes, row says %d", len(data), ev.Bytes)
	}
	frozen, err := capture.ReadPcapng(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("the frozen capture is not a readable pcapng: %v", err)
	}
	if len(frozen) == 0 {
		t.Fatal("the frozen capture holds no packets")
	}
	// The window opens before the incident: the pcapng must show traffic
	// from before the failure, which is the whole point of a recorder.
	preIncident := 0
	for _, pkt := range frozen {
		if pkt.At.Before(inc.StartedAt) {
			preIncident++
		}
	}
	if preIncident == 0 {
		t.Errorf("the frozen capture of %s has no packet before the incident started at %s",
			inc.ID, inc.StartedAt)
	}
	t.Logf("frozen capture: %d packets in %d bytes, %d before the incident started",
		len(frozen), len(data), preIncident)

	// --- export and replay, unprivileged -----------------------------------
	casePath := filepath.Join(dir, "case.gasp")
	out, exit := l.cliInClient(t, "export", inc.ID, "--db", dbPath, "--out", casePath)
	if exit != 0 {
		t.Fatalf("export exit = %d\n%s", exit, out)
	}
	if _, err := os.Stat(casePath); err != nil {
		t.Fatalf("the bundle was not written: %v", err)
	}
	out, exit = l.cliInClient(t, "open", casePath, "--color", "never")
	if exit != 0 {
		t.Fatalf("open exit = %d\n%s", exit, out)
	}
	for _, want := range []string{"Verdict", "status:", "Timeline"} {
		if !strings.Contains(out, want) {
			t.Errorf("the replay does not mention %q:\n%s", want, out)
		}
	}
	out, exit = l.cliInClient(t, "open", casePath, "--json")
	if exit != 0 {
		t.Fatalf("open --json exit = %d\n%s", exit, out)
	}
	var replayed struct {
		Schema  string `json:"schema"`
		Packets []any  `json:"packets"`
	}
	if err := json.Unmarshal([]byte(out), &replayed); err != nil {
		t.Fatalf("open --json did not print one JSON document: %v\n%s", err, out)
	}
	if replayed.Schema != "lastgasp.replay.v1" || len(replayed.Packets) == 0 {
		t.Errorf("replay = schema %q with %d packets", replayed.Schema, len(replayed.Packets))
	}

	// The bundle carries the capture and a self-contained report.
	entries := readZip(t, casePath)
	for _, name := range []string{"manifest.json", "incident.json", "events.jsonl", "capture.pcapng", "report.html"} {
		if _, ok := entries[name]; !ok {
			t.Errorf("the bundle has no %s", name)
		}
	}
	if html := string(entries["report.html"]); !strings.Contains(html, "<!doctype html>") || !strings.Contains(html, "LastGasp incident") {
		t.Errorf("the report is not an HTML incident report (first 200 bytes: %.200q)", html)
	}

	// --- the redacted export leaks nothing ----------------------------------
	redactedPath := filepath.Join(dir, "case-redacted.gasp")
	out, exit = l.cliInClient(t, "export", inc.ID, "--db", dbPath, "--out", redactedPath, "--redact")
	if exit != 0 {
		t.Fatalf("export --redact exit = %d\n%s", exit, out)
	}
	red := readZip(t, redactedPath)
	secrets := []string{
		gwMAC,
		"192.168.1.42",
		"192.168.1.1",
		"203.0.113.10",
		"203.0.113.11",
		"203.0.113.54",
		"lab.test",
	}
	for name, content := range red {
		for _, secret := range secrets {
			if bytes.Contains(content, []byte(secret)) {
				t.Errorf("redacted %s still contains %q", name, secret)
			}
		}
	}
	rFrozen, err := capture.ReadPcapng(bytes.NewReader(red["capture.pcapng"]))
	if err != nil {
		t.Fatalf("the redacted capture is not a readable pcapng: %v", err)
	}
	if len(rFrozen) == 0 {
		t.Error("the redacted capture holds no packets")
	}
	// The replay of a redacted bundle still works.
	out, exit = l.cliInClient(t, "open", redactedPath, "--json", "--at", inc.StartedAt.Format(time.RFC3339))
	if exit != 0 {
		t.Fatalf("open redacted --json exit = %d\n%s", exit, out)
	}
	if !json.Valid([]byte(out)) {
		t.Fatalf("open redacted --json did not print one JSON document:\n%s", out)
	}
}

// readZip returns every entry of a zip file as raw bytes.
func readZip(t *testing.T, path string) map[string][]byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("read %s as zip: %v", path, err)
	}
	out := make(map[string][]byte, len(zr.File))
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s in %s: %v", f.Name, path, err)
		}
		var buf bytes.Buffer
		if _, err := buf.ReadFrom(rc); err != nil {
			rc.Close()
			t.Fatalf("read %s in %s: %v", f.Name, path, err)
		}
		rc.Close()
		out[f.Name] = buf.Bytes()
	}
	return out
}
