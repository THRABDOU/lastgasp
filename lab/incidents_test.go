//go:build linux

package lab

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/lanpus/lastgasp/internal/daemon"
	"github.com/lanpus/lastgasp/internal/diagnose"
	"github.com/lanpus/lastgasp/internal/store"
)

// cliInClient runs the real lastgasp binary inside the client namespace and
// returns its stdout and exit code. A non-zero exit is not fatal: `show`
// exits 2 when the verdict says a layer is broken, which is the contract.
func (l *lab) cliInClient(t *testing.T, args ...string) (string, int) {
	t.Helper()
	full := append([]string{"netns", "exec", l.nsClient, l.binary}, args...)
	cmd := exec.Command("ip", full...)
	cmd.Env = append(os.Environ(), "LASTGASP_RESOLV_CONF="+l.resolv)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	exit := 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("run lastgasp %s: %v\nstderr:\n%s", strings.Join(args, " "), err, stderr.String())
		}
		exit = ee.ExitCode()
	}
	return stdout.String(), exit
}

// incidentsJSON asks the running daemon for its incident list, through the
// same CLI a user would use.
func (l *lab) incidentsJSON(t *testing.T, addr string) []store.Incident {
	t.Helper()
	out, exit := l.cliInClient(t, "incidents", "--addr", addr, "--json")
	if exit != 0 {
		t.Fatalf("incidents exit = %d\n%s", exit, out)
	}
	var payload struct {
		Schema    string           `json:"schema"`
		Incidents []store.Incident `json:"incidents"`
	}
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("incidents did not print one JSON document: %v\n%s", err, out)
	}
	if payload.Schema != "lastgasp.incidents.v1" {
		t.Fatalf("incidents schema = %q", payload.Schema)
	}
	return payload.Incidents
}

// showJSON asks the running daemon for one incident, through the same CLI a
// user would use.
func (l *lab) showJSON(t *testing.T, addr, id string) store.Incident {
	t.Helper()
	out, exit := l.cliInClient(t, "show", id, "--addr", addr, "--json")
	if exit != 0 && exit != 2 && exit != 1 {
		t.Fatalf("show exit = %d\n%s", exit, out)
	}
	var payload struct {
		Schema   string         `json:"schema"`
		Incident store.Incident `json:"incident"`
	}
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("show did not print one JSON document (exit %d): %v\n%s", exit, err, out)
	}
	if payload.Schema != "lastgasp.incident.v1" {
		t.Fatalf("show schema = %q", payload.Schema)
	}
	return payload.Incident
}

// waitIncidents polls the daemon's incident list until it holds an incident
// matching the predicate.
func (l *lab) waitIncidents(t *testing.T, addr string, timeout time.Duration, what string,
	match func(store.Incident) bool) store.Incident {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last []store.Incident
	for {
		last = l.incidentsJSON(t, addr)
		for _, inc := range last {
			if match(inc) {
				return inc
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %s; incidents: %+v", timeout, what, last)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// TestLabIncidents is the Phase 3 exit gate on a real Linux kernel: a healthy
// run records no incidents, pulling the cable opens a link incident with the
// right layer and confidence, and bringing the cable back closes it as
// recovered.
func TestLabIncidents(t *testing.T) {
	l := newLab(t)
	dbPath := filepath.Join(t.TempDir(), "lastgasp.db")
	p := l.startServe(t, dbPath)
	t.Logf("serve API at %s, db %s", p.api, dbPath)

	// --- healthy: no incidents --------------------------------------------
	waitStatus(t, 25*time.Second, "probes on every layer", func() (daemon.Status, int) {
		return l.status(t, p.api)
	}, func(s daemon.Status) bool {
		for _, layer := range []string{"gateway", "internet", "dns", "app"} {
			if s.Probes[layer].OK < 2 || s.Probes[layer].Failed != 0 {
				return false
			}
		}
		return true
	})
	if rows := l.incidentsJSON(t, p.api); len(rows) != 0 {
		t.Fatalf("a healthy run recorded incidents: %+v", rows)
	}

	// --- fault: pull the cable --------------------------------------------
	l.ip(l.nsClient, "link", "set", "lgc0", "down")

	inc := l.waitIncidents(t, p.api, 30*time.Second, "a link incident", func(inc store.Incident) bool {
		return inc.Layer == "link"
	})
	t.Logf("incident: %+v", inc)
	if inc.Kind != store.KindOutage {
		t.Errorf("incident kind = %q, want %q", inc.Kind, store.KindOutage)
	}
	if inc.Phase != store.IncidentOpen {
		t.Errorf("incident phase = %q, want %q while the cable is out", inc.Phase, store.IncidentOpen)
	}
	if inc.Drops != 1 {
		t.Errorf("drops = %d, want 1", inc.Drops)
	}

	shown := l.showJSON(t, p.api, inc.ID)
	if shown.ID != inc.ID {
		t.Errorf("show returned %q, want %q", shown.ID, inc.ID)
	}
	var v diagnose.Verdict
	if err := json.Unmarshal(shown.Verdict, &v); err != nil {
		t.Fatalf("stored verdict is not JSON: %v", err)
	}
	if v.BrokenLayer != "link" {
		t.Errorf("broken layer = %q, want link (%+v)", v.BrokenLayer, v)
	}
	if v.Status != diagnose.StatusBroken {
		t.Errorf("status = %q, want broken (%+v)", v.Status, v)
	}
	if v.Confidence != diagnose.High {
		t.Errorf("confidence = %q, want high (%+v)", v.Confidence, v)
	}
	if len(v.Evidence) == 0 {
		t.Errorf("verdict has no evidence: %+v", v)
	}
	if v.NextStep == "" {
		t.Errorf("verdict has no next step: %+v", v)
	}

	// --- recovery ----------------------------------------------------------
	l.ip(l.nsClient, "link", "set", "lgc0", "up")
	l.ip(l.nsClient, "route", "replace", "192.168.1.0/24", "dev", "lgc0", "src", "192.168.1.42")
	l.ip(l.nsClient, "route", "replace", "default", "via", gatewayIP, "dev", "lgc0")

	// The detector waits for 30 stable seconds before it calls a recovery.
	closed := l.waitIncidents(t, p.api, 90*time.Second, "the incident to recover", func(got store.Incident) bool {
		return got.ID == inc.ID && got.Phase == store.IncidentRecovered
	})
	if closed.Phase != store.IncidentRecovered {
		t.Fatalf("phase = %q, want recovered", closed.Phase)
	}
	if closed.ClosedAt.IsZero() {
		t.Errorf("closed at is zero")
	}
	if closed.CloseReason == "" {
		t.Errorf("close reason is empty")
	}
	t.Logf("recovered: %+v", closed)
}

// TestLabIncidentUnknownAfterRestart covers the rule that a window the
// recorder did not watch is never called recovered: when the daemon is killed
// with an incident open, the next run closes it as unknown with a coverage
// gap.
func TestLabIncidentUnknownAfterRestart(t *testing.T) {
	l := newLab(t)
	dbPath := filepath.Join(t.TempDir(), "lastgasp.db")
	p := l.startServe(t, dbPath)

	waitStatus(t, 25*time.Second, "probes on every layer", func() (daemon.Status, int) {
		return l.status(t, p.api)
	}, func(s daemon.Status) bool {
		return s.Probes["internet"].OK >= 2 && s.Probes["internet"].Failed == 0
	})

	l.ip(l.nsClient, "link", "set", "lgc0", "down")
	inc := l.waitIncidents(t, p.api, 30*time.Second, "a link incident", func(inc store.Incident) bool {
		return inc.Layer == "link"
	})
	t.Logf("incident open before the crash: %+v", inc)

	// Kill the daemon the hard way: no clean shutdown, no coverage interval
	// closed. The next run has to account for the hole.
	if err := p.cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatalf("SIGKILL serve: %v", err)
	}
	if err := p.wait(t, 10*time.Second); err == nil {
		t.Logf("serve exited with status 0 after SIGKILL (unexpected but harmless)")
	}

	// Bring the link back so the new run is not looking at a live fault.
	l.ip(l.nsClient, "link", "set", "lgc0", "up")
	l.ip(l.nsClient, "route", "replace", "192.168.1.0/24", "dev", "lgc0", "src", "192.168.1.42")
	l.ip(l.nsClient, "route", "replace", "default", "via", gatewayIP, "dev", "lgc0")

	p2 := l.startServe(t, dbPath)
	closed := l.waitIncidents(t, p2.api, 30*time.Second, "the stale incident to close as unknown", func(got store.Incident) bool {
		return got.ID == inc.ID && got.Phase == store.IncidentUnknown
	})
	t.Logf("incident after the restart: %+v", closed)

	if closed.Phase != store.IncidentUnknown {
		t.Fatalf("phase = %q, want %q", closed.Phase, store.IncidentUnknown)
	}
	if !closed.CoverageGap {
		t.Errorf("coverage gap = false, want true")
	}
	var v diagnose.Verdict
	if err := json.Unmarshal(closed.Verdict, &v); err != nil {
		t.Fatalf("stored verdict is not JSON: %v", err)
	}
	if v.Status != diagnose.StatusUnknown {
		t.Errorf("verdict status = %q, want unknown (%+v)", v.Status, v)
	}
	if !v.CoverageGap {
		t.Errorf("verdict coverage gap = false, want true")
	}
	if v.BrokenLayer != diagnose.BrokenUnknown {
		t.Errorf("broken layer = %q, want unknown (%+v)", v.BrokenLayer, v)
	}
}
