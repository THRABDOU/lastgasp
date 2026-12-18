//go:build linux

package lab

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/lanpus/lastgasp/internal/daemon"
	"github.com/lanpus/lastgasp/internal/event"
	"github.com/lanpus/lastgasp/internal/store"
)

// lockedBuffer is a goroutine-safe log sink for a child process's output.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

var apiAddrRE = regexp.MustCompile(`api http://([0-9.]+:[0-9]+),`)

// serveProc is the real `lastgasp serve` running inside the client namespace.
type serveProc struct {
	cmd    *exec.Cmd
	stderr *lockedBuffer
	stdout *lockedBuffer
	api    string
	done   chan struct{}
	err    error // valid after done is closed
}

func (p *serveProc) exited() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

func (p *serveProc) wait(t *testing.T, timeout time.Duration) error {
	t.Helper()
	select {
	case <-p.done:
		return p.err
	case <-time.After(timeout):
		_ = p.cmd.Process.Kill()
		t.Fatalf("serve did not exit within %s\nstdout:\n%s\nstderr:\n%s", timeout, p.stdout.String(), p.stderr.String())
		return nil
	}
}

func (l *lab) startServe(t *testing.T, dbPath string) *serveProc {
	t.Helper()
	return l.startServeExtra(t, dbPath)
}

// startServeExtra starts serve with additional flags (Phase 4 uses it to turn
// the flight recorder on).
func (l *lab) startServeExtra(t *testing.T, dbPath string, extra ...string) *serveProc {
	t.Helper()
	args := []string{
		"netns", "exec", l.nsClient, l.binary,
		"serve",
		"--db", dbPath,
		"--addr", "127.0.0.1:0", // let the kernel pick a free port inside the namespace
		"--timeout", "500ms",
		"--gateway-interval", "150ms",
		"--internet-interval", "200ms",
		"--dns-interval", "300ms",
		"--app-interval", "300ms",
		"--monitor-interval", "150ms",
		"--target", labTargetA + ":443",
		"--target", labTargetB + ":443",
		"--app-target", labTargetA + ":443",
		"--public-dns", labPublicDNS,
		"--dns-name", "lab.test",
	}
	args = append(args, extra...)

	p := &serveProc{
		cmd:    exec.Command("ip", args...),
		stderr: &lockedBuffer{},
		stdout: &lockedBuffer{},
		done:   make(chan struct{}),
	}
	p.cmd.Env = append(os.Environ(), "LASTGASP_RESOLV_CONF="+l.resolv)
	p.cmd.Stdout, p.cmd.Stderr = p.stdout, p.stderr
	if err := p.cmd.Start(); err != nil {
		t.Fatalf("start serve: %v", err)
	}
	go func() {
		p.err = p.cmd.Wait()
		close(p.done)
	}()
	t.Cleanup(func() {
		if p.exited() {
			return
		}
		_ = p.cmd.Process.Kill()
		select {
		case <-p.done:
		case <-time.After(3 * time.Second):
		}
	})

	deadline := time.Now().Add(15 * time.Second)
	for {
		if m := apiAddrRE.FindStringSubmatch(p.stderr.String()); m != nil {
			p.api = m[1]
			return p
		}
		if p.exited() {
			t.Fatalf("serve exited before it printed its API address (%v)\nstdout:\n%s\nstderr:\n%s",
				p.err, p.stdout.String(), p.stderr.String())
		}
		if time.Now().After(deadline) {
			t.Fatalf("serve did not print its API address within 15s\nstdout:\n%s\nstderr:\n%s",
				p.stdout.String(), p.stderr.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// status runs the real `lastgasp status --addr ...` inside the client
// namespace and decodes the JSON snapshot it prints.
func (l *lab) status(t *testing.T, addr string, extra ...string) (daemon.Status, int) {
	t.Helper()
	args := []string{"ip", "netns", "exec", l.nsClient, l.binary, "status", "--addr", addr}
	args = append(args, extra...)
	return runStatus(t, args...)
}

func runStatus(t *testing.T, args ...string) (daemon.Status, int) {
	t.Helper()
	cmd := exec.Command(args[0], args[1:]...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	exit := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			exit = ee.ExitCode()
		} else {
			t.Fatalf("run status: %v\nstderr:\n%s", err, stderr.String())
		}
	}
	var st daemon.Status
	if jerr := json.Unmarshal(stdout.Bytes(), &st); jerr != nil {
		t.Fatalf("status did not print one JSON document (exit %d): %v\nstdout:\n%s\nstderr:\n%s",
			exit, jerr, stdout.String(), stderr.String())
	}
	return st, exit
}

func waitStatus(t *testing.T, timeout time.Duration, what string, get func() (daemon.Status, int), ok func(daemon.Status) bool) daemon.Status {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last daemon.Status
	var lastExit int
	for {
		last, lastExit = get()
		if ok(last) {
			return last
		}
		if time.Now().After(deadline) {
			js, _ := json.MarshalIndent(last, "", "  ")
			t.Fatalf("timed out after %s waiting for %s (last exit %d)\nstatus:\n%s", timeout, what, lastExit, js)
		}
		time.Sleep(150 * time.Millisecond)
	}
}

// TestLabDaemon is the Phase 2 end-to-end check on a real Linux kernel: the
// real `lastgasp serve` binary runs inside a network namespace, records probe
// results on every layer, notices the link going away, recovers, and shuts
// down cleanly on SIGTERM leaving a database whose coverage is fully accounted
// for. A second run over the same database records the downtime as a gap.
func TestLabDaemon(t *testing.T) {
	l := newLab(t)
	dbPath := filepath.Join(t.TempDir(), "lastgasp.db")
	p := l.startServe(t, dbPath)
	t.Logf("serve API at %s, db %s", p.api, dbPath)

	// --- healthy recording ---------------------------------------------------
	st := waitStatus(t, 25*time.Second, "probes on every layer, a flushed store and a network identity with the gateway MAC",
		func() (daemon.Status, int) { return l.status(t, p.api) },
		func(s daemon.Status) bool {
			if s.Source != "daemon" || !s.DaemonRunning {
				return false
			}
			for _, layer := range []string{"gateway", "internet", "dns", "app"} {
				if s.Probes[layer].OK < 2 || s.Probes[layer].Failed != 0 {
					return false
				}
			}
			// A MAC in the identity means ARP resolved the gateway.
			return strings.Contains(s.Network, ":") && s.Store.SamplesTotal > 0 && s.Store.LastFlushAt.After(s.StartedAt)
		})
	t.Logf("healthy status: gw=%+v internet=%+v dns=%+v app=%+v samples=%d flushed=%d network=%s",
		st.Probes["gateway"], st.Probes["internet"], st.Probes["dns"], st.Probes["app"],
		st.Store.SamplesTotal, st.Store.SamplesWritten, st.Network)

	if st.Schema != daemon.StatusSchema {
		t.Errorf("schema = %q, want %q", st.Schema, daemon.StatusSchema)
	}
	if st.ActiveIface != "lgc0" {
		t.Errorf("active iface = %q, want lgc0 (the default-route interface)", st.ActiveIface)
	}
	if st.Gateway != gatewayIP {
		t.Errorf("gateway = %q, want %q", st.Gateway, gatewayIP)
	}
	if len(st.DNS) == 0 || st.DNS[0] != labConfigDNS {
		t.Errorf("DNS = %v, want the nameserver from the lab resolv.conf (%s)", st.DNS, labConfigDNS)
	}
	if !strings.HasPrefix(st.Network, "lgc0|") {
		t.Errorf("network identity = %q, want it to start with lgc0|", st.Network)
	}
	foundMAC := false
	for _, n := range st.Networks {
		if n.Iface == "lgc0" && n.GatewayIP == gatewayIP && n.GatewayMAC != "" {
			foundMAC = true
		}
	}
	if !foundMAC {
		t.Errorf("observed networks = %+v, want lgc0 with gateway %s and its MAC", st.Networks, gatewayIP)
	}
	if st.CurrentCoverage == nil || !st.CurrentCoverage.Watching {
		t.Errorf("current coverage = %+v, want an open watching interval", st.CurrentCoverage)
	}
	if st.Coverage.Open != true || st.Coverage.Gaps != 0 || st.Coverage.WatchingS <= 0 {
		t.Errorf("coverage while running = %+v, want open with no gaps", st.Coverage)
	}
	if st.Scheduler == nil || !strings.Contains(st.Scheduler.Intervals["gateway"], "150ms") || st.Scheduler.BudgetTaken == 0 || st.Scheduler.Fast {
		t.Errorf("scheduler = %+v, want normal mode at the lab cadence", st.Scheduler)
	}
	if st.Bus == nil || st.Bus.Published == 0 || st.Bus.Dropped != 0 {
		t.Errorf("bus = %+v, want publishes and zero drops", st.Bus)
	}
	if st.Store.FlushErrors != 0 || st.Store.RowsDropped != 0 || st.Store.Flushes == 0 {
		t.Errorf("store health = %+v, want flushes with no drops or errors", st.Store)
	}
	if st.Process == nil || st.Process.RSSBytes == 0 || st.Process.Goroutines < 5 {
		t.Errorf("process stats = %+v", st.Process)
	}
	if st.Watcher == nil || !st.Watcher.Configured || st.Watcher.Restarts != 0 {
		t.Errorf("watcher = %+v, want the real netlink watcher running without restarts", st.Watcher)
	}

	// The API is read-only.
	if out := l.httpInClient(t, p.api, "POST", "/v1/status"); out != "" && out != "405" {
		t.Errorf("POST /v1/status -> %q, want 405", out)
	}

	// Let a couple more seconds accumulate so more batches and rollups land.
	time.Sleep(2 * time.Second)
	st, exit := l.status(t, p.api)
	if exit != 0 {
		t.Errorf("status exit = %d, want 0", exit)
	}
	healthyInternet := st.Probes["internet"].OK

	// --- fault: pull the cable ------------------------------------------------
	l.ip(l.nsClient, "link", "set", "lgc0", "down")
	st = waitStatus(t, 20*time.Second, "failed internet and app probes and a link.state down event after the link went down",
		func() (daemon.Status, int) { return l.status(t, p.api) },
		func(s daemon.Status) bool {
			if s.Probes["internet"].Failed == 0 || s.Probes["internet"].LastOK {
				return false
			}
			if s.Probes["app"].Failed == 0 {
				return false
			}
			for _, e := range s.RecentEvents {
				if e.Kind == event.KindLinkState {
					var d map[string]any
					if json.Unmarshal(e.Data, &d) == nil && d["up"] == false {
						return true
					}
				}
			}
			return false
		})
	t.Logf("after link down: internet=%+v app=%+v", st.Probes["internet"], st.Probes["app"])
	if st.Probes["internet"].OK < healthyInternet {
		t.Errorf("internet OK count went backwards: %d < %d", st.Probes["internet"].OK, healthyInternet)
	}
	// The daemon keeps watching while the link is down: coverage stays open
	// and no gap is invented for a network fault.
	if st.CurrentCoverage == nil || !st.CurrentCoverage.Watching || st.Coverage.Gaps != 0 {
		t.Errorf("link fault must not create a coverage gap: current=%+v summary=%+v", st.CurrentCoverage, st.Coverage)
	}
	// The netlink watcher should record the link going down too (it may race
	// the polled state event, so poll the timeline for it).
	waitStatus(t, 10*time.Second, "the netlink watcher's link.down event", func() (daemon.Status, int) {
		return l.status(t, p.api)
	}, func(s daemon.Status) bool {
		for _, e := range s.RecentEvents {
			if e.Kind == event.KindLinkDown && e.Iface == "lgc0" {
				return true
			}
		}
		return false
	})
	afterDown := st.Probes["internet"].Failed

	// --- recovery ---------------------------------------------------------------
	// Bringing a link back up does not restore the routes the kernel flushed
	// when it went down; a real network manager would. Put the LAN route and
	// default route back the way the lab built them.
	l.ip(l.nsClient, "link", "set", "lgc0", "up")
	l.ip(l.nsClient, "route", "replace", "192.168.1.0/24", "dev", "lgc0", "src", "192.168.1.42")
	l.ip(l.nsClient, "route", "replace", "default", "via", gatewayIP, "dev", "lgc0")
	recoveredAt := time.Now()
	st = waitStatus(t, 20*time.Second, "internet probes succeeding again after the link came back",
		func() (daemon.Status, int) { return l.status(t, p.api) },
		func(s daemon.Status) bool {
			return s.Probes["internet"].OK >= healthyInternet+2 && s.Probes["internet"].LastOK &&
				s.Probes["internet"].Failed >= afterDown
		})
	t.Logf("recovered %s after link up: internet=%+v", time.Since(recoveredAt).Round(time.Millisecond), st.Probes["internet"])

	// --- graceful shutdown ------------------------------------------------------
	shutdownAt := time.Now()
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM: %v", err)
	}
	if err := p.wait(t, 10*time.Second); err != nil {
		t.Fatalf("serve exited with %v after SIGTERM, want exit 0\nstdout:\n%s\nstderr:\n%s",
			err, p.stdout.String(), p.stderr.String())
	}
	t.Logf("serve stopped cleanly in %s", time.Since(shutdownAt).Round(time.Millisecond))
	if strings.Contains(p.stderr.String(), "panic:") {
		t.Errorf("serve panicked:\n%s", p.stderr.String())
	}

	// --- the evidence left behind ----------------------------------------------
	off, exit := runStatus(t, l.binary, "status", "--offline", "--db", dbPath)
	if exit != 0 {
		t.Fatalf("offline status exit = %d, want 0\n%+v", exit, off)
	}
	if off.Source != "db" || off.DaemonRunning {
		t.Errorf("offline header = %q running=%v", off.Source, off.DaemonRunning)
	}
	if off.CurrentCoverage != nil || off.Coverage.Open {
		t.Errorf("a clean SIGTERM must close the coverage interval: current=%+v summary=%+v", off.CurrentCoverage, off.Coverage)
	}
	if off.Coverage.Gaps != 0 || off.Coverage.LastGapReason != "" {
		t.Errorf("offline coverage has gaps on a clean run: %+v", off.Coverage)
	}
	if off.Coverage.WatchingS <= 0 || off.Coverage.Covered < 0.95 {
		t.Errorf("offline coverage = %+v, want essentially full watching time", off.Coverage)
	}

	ro, err := store.OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("open lab db read-only: %v", err)
	}
	defer ro.Close()
	counts, err := ro.LayerCounts(t.Context(), time.Unix(0, 0))
	if err != nil {
		t.Fatalf("LayerCounts: %v", err)
	}
	byLayer := map[string]store.LayerCount{}
	for _, c := range counts {
		byLayer[c.Layer] = c
	}
	for _, layer := range []string{"gateway", "internet", "dns", "app"} {
		c, ok := byLayer[layer]
		if !ok || c.Total == 0 || c.OK == 0 {
			t.Errorf("layer %s stored counts = %+v (present=%v), want successes recorded", layer, c, ok)
		}
	}
	// The fault is in the evidence too: failures were recorded, not smoothed
	// over, and probes kept running after the fault appeared.
	if c := byLayer["internet"]; c.OK == 0 || c.OK == c.Total {
		t.Errorf("internet stored counts = %+v, want both ok and failed probes across the fault", c)
	}
	if c := byLayer["app"]; c.OK == 0 || c.OK == c.Total {
		t.Errorf("app stored counts = %+v, want both ok and failed probes across the fault", c)
	}
	// Gateway ICMP is skipped while the kernel has flushed the default route,
	// so its stored evidence is its successes before the link went down —
	// plus at most the one echo that was in flight when the cable was pulled.
	if c := byLayer["gateway"]; c.OK == 0 || c.Total-c.OK > 2 {
		t.Errorf("gateway stored counts = %+v, want essentially only successes (at most the echoes in flight when the link went down)", c)
	}

	rows, err := ro.RecentEvents(t.Context(), 1000)
	if err != nil {
		t.Fatalf("RecentEvents: %v", err)
	}
	kinds := map[string]int{}
	for _, e := range rows {
		kinds[e.Kind]++
	}
	for _, kind := range []string{event.KindLinkState, event.KindAddressState, event.KindGatewayState} {
		if kinds[kind] == 0 {
			t.Errorf("stored timeline missing %s (have %v)", kind, kinds)
		}
	}
	if kinds[event.KindProbeOK] != 0 || kinds[event.KindProbeFail] != 0 {
		t.Errorf("probe results leaked into the events table: %v", kinds)
	}
	if kinds[event.KindLinkDown] == 0 {
		t.Errorf("stored timeline missing the netlink link.down event (have %v)", kinds)
	}

	cov, err := ro.CoverageSince(t.Context(), time.Unix(0, 0))
	if err != nil {
		t.Fatalf("CoverageSince: %v", err)
	}
	if len(cov) != 1 || !cov[0].Watching || cov[0].EndedAt.IsZero() {
		t.Errorf("coverage rows = %+v, want exactly one closed watching interval", cov)
	} else if gap := shutdownAt.Sub(cov[0].EndedAt); gap < -time.Second || gap > 10*time.Second {
		t.Errorf("coverage ended %s before SIGTERM, want it closed at shutdown", gap.Round(time.Millisecond))
	}

	// A second serve over the same database accounts for the downtime as a
	// gap instead of pretending it watched it.
	time.Sleep(50 * time.Millisecond)
	p2 := l.startServe(t, dbPath)
	waitStatus(t, 15*time.Second, "second serve to start recording probes",
		func() (daemon.Status, int) { return l.status(t, p2.api) },
		func(s daemon.Status) bool {
			return s.CurrentCoverage != nil && s.CurrentCoverage.Watching && s.Probes["internet"].OK >= 1
		})
	if err := p2.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM second serve: %v", err)
	}
	if err := p2.wait(t, 10*time.Second); err != nil {
		t.Fatalf("second serve exit: %v", err)
	}

	off2, exit := runStatus(t, l.binary, "status", "--offline", "--db", dbPath)
	if exit != 0 {
		t.Fatalf("offline status after restart exit = %d, want 0\n%+v", exit, off2)
	}
	if off2.Coverage.Gaps != 1 || off2.Coverage.LastGapReason != "not running" {
		t.Errorf("coverage after restart = %+v, want exactly one gap with reason \"not running\"", off2.Coverage)
	}
	if off2.Coverage.GapS <= 0 {
		t.Errorf("gap after restart = %.3fs, want the time the daemon was down to be accounted for", off2.Coverage.GapS)
	}
	if off2.CurrentCoverage != nil || off2.Coverage.Open {
		t.Errorf("second run should have closed its coverage interval on SIGTERM: %+v", off2.CurrentCoverage)
	}
	if off2.Store.SamplesTotal <= off.Store.SamplesTotal {
		t.Errorf("second run added no samples: before=%d after=%d", off.Store.SamplesTotal, off2.Store.SamplesTotal)
	}

	// Two watching intervals and one gap: every moment of the test window is
	// either watched or provably unwatched.
	ro2, err := store.OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("reopen lab db: %v", err)
	}
	defer ro2.Close()
	cov, err = ro2.CoverageSince(t.Context(), time.Unix(0, 0))
	if err != nil {
		t.Fatalf("CoverageSince after restart: %v", err)
	}
	var watching, gap int
	for _, c := range cov {
		if !c.Watching && c.EndedAt.IsZero() {
			t.Errorf("gap row left open: %+v", c)
		}
		if c.Watching {
			watching++
			if c.EndedAt.IsZero() {
				t.Errorf("watching row left open after clean shutdown: %+v", c)
			}
		} else {
			gap++
			if c.Reason != "not running" {
				t.Errorf("gap reason = %q, want not running", c.Reason)
			}
		}
	}
	if watching != 2 || gap != 1 {
		t.Errorf("coverage rows after restart = %d watching, %d gaps; want 2 and 1: %+v", watching, gap, cov)
	}
}

// httpInClient sends one HTTP request to the daemon API from inside the client
// namespace with curl, when curl is available. It returns the HTTP status code
// as a string, or "" when curl is missing (the raw API contract is covered by
// unit tests).
func (l *lab) httpInClient(t *testing.T, addr, method, path string) string {
	t.Helper()
	if _, err := exec.LookPath("curl"); err != nil {
		t.Log("curl not installed; skipping the raw HTTP method check in the lab")
		return ""
	}
	out, err := exec.Command("ip", "netns", "exec", l.nsClient, "curl", "-s", "-o", "/dev/null",
		"-w", "%{http_code}", "-X", method, "http://"+addr+path).CombinedOutput()
	if err != nil {
		t.Fatalf("curl %s %s: %v\n%s", method, path, err, out)
	}
	return strings.TrimSpace(string(out))
}
