package cli

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lanpus/lastgasp/internal/api"
	"github.com/lanpus/lastgasp/internal/daemon"
	"github.com/lanpus/lastgasp/internal/event"
	"github.com/lanpus/lastgasp/internal/service"
	"github.com/lanpus/lastgasp/internal/store"
)

// errText joins captured output with the returned error: the root command
// silences cobra's own error printing, so messages arrive through err.
func errText(out string, err error) string {
	if err != nil {
		return out + err.Error()
	}
	return out
}

func TestHelpListsPhaseTwoCommands(t *testing.T) {
	out, err := runCLI("--help")
	if err != nil {
		t.Fatalf("--help: %v", err)
	}
	for _, cmd := range []string{"doctor", "serve", "status", "install", "uninstall", "version"} {
		if !strings.Contains(out, "  "+cmd+" ") {
			t.Errorf("root help missing command %q:\n%s", cmd, out)
		}
	}
	out, err = runCLI("serve", "--help")
	if err != nil {
		t.Fatalf("serve --help: %v", err)
	}
	for _, flag := range []string{"--db", "--addr", "--iface", "--timeout", "--gateway-interval",
		"--internet-interval", "--dns-interval", "--app-interval", "--target", "--app-target",
		"--public-dns", "--dns-name", "--no-icmp", "--budget"} {
		if !strings.Contains(out, flag) {
			t.Errorf("serve --help missing %s", flag)
		}
	}
	out, err = runCLI("status", "--help")
	if err != nil {
		t.Fatalf("status --help: %v", err)
	}
	if !strings.Contains(out, "Exit codes: 0 snapshot produced from a live daemon or stored database") {
		t.Errorf("status --help does not document exit codes:\n%s", out)
	}
}

// --- serve argument validation ------------------------------------------------

func TestServeRejectsBadArgumentsBeforeTouchingAnything(t *testing.T) {
	tmp := t.TempDir()
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"wildcard bind", []string{"serve", "--db", filepath.Join(tmp, "a.db"), "--addr", "0.0.0.0:8787"}, "loopback"},
		{"lan bind", []string{"serve", "--db", filepath.Join(tmp, "b.db"), "--addr", "192.168.1.42:8787"}, "loopback"},
		{"malformed addr", []string{"serve", "--db", filepath.Join(tmp, "c.db"), "--addr", "not-an-address"}, "invalid --addr"},
		{"bad target", []string{"serve", "--db", filepath.Join(tmp, "d.db"), "--addr", "127.0.0.1:0", "--target", "no-port"}, "invalid target"},
		{"bad app target", []string{"serve", "--db", filepath.Join(tmp, "e.db"), "--addr", "127.0.0.1:0", "--app-target", "hostonly:"}, "invalid target"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := runCLI(tc.args...)
			if code := exitCodeOf(t, err); code != ExitUsage {
				t.Fatalf("exit = %d, want %d (out: %s)", code, ExitUsage, out)
			}
			if msg := errText(out, err); !strings.Contains(msg, tc.want) {
				t.Errorf("message = %q, want it to mention %q", msg, tc.want)
			}
		})
	}
	// None of the rejected invocations may have created a database.
	matches, _ := filepath.Glob(filepath.Join(tmp, "*.db"))
	if len(matches) != 0 {
		t.Errorf("rejected serve commands created databases: %v", matches)
	}
}

// --- install / uninstall ------------------------------------------------------

func TestInstallDryRunPrintsHardenedUnit(t *testing.T) {
	out, err := runCLI("install", "--dry-run",
		"--binary", "/usr/local/bin/lastgasp",
		"--db", "/var/lib/lastgasp/lastgasp.db",
		"--addr", "127.0.0.1:8787")
	if err != nil {
		t.Fatalf("install --dry-run: %v (out: %s)", err, out)
	}
	for _, want := range []string{
		"# " + service.UnitPath("/etc/systemd/system"),
		"ExecStart=/usr/local/bin/lastgasp serve --db /var/lib/lastgasp/lastgasp.db --addr 127.0.0.1:8787",
		"StateDirectory=lastgasp",
		"DynamicUser=yes",
		"ProtectSystem=strict",
		"CapabilityBoundingSet=CAP_NET_RAW",
		"Restart=always",
		"WantedBy=multi-user.target",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("install --dry-run output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "wrote ") {
		t.Errorf("dry run claimed to write something:\n%s", out)
	}
}

func TestInstallDryRunHonoursUnitDirAndCustomDB(t *testing.T) {
	dir := t.TempDir()
	// Unit contents always use Linux paths; the unit directory itself is a
	// host path (a temp dir here).
	const db = "/srv/lastgasp/data/l.db"
	out, err := runCLI("install", "--dry-run", "--unit-dir", dir, "--binary", "/opt/lg/lastgasp", "--db", db, "--no-start")
	if err != nil {
		t.Fatalf("install --dry-run: %v", err)
	}
	if !strings.Contains(out, "# "+service.UnitPath(dir)+"\n") {
		t.Errorf("unit path not taken from --unit-dir:\n%s", out)
	}
	if !strings.Contains(out, "ExecStart=/opt/lg/lastgasp serve --db "+db+" --addr 127.0.0.1:8787\n") {
		t.Errorf("custom db not in ExecStart:\n%s", out)
	}
	// Outside StateDirectory, the data dir has to be writable explicitly.
	if !strings.Contains(out, "ReadWritePaths=/srv/lastgasp/data\n") {
		t.Errorf("custom data dir missing ReadWritePaths:\n%s", out)
	}
}

func TestInstallRejectsBadArguments(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"wildcard addr", []string{"install", "--dry-run", "--binary", "/usr/local/bin/lastgasp", "--addr", "0.0.0.0:8787"}, "loopback"},
		{"malformed addr", []string{"install", "--dry-run", "--binary", "/usr/local/bin/lastgasp", "--addr", "8787"}, "invalid --addr"},
		{"relative binary", []string{"install", "--dry-run", "--binary", "bin/lastgasp"}, "absolute"},
		{"relative db", []string{"install", "--dry-run", "--binary", "/usr/local/bin/lastgasp", "--db", "local.db"}, "absolute"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := runCLI(tc.args...)
			if code := exitCodeOf(t, err); code != ExitUsage {
				t.Fatalf("exit = %d, want %d (out: %s)", code, ExitUsage, out)
			}
			if msg := errText(out, err); !strings.Contains(msg, tc.want) {
				t.Errorf("message = %q, want mention of %q", msg, tc.want)
			}
		})
	}
}

func TestUninstallDryRun(t *testing.T) {
	out, err := runCLI("uninstall", "--dry-run", "--unit-dir", "/tmp/units")
	if err != nil {
		t.Fatalf("uninstall --dry-run: %v", err)
	}
	if want := "would stop, disable and remove " + service.UnitPath("/tmp/units") + " (dry run; data left in place)\n"; out != want {
		t.Errorf("dry-run output = %q, want %q", out, want)
	}
	if !strings.Contains(out, "data left in place") {
		t.Errorf("dry run should say data is kept: %s", out)
	}
}

// --- status -------------------------------------------------------------------

type fakeSource struct {
	status daemon.Status
}

func (f fakeSource) Status(context.Context) daemon.Status { return f.status }
func (f fakeSource) RecentSamples(context.Context, int) ([]store.Sample, error) {
	return nil, nil
}
func (f fakeSource) RecentEvents(context.Context, int) ([]store.TimelineEvent, error) {
	return nil, nil
}
func (f fakeSource) Networks(context.Context, int) ([]store.Network, error) { return nil, nil }
func (f fakeSource) CoverageSince(context.Context, time.Time) ([]store.Coverage, error) {
	return nil, nil
}
func (f fakeSource) Incidents(context.Context, int) ([]store.Incident, error) {
	return nil, nil
}
func (f fakeSource) IncidentByID(context.Context, string) (store.Incident, bool, error) {
	return store.Incident{}, false, nil
}
func (f fakeSource) SamplesBetween(context.Context, time.Time, time.Time) ([]store.Sample, error) {
	return nil, nil
}
func (f fakeSource) EventsBetween(context.Context, time.Time, time.Time) ([]store.TimelineEvent, error) {
	return nil, nil
}
func (f fakeSource) IncidentEvidence(context.Context, store.Incident) ([]event.Event, error) {
	return nil, nil
}
func (f fakeSource) EvidenceForIncident(context.Context, string) ([]store.Evidence, error) {
	return nil, nil
}

func decodeStatus(t *testing.T, out string) daemon.Status {
	t.Helper()
	var st daemon.Status
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		t.Fatalf("status output is not one JSON document (%v):\n%s", err, out)
	}
	return st
}

func TestStatusNoDaemonNoDatabase(t *testing.T) {
	out, err := runCLI("status", "--db", filepath.Join(t.TempDir(), "missing.db"), "--addr", "127.0.0.1:1", "--api-timeout", "100ms")
	if code := exitCodeOf(t, err); code != ExitDegraded {
		t.Fatalf("exit = %d, want %d (out: %s)", code, ExitDegraded, out)
	}
	st := decodeStatus(t, out)
	if st.Schema != daemon.StatusSchema || st.Source != "none" || st.DaemonRunning {
		t.Errorf("status header = %q %q running=%v", st.Schema, st.Source, st.DaemonRunning)
	}
	joined := strings.Join(st.Notes, " | ")
	if !strings.Contains(joined, "no database at") || !strings.Contains(joined, "not reachable") {
		t.Errorf("notes should explain both misses: %v", st.Notes)
	}
}

func TestStatusOfflineFromStoredDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lastgasp.db")
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	start := time.Now().Add(-2 * time.Minute).UTC()
	if _, err := s.BeginWatching(ctx, start, 0, "daemon start"); err != nil {
		t.Fatal(err)
	}
	s.Append(event.New(start.Add(time.Second), "eth0", event.LayerInternet, event.KindProbeOK, map[string]any{
		"role": "internet", "proto": "tcp", "target": "203.0.113.10:443", "ok": true, "latency_ms": 12.5, "class": "ok",
	}))
	s.Append(event.New(start.Add(time.Second), "eth0", event.LayerLink, event.KindLinkState, map[string]any{"up": true, "carrier": true}))
	if err := s.EndWatching(ctx, time.Now(), "daemon stop"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	out, err := runCLI("status", "--db", path, "--addr", "127.0.0.1:1", "--api-timeout", "100ms")
	if err != nil {
		t.Fatalf("status offline: %v (out: %s)", err, out)
	}
	st := decodeStatus(t, out)
	if st.Schema != daemon.StatusSchema || st.Source != "db" || st.DaemonRunning {
		t.Errorf("header = %q %q running=%v", st.Schema, st.Source, st.DaemonRunning)
	}
	if st.DBPath != path {
		t.Errorf("db path = %q, want %q", st.DBPath, path)
	}
	if st.Store.SamplesTotal != 1 || st.Store.EventsTotal != 1 {
		t.Errorf("totals = %+v, want 1 sample and 1 event", st.Store)
	}
	if st.Coverage.Open || st.Coverage.Gaps != 0 || st.Coverage.WatchingS <= 0 {
		t.Errorf("coverage = %+v, want closed watching interval with no gaps", st.Coverage)
	}
	if len(st.RecentSamples) != 1 || st.RecentSamples[0].Target != "203.0.113.10:443" || !st.RecentSamples[0].OK || st.RecentSamples[0].LatencyMs != 12.5 {
		t.Errorf("recent samples = %+v", st.RecentSamples)
	}
	if len(st.RecentEvents) != 1 || st.RecentEvents[0].Kind != event.KindLinkState {
		t.Errorf("recent events = %+v", st.RecentEvents)
	}
	if len(st.Notes) == 0 || !strings.Contains(strings.Join(st.Notes, " "), "not reachable") {
		t.Errorf("notes should say the API was not reachable: %v", st.Notes)
	}

	// --offline never even tries the API.
	out, err = runCLI("status", "--offline", "--db", path)
	if err != nil {
		t.Fatalf("status --offline: %v (out: %s)", err, out)
	}
	st = decodeStatus(t, out)
	if st.Source != "db" || !strings.Contains(strings.Join(st.Notes, " "), "--offline") {
		t.Errorf("offline status = source %q notes %v", st.Source, st.Notes)
	}
}

func TestStatusQueriesLiveDaemonAPI(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	want := daemon.Status{
		Schema: daemon.StatusSchema, Source: "daemon", DaemonRunning: true, At: now,
		ActiveIface: "eth0",
		Coverage:    store.CoverageSummary{Since: now.Add(-time.Hour), Until: now, WatchingS: 3600, Covered: 1},
	}
	srv := httptest.NewServer(api.Handler(fakeSource{status: want}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	out, err := runCLI("status", "--addr", addr, "--db", filepath.Join(t.TempDir(), "missing.db"))
	if err != nil {
		t.Fatalf("status against live API: %v (out: %s)", err, out)
	}
	st := decodeStatus(t, out)
	if st.Source != "daemon" || !st.DaemonRunning || st.Schema != daemon.StatusSchema {
		t.Errorf("header = %q %q running=%v", st.Schema, st.Source, st.DaemonRunning)
	}
	if st.ActiveIface != "eth0" || st.Coverage.Covered != 1 {
		t.Errorf("status = %+v, want live API payload", st)
	}
	if len(st.Notes) != 0 {
		t.Errorf("live status should not carry fallback notes: %v", st.Notes)
	}
}

func TestStatusFallsBackWhenAPIAnswersBadly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"schema":"something.else.v9"}`))
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	path := filepath.Join(t.TempDir(), "lastgasp.db")
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.BeginWatching(context.Background(), time.Now().UTC(), 0, "daemon start"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	out, err := runCLI("status", "--addr", addr, "--db", path)
	if err != nil {
		t.Fatalf("status should fall back to the db: %v (out: %s)", err, out)
	}
	st := decodeStatus(t, out)
	if st.Source != "db" || st.DaemonRunning {
		t.Errorf("header = %q running=%v, want db fallback", st.Source, st.DaemonRunning)
	}
	if !strings.Contains(strings.Join(st.Notes, " "), "unexpected schema") {
		t.Errorf("notes should explain the bad API response: %v", st.Notes)
	}
	// The daemon was killed without a clean shutdown, so the stored interval
	// is still open and the snapshot has to say so.
	if st.CurrentCoverage == nil || !st.CurrentCoverage.Watching {
		t.Errorf("expected an open stored coverage interval, got %+v", st.CurrentCoverage)
	}
	if !strings.Contains(strings.Join(st.Notes, " "), "may not have shut down cleanly") {
		t.Errorf("notes should flag the unclean shutdown: %v", st.Notes)
	}
}

func TestStatusDoesNotCreateDatabase(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nope.db")
	_, err := runCLI("status", "--offline", "--db", path)
	if code := exitCodeOf(t, err); code != ExitDegraded {
		t.Fatalf("exit = %d, want %d", code, ExitDegraded)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("status created files in %s: %v", dir, entries)
	}
}
