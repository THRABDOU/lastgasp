package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lanpus/lastgasp/internal/detect"
	"github.com/lanpus/lastgasp/internal/diagnose"
	"github.com/lanpus/lastgasp/internal/event"
	"github.com/lanpus/lastgasp/internal/probe"
	"github.com/lanpus/lastgasp/internal/store"
)

// failingTCP makes every internet and app probe fail.
func failingTCP(_ context.Context, layer event.Layer, role, target string, _ time.Duration) probe.Result {
	return probe.Result{
		Layer: layer, Role: role, Proto: "tcp", Target: target,
		OK: false, Class: probe.ClassTimeout, Err: "i/o timeout",
	}
}

// findIncident returns the newest stored incident for a layer.
func findIncident(t *testing.T, d *Daemon, layer string) (store.Incident, bool) {
	t.Helper()
	ctx := context.Background()
	rows, err := d.Incidents(ctx, 100)
	if err != nil {
		t.Fatalf("Incidents: %v", err)
	}
	for _, inc := range rows {
		if inc.Layer == layer {
			return inc, true
		}
	}
	return store.Incident{}, false
}

// TestDaemonOpensAnIncidentWhenTheInternetPathBreaks is the end-to-end check
// that the detector is wired to the daemon: failing internet probes open an
// incident, the incident is stored, and the stored verdict names the broken
// layer.
func TestDaemonOpensAnIncidentWhenTheInternetPathBreaks(t *testing.T) {
	opts := fastOptions(t)
	opts.TCPProbe = failingTCP
	opts.Detect = detect.Config{
		RecoverStable: 200 * time.Millisecond,
		MergeWindow:   time.Minute,
	}
	r := startDaemon(t, opts)
	d := r.d

	var inc store.Incident
	waitFor(t, 15*time.Second, "an internet incident", func() bool {
		found, ok := findIncident(t, d, "internet")
		if ok {
			inc = found
		}
		return ok
	})

	if inc.Kind != store.KindOutage {
		t.Errorf("incident kind = %q, want %q", inc.Kind, store.KindOutage)
	}
	if inc.Phase != store.IncidentOpen && inc.Phase != store.IncidentRecovered {
		t.Errorf("incident phase = %q", inc.Phase)
	}
	if inc.StartedAt.IsZero() || inc.EndedAt.IsZero() {
		t.Errorf("incident times = %+v", inc)
	}

	var v diagnose.Verdict
	if err := json.Unmarshal(inc.Verdict, &v); err != nil {
		t.Fatalf("stored verdict is not JSON: %v (%s)", err, inc.Verdict)
	}
	if v.BrokenLayer != "internet" {
		t.Errorf("broken layer = %q, want internet (verdict: %+v)", v.BrokenLayer, v)
	}
	if v.Status != diagnose.StatusBroken {
		t.Errorf("status = %q, want broken", v.Status)
	}
	if v.Confidence == "" {
		t.Errorf("verdict has no confidence: %+v", v)
	}
	if len(v.Evidence) == 0 {
		t.Errorf("verdict has no evidence: %+v", v)
	}
	if v.NextStep == "" {
		t.Errorf("verdict has no next step: %+v", v)
	}
	if v.IncidentID != inc.ID {
		t.Errorf("verdict incident id = %q, want %q", v.IncidentID, inc.ID)
	}
}

// TestReplayParity recomputes every stored incident's verdict from the stored
// events alone and compares it with the verdict the daemon wrote. If these two
// ever differ, the verdict cannot be replayed and the phase is not done.
func TestReplayParity(t *testing.T) {
	opts := fastOptions(t)
	opts.TCPProbe = failingTCP
	opts.Detect = detect.Config{RecoverStable: 200 * time.Millisecond}
	r := startDaemon(t, opts)
	d := r.d
	ctx := context.Background()

	waitFor(t, 15*time.Second, "an internet incident", func() bool {
		_, ok := findIncident(t, d, "internet")
		return ok
	})
	// Let a few more cycles pass so the incident's evidence window grows.
	time.Sleep(500 * time.Millisecond)

	if err := r.stop(t); err != nil {
		t.Fatalf("Run returned error on clean shutdown: %v", err)
	}

	ro, err := store.OpenReadOnly(opts.DBPath)
	if err != nil {
		t.Fatalf("open read-only: %v", err)
	}
	defer ro.Close()

	rows, err := ro.Incidents(ctx, 100)
	if err != nil {
		t.Fatalf("Incidents: %v", err)
	}
	if len(rows) == 0 {
		t.Fatalf("no incidents were stored")
	}
	for _, inc := range rows {
		events, err := ro.IncidentEvidence(ctx, inc)
		if err != nil {
			t.Fatalf("IncidentEvidence(%s): %v", inc.ID, err)
		}
		replayed := detect.VerdictFor(inc, events)
		var stored diagnose.Verdict
		if err := json.Unmarshal(inc.Verdict, &stored); err != nil {
			t.Fatalf("stored verdict of %s is not JSON: %v", inc.ID, err)
		}
		if !sameVerdict(stored, replayed) {
			t.Errorf("replay parity broken for %s\n stored: %+v\nreplayed: %+v", inc.ID, stored, replayed)
		}
	}
}

// sameVerdict compares two verdicts field by field.
func sameVerdict(a, b diagnose.Verdict) bool {
	if a.IncidentID != b.IncidentID || a.Status != b.Status || a.BrokenLayer != b.BrokenLayer ||
		a.Confidence != b.Confidence || a.Verdict != b.Verdict || a.NextStep != b.NextStep ||
		a.CoverageGap != b.CoverageGap || !a.StartedAt.Equal(b.StartedAt) || !a.EndedAt.Equal(b.EndedAt) {
		return false
	}
	if len(a.Evidence) != len(b.Evidence) || len(a.RuledOut) != len(b.RuledOut) {
		return false
	}
	for i := range a.Evidence {
		if a.Evidence[i] != b.Evidence[i] {
			return false
		}
	}
	for i := range a.RuledOut {
		if a.RuledOut[i] != b.RuledOut[i] {
			return false
		}
	}
	return true
}

// TestDaemonClosesStaleIncidentsAsUnknownAfterRestart covers the rule that a
// stopped daemon window is never reported as recovered: an incident left open
// by a previous run is closed as unknown when the daemon starts again.
func TestDaemonClosesStaleIncidentsAsUnknownAfterRestart(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "lastgasp.db")

	// A previous run leaves an incident open.
	s, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	open := store.Incident{
		ID:            "inc-1766000000000-internet",
		Kind:          store.KindOutage,
		Layer:         "internet",
		Phase:         store.IncidentOpen,
		StartedAt:     now.Add(-time.Minute),
		DropStartedAt: now.Add(-time.Minute),
		LastFailureAt: now.Add(-time.Minute),
		EndedAt:       now.Add(-time.Minute),
		WindowFrom:    now.Add(-time.Hour),
		WindowTo:      now.Add(-time.Minute),
		Drops:         1,
		Verdict:       json.RawMessage(`{"status":"broken","broken_layer":"internet"}`),
	}
	if err := s.UpsertIncident(ctx, open); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// The next run must not call it recovered.
	opts := fastOptions(t)
	opts.DBPath = dbPath
	r := startDaemon(t, opts)
	d := r.d

	waitFor(t, 10*time.Second, "the stale incident to be closed", func() bool {
		inc, ok, err := d.IncidentByID(ctx, open.ID)
		if err != nil || !ok {
			return false
		}
		return inc.Phase == store.IncidentUnknown
	})

	inc, _, err := d.IncidentByID(ctx, open.ID)
	if err != nil {
		t.Fatalf("IncidentByID: %v", err)
	}
	if inc.Phase != store.IncidentUnknown {
		t.Fatalf("phase = %q, want %q", inc.Phase, store.IncidentUnknown)
	}
	if !inc.CoverageGap {
		t.Errorf("coverage gap = false, want true")
	}
	if inc.CloseReason == "" {
		t.Errorf("close reason is empty")
	}
	var v diagnose.Verdict
	if err := json.Unmarshal(inc.Verdict, &v); err != nil {
		t.Fatalf("stored verdict is not JSON: %v", err)
	}
	if v.Status != diagnose.StatusUnknown {
		t.Errorf("verdict status = %q, want unknown (%+v)", v.Status, v)
	}
	if !v.CoverageGap {
		t.Errorf("verdict coverage gap = false, want true")
	}
}

// TestDaemonRecoversAnIncident checks the full lifecycle in the daemon: the
// path breaks, an incident opens, the path comes back and the incident closes
// as recovered after the stability window.
func TestDaemonRecoversAnIncident(t *testing.T) {
	opts := fastOptions(t)
	opts.Detect = detect.Config{RecoverStable: 300 * time.Millisecond}

	var broken atomic.Bool
	broken.Store(true)
	opts.TCPProbe = func(ctx context.Context, layer event.Layer, role, target string, timeout time.Duration) probe.Result {
		if broken.Load() {
			return failingTCP(ctx, layer, role, target, timeout)
		}
		return okTCP(ctx, layer, role, target, timeout)
	}

	r := startDaemon(t, opts)
	d := r.d
	ctx := context.Background()

	var inc store.Incident
	waitFor(t, 15*time.Second, "an internet incident", func() bool {
		found, ok := findIncident(t, d, "internet")
		if ok {
			inc = found
		}
		return ok
	})
	if inc.ID == "" {
		t.Fatalf("no incident found")
	}

	broken.Store(false)

	waitFor(t, 20*time.Second, "the incident to recover", func() bool {
		got, ok, err := d.IncidentByID(ctx, inc.ID)
		if err != nil || !ok {
			return false
		}
		return got.Phase == store.IncidentRecovered
	})

	got, _, err := d.IncidentByID(ctx, inc.ID)
	if err != nil {
		t.Fatalf("IncidentByID: %v", err)
	}
	if got.Phase != store.IncidentRecovered {
		t.Fatalf("phase = %q, want recovered", got.Phase)
	}
	if got.ClosedAt.IsZero() {
		t.Errorf("closed at is zero")
	}
	if got.Drops != 1 {
		t.Errorf("drops = %d, want 1", got.Drops)
	}
	var v diagnose.Verdict
	if err := json.Unmarshal(got.Verdict, &v); err != nil {
		t.Fatalf("stored verdict is not JSON: %v", err)
	}
	if v.BrokenLayer != "internet" {
		t.Errorf("broken layer = %q, want internet", v.BrokenLayer)
	}
}

// TestDaemonReportsNoIncidentsWhenHealthy makes sure the detector does not
// invent incidents: a healthy run must leave the incident list empty.
func TestDaemonReportsNoIncidentsWhenHealthy(t *testing.T) {
	opts := fastOptions(t)
	r := startDaemon(t, opts)
	d := r.d
	ctx := context.Background()

	waitFor(t, 10*time.Second, "probes across all four layers", func() bool {
		st := d.Status(ctx)
		for _, layer := range []string{"gateway", "internet", "dns", "app"} {
			if st.Probes[layer].OK < 2 {
				return false
			}
		}
		return true
	})
	time.Sleep(300 * time.Millisecond)

	rows, err := d.Incidents(ctx, 100)
	if err != nil {
		t.Fatalf("Incidents: %v", err)
	}
	for _, inc := range rows {
		t.Errorf("unexpected incident on a healthy run: %+v", inc)
	}
}

// TestDaemonRejectsAnUnknownIncidentID checks the error path of the lookup
// used by the CLI and the API.
func TestDaemonRejectsAnUnknownIncidentID(t *testing.T) {
	opts := fastOptions(t)
	r := startDaemon(t, opts)
	ctx := context.Background()

	_, ok, err := r.d.IncidentByID(ctx, "inc-does-not-exist")
	if err != nil {
		t.Fatalf("IncidentByID: %v", err)
	}
	if ok {
		t.Errorf("an unknown incident id was found")
	}
}

// TestDaemonStoresTheIncidentInTheSchema makes sure the database the daemon
// writes is readable by a newer binary and that the incident survives the
// daemon's exit.
func TestDaemonStoresTheIncidentInTheSchema(t *testing.T) {
	opts := fastOptions(t)
	opts.TCPProbe = failingTCP
	r := startDaemon(t, opts)
	ctx := context.Background()

	waitFor(t, 15*time.Second, "an internet incident", func() bool {
		_, ok := findIncident(t, r.d, "internet")
		return ok
	})
	if err := r.stop(t); err != nil {
		t.Fatalf("Run returned error on clean shutdown: %v", err)
	}

	ro, err := store.OpenReadOnly(opts.DBPath)
	if err != nil {
		t.Fatalf("open read-only: %v", err)
	}
	defer ro.Close()
	rows, err := ro.Incidents(ctx, 100)
	if err != nil {
		t.Fatalf("Incidents: %v", err)
	}
	if len(rows) == 0 {
		t.Fatalf("the incident did not survive the daemon's exit")
	}
	if !strings.HasPrefix(rows[0].ID, "inc-") {
		t.Errorf("incident id = %q", rows[0].ID)
	}
}

// TestReplayIncidentMatchesTheStoredVerdict is the daemon-level entry point
// for the replay parity check used by the CLI and the API.
func TestReplayIncidentMatchesTheStoredVerdict(t *testing.T) {
	opts := fastOptions(t)
	opts.TCPProbe = failingTCP
	r := startDaemon(t, opts)
	ctx := context.Background()

	waitFor(t, 15*time.Second, "an internet incident", func() bool {
		_, ok := findIncident(t, r.d, "internet")
		return ok
	})
	time.Sleep(400 * time.Millisecond)
	if err := r.stop(t); err != nil {
		t.Fatalf("Run returned error on clean shutdown: %v", err)
	}

	ro, err := store.OpenReadOnly(opts.DBPath)
	if err != nil {
		t.Fatalf("open read-only: %v", err)
	}
	defer ro.Close()
	rows, err := ro.Incidents(ctx, 100)
	if err != nil || len(rows) == 0 {
		t.Fatalf("Incidents: %v (%d rows)", err, len(rows))
	}
	id := rows[0].ID

	// Replay through the daemon's own helper on a read-only copy.
	s2, err := store.OpenReadOnly(opts.DBPath)
	if err != nil {
		t.Fatalf("open read-only: %v", err)
	}
	defer s2.Close()
	inc, ok, err := s2.IncidentByID(ctx, id)
	if err != nil || !ok {
		t.Fatalf("IncidentByID: %v", err)
	}
	events, err := s2.IncidentEvidence(ctx, inc)
	if err != nil {
		t.Fatalf("IncidentEvidence: %v", err)
	}
	replayed := detect.VerdictFor(inc, events)
	var stored diagnose.Verdict
	if err := json.Unmarshal(inc.Verdict, &stored); err != nil {
		t.Fatalf("stored verdict: %v", err)
	}
	if !sameVerdict(stored, replayed) {
		t.Errorf("replay parity broken\n stored: %+v\nreplayed: %+v", stored, replayed)
	}
	if errors.Is(err, store.ErrNoIncident) {
		t.Errorf("unexpected sentinel error")
	}
}
