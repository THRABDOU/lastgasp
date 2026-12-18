package cli

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lanpus/lastgasp/internal/api"
	"github.com/lanpus/lastgasp/internal/daemon"
	"github.com/lanpus/lastgasp/internal/diagnose"
	"github.com/lanpus/lastgasp/internal/event"
	"github.com/lanpus/lastgasp/internal/store"
)

// --- helpers ------------------------------------------------------------------

// incidentFixture builds one stored incident with a known verdict.
func incidentFixture(now time.Time) store.Incident {
	verdict := diagnose.Verdict{
		IncidentID:  "inc-1766000000000-internet",
		StartedAt:   now.Add(-time.Minute),
		EndedAt:     now,
		DurationS:   60,
		Status:      diagnose.StatusBroken,
		BrokenLayer: "internet",
		Confidence:  diagnose.High,
		Verdict:     "most likely the internet path is broken",
		Evidence: []diagnose.Evidence{{
			At: now.Add(-30 * time.Second), Layer: "internet", Kind: "probe.fail",
			Ref: "samples:1766000000000", Detail: "tcp internet 1.1.1.1:443 failed: timeout",
		}},
		RuledOut: []string{"link", "address", "gateway"},
		NextStep: "retry a probe from the same machine",
	}
	raw, err := json.Marshal(verdict)
	if err != nil {
		panic(err)
	}
	return store.Incident{
		ID:            "inc-1766000000000-internet",
		Kind:          store.KindOutage,
		Layer:         "internet",
		Phase:         store.IncidentRecovered,
		StartedAt:     now.Add(-time.Minute),
		DropStartedAt: now.Add(-time.Minute),
		LastFailureAt: now,
		EndedAt:       now,
		ClosedAt:      now.Add(30 * time.Second),
		Drops:         1,
		CloseReason:   "healthy for 30s",
		WindowFrom:    now.Add(-time.Hour),
		WindowTo:      now,
		Network:       "mac:aa:bb:cc:dd:ee:ff",
		Verdict:       raw,
		UpdatedAt:     now,
	}
}

// storeIncident writes one incident into a fresh database and returns its path.
func storeIncident(t *testing.T, inc store.Incident) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "lastgasp.db")
	s, err := store.Open(path)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if err := s.UpsertIncident(context.Background(), inc); err != nil {
		t.Fatalf("upsert incident: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
	return path
}

// --- tests --------------------------------------------------------------------

func TestHelpListsPhaseThreeCommands(t *testing.T) {
	out, err := runCLI("--help")
	if err != nil {
		t.Fatalf("--help: %v", err)
	}
	for _, cmd := range []string{"incidents", "show"} {
		if !strings.Contains(out, "  "+cmd+" ") {
			t.Errorf("root help missing command %q:\n%s", cmd, out)
		}
	}

	out, err = runCLI("incidents", "--help")
	if err != nil {
		t.Fatalf("incidents --help: %v", err)
	}
	for _, flag := range []string{"--limit", "--json", "--offline"} {
		if !strings.Contains(out, flag) {
			t.Errorf("incidents --help missing %s:\n%s", flag, out)
		}
	}

	out, err = runCLI("show", "--help")
	if err != nil {
		t.Fatalf("show --help: %v", err)
	}
	for _, flag := range []string{"--json", "--offline"} {
		if !strings.Contains(out, flag) {
			t.Errorf("show --help missing %s:\n%s", flag, out)
		}
	}
}

func TestIncidentsListFromStoredDatabase(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	path := storeIncident(t, incidentFixture(now))

	out, err := runCLI("incidents", "--offline", "--db", path)
	if err != nil {
		t.Fatalf("incidents: %v (out: %s)", err, out)
	}
	if !strings.Contains(out, "inc-1766000000000-internet") {
		t.Errorf("table should list the incident:\n%s", out)
	}
	if !strings.Contains(out, "internet") || !strings.Contains(out, "recovered") {
		t.Errorf("table should show layer and phase:\n%s", out)
	}
}

func TestIncidentsListJSON(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	path := storeIncident(t, incidentFixture(now))

	out, err := runCLI("incidents", "--offline", "--db", path, "--json")
	if err != nil {
		t.Fatalf("incidents --json: %v (out: %s)", err, out)
	}
	var payload struct {
		Schema    string           `json:"schema"`
		Count     int              `json:"count"`
		Incidents []store.Incident `json:"incidents"`
	}
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("output is not one JSON document (%v):\n%s", err, out)
	}
	if payload.Schema != "lastgasp.incidents.v1" || payload.Count != 1 || len(payload.Incidents) != 1 {
		t.Fatalf("payload = %+v", payload)
	}
	if payload.Incidents[0].ID != "inc-1766000000000-internet" {
		t.Errorf("incident id = %q", payload.Incidents[0].ID)
	}
}

func TestIncidentsWithNoDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.db")
	out, err := runCLI("incidents", "--offline", "--db", path)
	if code := exitCodeOf(t, err); code != ExitDegraded {
		t.Fatalf("exit = %d, want %d (out: %s)", code, ExitDegraded, out)
	}
	if !strings.Contains(out, "no incidents") {
		t.Errorf("output should say there are no incidents:\n%s", out)
	}
}

func TestIncidentsDoesNotCreateDatabase(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nope.db")
	_, _ = runCLI("incidents", "--offline", "--db", path)
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("incidents created files in %s: %v", dir, entries)
	}
}

func TestShowPrintsVerdictAndEvidence(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	path := storeIncident(t, incidentFixture(now))

	out, err := runCLI("show", "inc-1766000000000-internet", "--offline", "--db", path)
	// The verdict says a layer is broken, so the exit code is 2.
	if code := exitCodeOf(t, err); code != ExitBroken {
		t.Fatalf("exit = %d, want %d (out: %s)", code, ExitBroken, out)
	}
	for _, want := range []string{
		"inc-1766000000000-internet",
		"broken layer: internet",
		"ruled out: link, address, gateway",
		"next step:",
		"Evidence:",
		"ref: samples:1766000000000",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("show output missing %q:\n%s", want, out)
		}
	}
}

func TestShowJSON(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	path := storeIncident(t, incidentFixture(now))

	out, err := runCLI("show", "inc-1766000000000-internet", "--offline", "--db", path, "--json")
	if code := exitCodeOf(t, err); code != ExitBroken {
		t.Fatalf("exit = %d, want %d (out: %s)", code, ExitBroken, out)
	}
	var payload struct {
		Schema   string         `json:"schema"`
		Incident store.Incident `json:"incident"`
	}
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("output is not one JSON document (%v):\n%s", err, out)
	}
	if payload.Schema != "lastgasp.incident.v1" || payload.Incident.ID != "inc-1766000000000-internet" {
		t.Fatalf("payload = %+v", payload)
	}
	var v diagnose.Verdict
	if err := json.Unmarshal(payload.Incident.Verdict, &v); err != nil {
		t.Fatalf("stored verdict is not a verdict: %v", err)
	}
	if v.BrokenLayer != "internet" || v.Status != diagnose.StatusBroken {
		t.Errorf("verdict = %+v", v)
	}
}

func TestShowUnknownIncident(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	path := storeIncident(t, incidentFixture(now))

	_, err := runCLI("show", "inc-does-not-exist", "--offline", "--db", path)
	if code := exitCodeOf(t, err); code != ExitUsage {
		t.Fatalf("exit = %d, want %d", code, ExitUsage)
	}
	if !strings.Contains(err.Error(), "no incident") {
		t.Errorf("error = %v", err)
	}
}

func TestShowNeedsAnID(t *testing.T) {
	_, err := runCLI("show")
	if code := exitCodeOf(t, err); code != ExitUsage {
		t.Fatalf("exit = %d, want %d", code, ExitUsage)
	}
}

// --- live API -----------------------------------------------------------------

func TestIncidentsAndShowUseTheLiveAPI(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	inc := incidentFixture(now)
	srv := httptest.NewServer(api.Handler(incidentAPISource{incidents: []store.Incident{inc}}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	out, err := runCLI("incidents", "--addr", addr, "--db", filepath.Join(t.TempDir(), "missing.db"))
	if err != nil {
		t.Fatalf("incidents against live API: %v (out: %s)", err, out)
	}
	if !strings.Contains(out, inc.ID) {
		t.Errorf("live list should contain the incident:\n%s", out)
	}

	out, err = runCLI("show", inc.ID, "--addr", addr, "--db", filepath.Join(t.TempDir(), "missing.db"))
	if code := exitCodeOf(t, err); code != ExitBroken {
		t.Fatalf("exit = %d, want %d (out: %s)", code, ExitBroken, out)
	}
	if !strings.Contains(out, "broken layer: internet") {
		t.Errorf("live show output:\n%s", out)
	}
}

// incidentAPISource serves a fixed incident list through the real API handler.
type incidentAPISource struct {
	incidents []store.Incident
}

func (s incidentAPISource) Status(context.Context) daemon.Status { return daemon.Status{} }

func (s incidentAPISource) RecentSamples(context.Context, int) ([]store.Sample, error) {
	return nil, nil
}

func (s incidentAPISource) RecentEvents(context.Context, int) ([]store.TimelineEvent, error) {
	return nil, nil
}

func (s incidentAPISource) Networks(context.Context, int) ([]store.Network, error) {
	return nil, nil
}

func (s incidentAPISource) CoverageSince(context.Context, time.Time) ([]store.Coverage, error) {
	return nil, nil
}

func (s incidentAPISource) Incidents(_ context.Context, limit int) ([]store.Incident, error) {
	if limit > 0 && len(s.incidents) > limit {
		return s.incidents[:limit], nil
	}
	return s.incidents, nil
}

func (s incidentAPISource) IncidentByID(_ context.Context, id string) (store.Incident, bool, error) {
	for _, inc := range s.incidents {
		if inc.ID == id {
			return inc, true, nil
		}
	}
	return store.Incident{}, false, nil
}

func (s incidentAPISource) SamplesBetween(context.Context, time.Time, time.Time) ([]store.Sample, error) {
	return nil, nil
}

func (s incidentAPISource) EventsBetween(context.Context, time.Time, time.Time) ([]store.TimelineEvent, error) {
	return nil, nil
}

func (s incidentAPISource) IncidentEvidence(context.Context, store.Incident) ([]event.Event, error) {
	return nil, nil
}

func (s incidentAPISource) EvidenceForIncident(context.Context, string) ([]store.Evidence, error) {
	return nil, nil
}
