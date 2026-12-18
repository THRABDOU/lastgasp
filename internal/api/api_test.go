package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lanpus/lastgasp/internal/daemon"
	"github.com/lanpus/lastgasp/internal/event"
	"github.com/lanpus/lastgasp/internal/store"
)

type fakeSource struct {
	status    daemon.Status
	samples   []store.Sample
	events    []store.TimelineEvent
	networks  []store.Network
	coverage  []store.Coverage
	incidents []store.Incident

	lastLimit  int
	lastSince  time.Time
	lastID     string
	err        error
	statusCall int

	// Phase 5 additions used by phase5_test.go.
	betweenSamples   []store.Sample
	betweenEvents    []store.TimelineEvent
	evidenceEvents   []event.Event
	evidence         []store.Evidence
	lastBetweenUntil time.Time
	betweenCalls     int
	lastEvidenceID   string
	exportCalls      int
}

func (f *fakeSource) Status(context.Context) daemon.Status {
	f.statusCall++
	return f.status
}
func (f *fakeSource) RecentSamples(_ context.Context, limit int) ([]store.Sample, error) {
	f.lastLimit = limit
	return f.samples, f.err
}
func (f *fakeSource) RecentEvents(_ context.Context, limit int) ([]store.TimelineEvent, error) {
	f.lastLimit = limit
	return f.events, f.err
}
func (f *fakeSource) Networks(_ context.Context, limit int) ([]store.Network, error) {
	f.lastLimit = limit
	return f.networks, f.err
}
func (f *fakeSource) CoverageSince(_ context.Context, since time.Time) ([]store.Coverage, error) {
	f.lastSince = since
	return f.coverage, f.err
}
func (f *fakeSource) Incidents(_ context.Context, limit int) ([]store.Incident, error) {
	f.lastLimit = limit
	return f.incidents, f.err
}
func (f *fakeSource) IncidentByID(_ context.Context, id string) (store.Incident, bool, error) {
	f.lastID = id
	if f.err != nil {
		return store.Incident{}, false, f.err
	}
	for _, inc := range f.incidents {
		if inc.ID == id {
			return inc, true, nil
		}
	}
	return store.Incident{}, false, nil
}

// Phase 5: the range and evidence methods of Source. The fake returns the
// same rows as the recent queries filtered to [since, until]; tests may set
// evidence/evidenceEvents explicitly.
func (f *fakeSource) SamplesBetween(_ context.Context, since, until time.Time) ([]store.Sample, error) {
	f.lastSince = since
	f.lastBetweenUntil = until
	f.betweenCalls++
	if f.err != nil {
		return nil, f.err
	}
	if f.betweenSamples != nil {
		return f.betweenSamples, nil
	}
	var out []store.Sample
	for _, s := range f.samples {
		if !s.At.Before(since) && !s.At.After(until) {
			out = append(out, s)
		}
	}
	return out, nil
}
func (f *fakeSource) EventsBetween(_ context.Context, since, until time.Time) ([]store.TimelineEvent, error) {
	f.lastBetweenUntil = until
	f.betweenCalls++
	if f.err != nil {
		return nil, f.err
	}
	if f.betweenEvents != nil {
		return f.betweenEvents, nil
	}
	var out []store.TimelineEvent
	for _, e := range f.events {
		if !e.At.Before(since) && !e.At.After(until) {
			out = append(out, e)
		}
	}
	return out, nil
}
func (f *fakeSource) IncidentEvidence(_ context.Context, inc store.Incident) ([]event.Event, error) {
	f.lastEvidenceID = inc.ID
	if f.err != nil {
		return nil, f.err
	}
	return f.evidenceEvents, nil
}
func (f *fakeSource) EvidenceForIncident(_ context.Context, id string) ([]store.Evidence, error) {
	f.lastEvidenceID = id
	if f.err != nil {
		return nil, f.err
	}
	return f.evidence, nil
}

func newFake() *fakeSource {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	return &fakeSource{
		status: daemon.Status{
			Schema: daemon.StatusSchema, Source: "daemon", DaemonRunning: true, At: now,
			Coverage: store.CoverageSummary{Since: now.Add(-time.Hour), Until: now, WatchingS: 3600, Covered: 1},
		},
		samples:  []store.Sample{{At: now, Layer: "internet", Role: "internet", Proto: "tcp", Target: "1.1.1.1:443", OK: true, LatencyMs: 12}},
		events:   []store.TimelineEvent{{At: now, Layer: "link", Kind: "link.state", Data: json.RawMessage(`{"up":true}`)}},
		networks: []store.Network{{Identity: "eth0|aa:bb:cc:dd:ee:ff", Iface: "eth0", GatewayIP: "192.168.1.1"}},
		coverage: []store.Coverage{{ID: 1, StartedAt: now.Add(-time.Hour), Watching: true, Reason: "daemon start"}},
		incidents: []store.Incident{{
			ID: "inc-1766000000000-internet", Kind: store.KindOutage, Layer: "internet", Phase: store.IncidentRecovered,
			StartedAt: now.Add(-time.Minute), EndedAt: now, Drops: 1, Network: "mac:aa:bb:cc:dd:ee:ff",
			Verdict: json.RawMessage(`{"broken_layer":"internet","status":"broken"}`),
		}},
	}
}

func do(t *testing.T, h http.Handler, method, target string, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decode(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("response is not JSON (%v): %s", err, rec.Body.String())
	}
	return m
}

func TestStatusEndpoint(t *testing.T) {
	src := newFake()
	h := Handler(src)
	rec := do(t, h, http.MethodGet, "/v1/status", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	if src.statusCall != 1 {
		t.Errorf("Status calls = %d, want 1", src.statusCall)
	}
	m := decode(t, rec)
	if m["schema"] != daemon.StatusSchema || m["source"] != "daemon" || m["daemon_running"] != true {
		t.Errorf("status body = %v", m)
	}
}

func TestHistoryEndpointsAndLimits(t *testing.T) {
	src := newFake()
	h := Handler(src)

	rec := do(t, h, http.MethodGet, "/v1/samples", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("/v1/samples = %d", rec.Code)
	}
	m := decode(t, rec)
	if m["schema"] != "lastgasp.samples.v1" || m["count"].(float64) != 1 || src.lastLimit != defaultLimit {
		t.Errorf("samples body = %v, lastLimit = %d", m, src.lastLimit)
	}

	rec = do(t, h, http.MethodGet, "/v1/samples?limit=7", "")
	if rec.Code != http.StatusOK || src.lastLimit != 7 {
		t.Errorf("/v1/samples?limit=7 = %d, limit passed = %d", rec.Code, src.lastLimit)
	}
	rec = do(t, h, http.MethodGet, "/v1/samples?limit=99999", "")
	if rec.Code != http.StatusOK || src.lastLimit != maxLimit {
		t.Errorf("/v1/samples?limit=99999 = %d, limit passed = %d, want clamped to %d", rec.Code, src.lastLimit, maxLimit)
	}
	for _, bad := range []string{"0", "-3", "abc", "1.5"} {
		rec = do(t, h, http.MethodGet, "/v1/samples?limit="+bad, "")
		if rec.Code != http.StatusBadRequest {
			t.Errorf("limit=%s status = %d, want 400", bad, rec.Code)
		}
		if m := decode(t, rec); m["error"] == nil {
			t.Errorf("limit=%s has no error message: %v", bad, m)
		}
	}

	for _, ep := range []struct{ path, schema, key string }{
		{"/v1/events", "lastgasp.events.v1", "events"},
		{"/v1/networks", "lastgasp.networks.v1", "networks"},
		{"/v1/coverage", "lastgasp.coverage.v1", "coverage"},
	} {
		rec = do(t, h, http.MethodGet, ep.path, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("%s = %d: %s", ep.path, rec.Code, rec.Body.String())
		}
		m := decode(t, rec)
		if m["schema"] != ep.schema || m["count"].(float64) != 1 {
			t.Errorf("%s body = %v", ep.path, m)
		}
		if rows, ok := m[ep.key].([]any); !ok || len(rows) != 1 {
			t.Errorf("%s %s = %v, want one row", ep.path, ep.key, m[ep.key])
		}
	}
}

func TestIncidentEndpoints(t *testing.T) {
	src := newFake()
	h := Handler(src)

	rec := do(t, h, http.MethodGet, "/v1/incidents", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("/v1/incidents = %d: %s", rec.Code, rec.Body.String())
	}
	m := decode(t, rec)
	if m["schema"] != "lastgasp.incidents.v1" || m["count"].(float64) != 1 {
		t.Errorf("incidents body = %v", m)
	}
	rows, ok := m["incidents"].([]any)
	if !ok || len(rows) != 1 {
		t.Fatalf("incidents = %v, want one row", m["incidents"])
	}
	first, _ := rows[0].(map[string]any)
	if first["id"] != "inc-1766000000000-internet" || first["layer"] != "internet" {
		t.Errorf("incident row = %v", first)
	}

	rec = do(t, h, http.MethodGet, "/v1/incidents/inc-1766000000000-internet", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("/v1/incidents/<id> = %d: %s", rec.Code, rec.Body.String())
	}
	m = decode(t, rec)
	if m["schema"] != "lastgasp.incident.v1" {
		t.Errorf("incident body = %v", m)
	}
	inc, ok := m["incident"].(map[string]any)
	if !ok || inc["id"] != "inc-1766000000000-internet" {
		t.Errorf("incident = %v", m["incident"])
	}
	if src.lastID != "inc-1766000000000-internet" {
		t.Errorf("id passed = %q", src.lastID)
	}

	rec = do(t, h, http.MethodGet, "/v1/incidents/does-not-exist", "")
	if rec.Code != http.StatusNotFound {
		t.Errorf("unknown incident = %d, want 404", rec.Code)
	}
}

func TestCoverageSinceParam(t *testing.T) {
	src := newFake()
	h := Handler(src)

	before := time.Now().Add(-24 * time.Hour)
	rec := do(t, h, http.MethodGet, "/v1/coverage", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("coverage default = %d", rec.Code)
	}
	delta := src.lastSince.Sub(before)
	if delta < -2*time.Second || delta > 2*time.Second {
		t.Errorf("default since = %v, want ~24h ago (%v)", src.lastSince, before)
	}

	rec = do(t, h, http.MethodGet, "/v1/coverage?since=2026-12-16T00:00:00Z", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("coverage with since = %d", rec.Code)
	}
	want := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	if !src.lastSince.Equal(want) {
		t.Errorf("since passed = %v, want %v", src.lastSince, want)
	}
	rec = do(t, h, http.MethodGet, "/v1/coverage?since=yesterday", "")
	if rec.Code != http.StatusBadRequest {
		t.Errorf("bad since = %d, want 400", rec.Code)
	}
}

func TestErrorsAndMethodPolicy(t *testing.T) {
	src := newFake()
	src.err = errors.New("disk on fire")
	h := Handler(src)

	// Read-only API: nothing but GET/HEAD is accepted anywhere, including on
	// unknown paths and on status.
	for _, target := range []string{"/v1/status", "/v1/samples", "/v1/events", "/v1/networks", "/v1/coverage", "/v1/incidents", "/nope"} {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
			rec := do(t, h, method, target, `{"x":1}`)
			if rec.Code != http.StatusMethodNotAllowed {
				t.Errorf("%s %s = %d, want 405", method, target, rec.Code)
			}
			if allow := rec.Header().Get("Allow"); !strings.Contains(allow, "GET") {
				t.Errorf("%s %s Allow = %q", method, target, allow)
			}
			_ = decode(t, rec)
		}
	}
	rec := do(t, h, http.MethodHead, "/v1/status", "")
	if rec.Code != http.StatusOK {
		t.Errorf("HEAD /v1/status = %d, want 200", rec.Code)
	}

	rec = do(t, h, http.MethodGet, "/v1/unknown", "")
	if rec.Code != http.StatusNotFound {
		t.Errorf("unknown path = %d, want 404", rec.Code)
	}
	if m := decode(t, rec); !strings.Contains(m["error"].(string), "/v1/unknown") {
		t.Errorf("404 body = %v", m)
	}

	for _, path := range []string{"/v1/samples", "/v1/events", "/v1/networks", "/v1/coverage", "/v1/incidents"} {
		rec := do(t, h, http.MethodGet, path, "")
		if rec.Code != http.StatusInternalServerError {
			t.Errorf("%s with store error = %d, want 500", path, rec.Code)
		}
		if m := decode(t, rec); !strings.Contains(m["error"].(string), "disk on fire") {
			t.Errorf("%s error body = %v", path, m)
		}
	}
}

func TestHealthz(t *testing.T) {
	h := Handler(newFake())
	rec := do(t, h, http.MethodGet, "/healthz", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz = %d", rec.Code)
	}
	if m := decode(t, rec); m["ok"] != true {
		t.Errorf("healthz body = %v", m)
	}
}
