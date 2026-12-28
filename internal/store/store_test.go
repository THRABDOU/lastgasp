package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lanpus/lastgasp/internal/event"
)

var t0 = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

func openTest(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "lastgasp.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func probeEvent(at time.Time, ok bool) event.Event {
	kind := event.KindProbeFail
	if ok {
		kind = event.KindProbeOK
	}
	data := map[string]any{
		"role":   event.RoleInternet,
		"proto":  "tcp",
		"target": "1.1.1.1:443",
		"ok":     ok,
	}
	if ok {
		data["latency_ms"] = 12.5
	} else {
		data["class"] = "timeout"
		data["error"] = "i/o timeout"
	}
	return event.New(at, "eth0", event.LayerInternet, kind, data)
}

func TestMigrationsAndReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lastgasp.db")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	v, err := s.SchemaVersionOf(context.Background())
	if err != nil || v != SchemaVersion {
		t.Fatalf("schema version = %d, %v; want %d", v, err, SchemaVersion)
	}
	s.Close()

	// Reopening an existing database must not re-run migrations or lose data.
	s, err = Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s.Close()
	if _, err := s.Flush(context.Background()); err != nil {
		t.Fatalf("flush on reopened store: %v", err)
	}
}

func TestAppendFlushSamplesEventsAndRollups(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()

	s.Append(probeEvent(t0, true))
	s.Append(probeEvent(t0.Add(2*time.Second), false))
	s.Append(probeEvent(t0.Add(61*time.Second), true))
	s.Append(event.New(t0, "eth0", event.LayerLink, event.KindLinkDown, map[string]any{"carrier": false}))
	s.Append(event.New(t0, "eth0", event.LayerGateway, event.KindGatewayState,
		map[string]any{"ip": "192.168.1.1", "mac": "aa:bb", "neigh": "reachable", "resolved": true}))

	if got := s.Pending(); got != 5 {
		t.Fatalf("pending = %d, want 5", got)
	}
	res, err := s.Flush(ctx)
	if err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if res.Samples != 3 || res.Events != 2 {
		t.Fatalf("flushed %+v, want 3 samples and 2 events", res)
	}
	if s.Pending() != 0 {
		t.Errorf("pending after flush = %d", s.Pending())
	}

	samples, err := s.RecentSamples(ctx, 10)
	if err != nil {
		t.Fatalf("RecentSamples: %v", err)
	}
	if len(samples) != 3 {
		t.Fatalf("samples = %d, want 3", len(samples))
	}
	if samples[0].At != t0.Add(61*time.Second).UTC() || !samples[0].OK {
		t.Errorf("newest sample = %+v", samples[0])
	}
	failed := samples[1]
	if failed.OK || failed.Class != "timeout" || failed.Error != "i/o timeout" || failed.Iface != "eth0" {
		t.Errorf("failed sample = %+v", failed)
	}

	events, err := s.CountEvents(ctx, t0)
	if err != nil || events != 2 {
		t.Fatalf("events = %d, %v", events, err)
	}
	samplesN, err := s.CountSamples(ctx, t0)
	if err != nil || samplesN != 3 {
		t.Fatalf("samples count = %d, %v", samplesN, err)
	}

	// Rollups aggregate per minute, per layer/role/target.
	var probes, ok int
	var sum, max float64
	err = s.db.QueryRowContext(ctx, `SELECT probes, ok, latency_sum_ms, latency_max_ms FROM rollups
		WHERE bucket_start = ? AND layer = ? AND role = ? AND target = ?`,
		t0.UnixMilli()-t0.UnixMilli()%60000, "internet", event.RoleInternet, "1.1.1.1:443").
		Scan(&probes, &ok, &sum, &max)
	if err != nil {
		t.Fatalf("rollup query: %v", err)
	}
	if probes != 2 || ok != 1 || sum != 12.5 || max != 12.5 {
		t.Errorf("rollup = probes %d ok %d sum %v max %v", probes, ok, sum, max)
	}

	st := s.Stats()
	if st.SamplesWritten != 3 || st.EventsWritten != 2 || st.Flushes != 1 || st.Errors != 0 {
		t.Errorf("stats = %+v", st)
	}
}

func TestFlushOfNothingIsCheapAndSuccessful(t *testing.T) {
	s := openTest(t)
	res, err := s.Flush(context.Background())
	if err != nil || res.Samples != 0 || res.Events != 0 {
		t.Fatalf("empty flush = %+v, %v", res, err)
	}
}

func TestReadOnlyOpen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lastgasp.db")

	if _, err := OpenReadOnly(path); !errors.Is(err, ErrNoDatabase) {
		t.Fatalf("missing database error = %v, want ErrNoDatabase", err)
	}

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s.Append(probeEvent(t0, true))
	if _, err := s.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.Close()

	ro, err := OpenReadOnly(path)
	if err != nil {
		t.Fatalf("OpenReadOnly: %v", err)
	}
	defer ro.Close()
	n, err := ro.CountSamples(context.Background(), t0)
	if err != nil || n != 1 {
		t.Fatalf("read-only count = %d, %v", n, err)
	}
	ro.Append(probeEvent(t0, true)) // must be a no-op, not a panic
	if _, err := ro.Flush(context.Background()); err != nil {
		t.Fatalf("read-only flush: %v", err)
	}
}

func TestCoverageBeginEndAndSummary(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()

	// First ever start: no gap to invent.
	gap, err := s.BeginWatching(ctx, t0, time.Minute, "daemon start")
	if err != nil {
		t.Fatalf("BeginWatching: %v", err)
	}
	if gap.DurationS != 0 {
		t.Errorf("first start invented a gap: %+v", gap)
	}
	cur, ok, err := s.CurrentCoverage(ctx)
	if err != nil || !ok || !cur.Watching {
		t.Fatalf("current coverage = %+v, %v, %v", cur, ok, err)
	}

	if err := s.EndWatching(ctx, t0.Add(10*time.Minute), "daemon stop"); err != nil {
		t.Fatal(err)
	}

	// Restart 30 minutes later: the 20 unobserved minutes must become a gap.
	gap, err = s.BeginWatching(ctx, t0.Add(30*time.Minute), time.Minute, "daemon start")
	if err != nil {
		t.Fatal(err)
	}
	if gap.Reason != "not running" || gap.DurationS < 19*60 || gap.DurationS > 21*60 {
		t.Errorf("gap = %+v, want ~20 minutes of not running", gap)
	}

	sum, err := s.CoverageSummary(ctx, t0, t0.Add(31*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if !sum.Open {
		t.Error("summary should report the open watching interval")
	}
	if sum.Gaps != 1 || sum.LastGapReason != "not running" {
		t.Errorf("summary gaps = %+v", sum)
	}
	if sum.WatchingS < 10*60 || sum.WatchingS > 11*60 {
		t.Errorf("watching = %.1fs, want ~600s", sum.WatchingS)
	}
	if sum.GapS < 19*60 || sum.GapS > 21*60 {
		t.Errorf("gap = %.1fs, want ~1200s", sum.GapS)
	}
	if sum.Covered < 0.3 || sum.Covered > 0.4 {
		t.Errorf("covered fraction = %.3f, want ~0.33", sum.Covered)
	}
}

func TestSuspendCreatesGapNotOutage(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if _, err := s.BeginWatching(ctx, t0, time.Minute, "daemon start"); err != nil {
		t.Fatal(err)
	}

	sleepFrom := t0.Add(5 * time.Minute)
	wakeAt := t0.Add(65 * time.Minute)
	if err := s.Suspend(ctx, sleepFrom, wakeAt, "suspend"); err != nil {
		t.Fatalf("Suspend: %v", err)
	}

	rows, err := s.CoverageSince(ctx, t0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("coverage rows = %d, want watching, gap, watching", len(rows))
	}
	if !rows[0].Watching || rows[1].Watching || !rows[2].Watching {
		t.Errorf("row watching flags = %v %v %v", rows[0].Watching, rows[1].Watching, rows[2].Watching)
	}
	if rows[1].Reason != "suspend" || rows[1].EndedAt.Sub(rows[1].StartedAt) != time.Hour {
		t.Errorf("suspend gap = %+v", rows[1])
	}
	if !rows[2].EndedAt.IsZero() || rows[2].Reason != "resumed" {
		t.Errorf("reopened row = %+v", rows[2])
	}
}

func TestDanglingCoverageIsClosedByRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lastgasp.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := s.BeginWatching(ctx, t0, time.Minute, "daemon start"); err != nil {
		t.Fatal(err)
	}
	last := t0.Add(3 * time.Minute)
	s.Append(probeEvent(t0.Add(time.Minute), true))
	s.Append(event.New(last, "eth0", event.LayerLink, event.KindLinkState, nil))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.BeginWatching(ctx, t0.Add(time.Hour), time.Minute, "daemon start"); err != nil {
		t.Fatal(err)
	}
	rows, err := s.CoverageSince(ctx, t0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("coverage rows = %d", len(rows))
	}
	if !rows[0].EndedAt.Equal(last) || rows[1].Watching || !rows[1].StartedAt.Equal(last) || !rows[1].EndedAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("unexpected reconstructed gap: %+v", rows)
	}
	if rows[0].Note == "" {
		t.Error("closed dangling interval should say why")
	}
}

func TestRestartWithoutDurableObservations(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if _, err := s.BeginWatching(ctx, t0, 0, "start"); err != nil {
		t.Fatal(err)
	}
	gap, err := s.BeginWatching(ctx, t0.Add(time.Hour), 0, "restart")
	if err != nil || !gap.Start.Equal(t0) || gap.DurationS != 3600 {
		t.Fatalf("restart without observations: %+v, %v", gap, err)
	}
}

func TestObserveNetwork(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()

	id1, err := s.ObserveNetwork(ctx, t0, "wlan0", "192.168.1.1", "aa:bb:cc:dd:ee:ff", "Home")
	if err != nil {
		t.Fatal(err)
	}
	id2, err := s.ObserveNetwork(ctx, t0.Add(time.Minute), "wlan0", "192.168.1.1", "aa:bb:cc:dd:ee:ff", "Home")
	if err != nil {
		t.Fatal(err)
	}
	if id1 != id2 {
		t.Errorf("same network got two identities: %q and %q", id1, id2)
	}
	if _, err := s.ObserveNetwork(ctx, t0, "wlan0", "192.168.1.1", "11:22:33:44:55:66", "Cafe"); err != nil {
		t.Fatal(err)
	}

	nets, err := s.Networks(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(nets) != 2 {
		t.Fatalf("networks = %d, want 2", len(nets))
	}
	if nets[0].SSID != "Home" || !nets[0].LastSeen.Equal(t0.Add(time.Minute)) {
		t.Errorf("newest network = %+v", nets[0])
	}
}

// openOldSchema creates a database at path with only the first n migrations
// applied and user_version set to the highest of them, like an older binary
// would have left it.
func openOldSchema(t *testing.T, path string, n int) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", dsn(path, false))
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	for i := 0; i < n; i++ {
		for _, stmt := range migrations[i].stmts {
			if _, err := db.Exec(stmt); err != nil {
				t.Fatalf("migration %d: %v", migrations[i].version, err)
			}
		}
	}
	if _, err := db.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, migrations[n-1].version)); err != nil {
		t.Fatalf("set user_version: %v", err)
	}
	return db
}

func TestMigrationV1ToLatest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lastgasp.db")
	db := openOldSchema(t, path, 1)
	ms := t0.UnixMilli()
	if _, err := db.Exec(`INSERT INTO samples (at, layer, role, proto, target, ok, latency_ms, class, error, iface)
		VALUES (?, 'internet', 'internet', 'tcp', '1.1.1.1:443', 1, 12.5, '', '', 'eth0')`, ms); err != nil {
		t.Fatalf("insert old sample: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO events (at, layer, kind, iface, data)
		VALUES (?, 'link', 'link.down', 'eth0', '{"carrier":false}')`, ms); err != nil {
		t.Fatalf("insert old event: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO networks (identity, iface, gateway_ip, gateway_mac, ssid, first_seen, last_seen)
		VALUES ('eth0|aa:bb:cc:dd:ee:ff', 'eth0', '192.168.1.1', 'aa:bb:cc:dd:ee:ff', '', ?, ?)`, ms, ms); err != nil {
		t.Fatalf("insert old network: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close old db: %v", err)
	}

	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open v1 database: %v", err)
	}
	defer s.Close()
	ctx := context.Background()
	if v, err := s.SchemaVersionOf(ctx); err != nil || v != SchemaVersion {
		t.Fatalf("schema version after migration = %d, %v; want %d", v, err, SchemaVersion)
	}
	samples, err := s.RecentSamples(ctx, 10)
	if err != nil || len(samples) != 1 || samples[0].Layer != "internet" || samples[0].LatencyMs != 12.5 {
		t.Fatalf("old samples after migration = %+v, %v", samples, err)
	}
	events, err := s.RecentEvents(ctx, 10)
	if err != nil || len(events) != 1 || events[0].Kind != "link.down" {
		t.Fatalf("old events after migration = %+v, %v", events, err)
	}
	nets, err := s.Networks(ctx, 10)
	if err != nil || len(nets) != 1 || nets[0].GatewayMAC != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("old networks after migration = %+v, %v", nets, err)
	}
	// The v2, v3 and v4 tables must now be usable.
	if rows, err := s.Incidents(ctx, 10); err != nil || len(rows) != 0 {
		t.Fatalf("incidents on migrated db = %+v, %v", rows, err)
	}
	if rows, err := s.EvidenceForIncident(ctx, "x"); err != nil || len(rows) != 0 {
		t.Fatalf("evidence on migrated db = %+v, %v", rows, err)
	}
	if err := s.UpsertIncident(ctx, Incident{
		ID: "inc-v1-migrated", Layer: "link", Phase: IncidentRecovered, StartedAt: t0, DropStartedAt: t0,
		LastFailureAt: t0, EndedAt: t0.Add(time.Second), WindowFrom: t0, WindowTo: t0.Add(time.Second),
	}); err != nil {
		t.Fatalf("upsert after migration: %v", err)
	}
}

func TestMigrationV2ToLatest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lastgasp.db")
	db := openOldSchema(t, path, 2)
	ms := t0.UnixMilli()
	if _, err := db.Exec(`INSERT INTO samples (at, layer, role, proto, target, ok, latency_ms, class, error, iface)
		VALUES (?, 'dns', 'dns-configured', 'dns-udp', '192.168.1.1:53', 0, 0, 'timeout', 'i/o timeout', 'eth0')`, ms); err != nil {
		t.Fatalf("insert old sample: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO incidents (id, kind, layer, phase, started_at, drop_started_at, last_failure_at,
		drops, window_from, window_to, verdict, updated_at)
		VALUES ('inc-v2-kept', 'outage', 'dns', 'recovered', ?, ?, ?, 2, ?, ?, '{"broken_layer":"dns"}', ?)`,
		ms, ms, ms, ms-1000, ms+1000, ms); err != nil {
		t.Fatalf("insert old incident: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close old db: %v", err)
	}

	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open v2 database: %v", err)
	}
	defer s.Close()
	ctx := context.Background()
	if v, err := s.SchemaVersionOf(ctx); err != nil || v != SchemaVersion {
		t.Fatalf("schema version after migration = %d, %v; want %d", v, err, SchemaVersion)
	}
	inc, ok, err := s.IncidentByID(ctx, "inc-v2-kept")
	if err != nil || !ok {
		t.Fatalf("old incident after migration = %+v, %v, %v", inc, ok, err)
	}
	if inc.Drops != 2 || inc.Layer != "dns" || string(inc.Verdict) != `{"broken_layer":"dns"}` {
		t.Errorf("old incident changed by migration: %+v", inc)
	}
	samples, err := s.RecentSamples(ctx, 10)
	if err != nil || len(samples) != 1 || samples[0].OK {
		t.Fatalf("old samples after migration = %+v, %v", samples, err)
	}
	// v3 evidence table is usable after the migration.
	if err := s.UpsertEvidence(ctx, Evidence{
		IncidentID: "inc-v2-kept", Kind: EvidenceCapture, Path: "/tmp/capture.pcapng",
		From: t0, To: t0.Add(time.Second), CreatedAt: t0,
	}); err != nil {
		t.Fatalf("evidence upsert after migration: %v", err)
	}
	if rows, err := s.EvidenceForIncident(ctx, "inc-v2-kept"); err != nil || len(rows) != 1 {
		t.Fatalf("evidence after migration = %+v, %v", rows, err)
	}
}

func TestNewerSchemaRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lastgasp.db")
	db, err := sql.Open("sqlite", dsn(path, false))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`PRAGMA user_version = 99`); err != nil {
		t.Fatalf("set user_version: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(path); err == nil {
		s.Close()
		t.Fatal("Open accepted a database from a newer schema")
	} else if !strings.Contains(err.Error(), "newer") {
		t.Fatalf("error = %v, want a newer-schema refusal", err)
	}
}

func TestSamplesAndEventsBetween(t *testing.T) {
	// Use a base in the recent past so the zero-until ("until now") clamp is
	// deterministic regardless of the wall clock.
	t0 := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	path := filepath.Join(t.TempDir(), "lastgasp.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	// Rows before, on, inside and after the bounds, appended out of order.
	for _, off := range []time.Duration{-2 * time.Second, 10 * time.Second, 0, 5 * time.Second, 3 * time.Second} {
		s.Append(probeEvent(t0.Add(off), true))
	}
	for _, off := range []time.Duration{-time.Second, 4 * time.Second, 0, 20 * time.Second} {
		s.Append(event.New(t0.Add(off), "eth0", event.LayerLink, event.KindLinkUp, map[string]any{"carrier": true}))
	}
	if _, err := s.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	ro, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()

	samples, err := ro.SamplesBetween(ctx, t0, t0.Add(6*time.Second))
	if err != nil {
		t.Fatalf("SamplesBetween: %v", err)
	}
	if len(samples) != 3 {
		t.Fatalf("samples in range = %d, want 3 (inclusive bounds: 0s, 3s, 5s)", len(samples))
	}
	for i := 1; i < len(samples); i++ {
		if samples[i].At.Before(samples[i-1].At) {
			t.Fatalf("samples not ascending: %v then %v", samples[i-1].At, samples[i].At)
		}
	}
	if !samples[0].At.Equal(t0) || !samples[len(samples)-1].At.Equal(t0.Add(5*time.Second)) {
		t.Errorf("sample bounds = %v .. %v", samples[0].At, samples[len(samples)-1].At)
	}

	events, err := ro.EventsBetween(ctx, t0, t0.Add(4*time.Second))
	if err != nil {
		t.Fatalf("EventsBetween: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("events in range = %d, want 2 (at 0 and 4s)", len(events))
	}
	if !events[0].At.Equal(t0) || !events[1].At.Equal(t0.Add(4*time.Second)) {
		t.Errorf("event times = %v, %v", events[0].At, events[1].At)
	}
	if len(events[0].Data) == 0 {
		t.Error("event data was not returned")
	}

	// A zero until is clamped to now: the rows are two hours in the past, so an
	// open-ended query starting 3s before the first row must see every row.
	all, err := ro.SamplesBetween(ctx, t0.Add(-3*time.Second), time.Time{})
	if err != nil || len(all) != 5 {
		t.Fatalf("zero until samples = %d, %v; want 5", len(all), err)
	}
	allEvents, err := ro.EventsBetween(ctx, t0.Add(-3*time.Second), time.Time{})
	if err != nil || len(allEvents) != 4 {
		t.Fatalf("zero until events = %d, %v; want 4", len(allEvents), err)
	}

	// An empty window returns nothing rather than erroring.
	none, err := ro.SamplesBetween(ctx, t0.Add(time.Hour), t0.Add(2*time.Hour))
	if err != nil || len(none) != 0 {
		t.Fatalf("empty window = %d, %v", len(none), err)
	}
	noneEvents, err := ro.EventsBetween(ctx, t0.Add(time.Hour), t0.Add(2*time.Hour))
	if err != nil || len(noneEvents) != 0 {
		t.Fatalf("empty event window = %d, %v", len(noneEvents), err)
	}
}

func TestIncidentEvidenceStopsAtEvidenceSeq(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	at := t0.Add(time.Second)

	// All rows share one millisecond, as two probes finishing in the same
	// millisecond do. The verdict saw only the first three publishes.
	state := func(seq uint64, layer event.Layer, kind string) event.Event {
		ev := event.New(at, "eth0", layer, kind, map[string]any{"ok": true})
		ev.Seq = seq
		return ev
	}
	probe := func(seq uint64, target string, ok bool) event.Event {
		ev := probeEvent(at, ok)
		ev.Data["target"] = target
		ev.Seq = seq
		return ev
	}
	for _, ev := range []event.Event{
		state(1, event.LayerLink, event.KindLinkState),
		probe(2, "1.1.1.1:443", false),
		state(3, event.LayerGateway, event.KindGatewayState),
		state(4, event.LayerAddress, event.KindAddressState),
		probe(5, "9.9.9.9:443", true),
	} {
		s.Append(ev)
	}
	if _, err := s.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	inc := Incident{
		ID: "inc-seq", Kind: KindOutage, Layer: "internet", Phase: IncidentRecovered,
		StartedAt: at, DropStartedAt: at, LastFailureAt: at, EndedAt: at,
		WindowFrom: at.Add(-time.Second), WindowTo: at, EvidenceSeq: 3,
	}
	if err := s.UpsertIncident(ctx, inc); err != nil {
		t.Fatal(err)
	}
	back, ok, err := s.IncidentByID(ctx, inc.ID)
	if err != nil || !ok || back.EvidenceSeq != 3 {
		t.Fatalf("stored incident = %+v, %v, %v; want EvidenceSeq 3", back, ok, err)
	}
	events, err := s.IncidentEvidence(ctx, back)
	if err != nil {
		t.Fatalf("IncidentEvidence: %v", err)
	}
	if len(events) != 3 {
		t.Fatalf("evidence rows = %d (%+v), want 3 (publishes 1, 2, 3)", len(events), events)
	}
	for _, ev := range events {
		if ev.Seq != 0 && ev.Seq > 3 {
			t.Errorf("evidence includes later publish seq %d: %+v", ev.Seq, ev)
		}
	}
	if got, err := s.MaxSeq(ctx); err != nil || got != 5 {
		t.Fatalf("MaxSeq = %d, %v; want 5", got, err)
	}
}

func TestReadOnlyV3IncidentEvidenceUsesTimestampWindow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lastgasp.db")
	db := openOldSchema(t, path, 3)
	ms := t0.UnixMilli()
	if _, err := db.Exec(`INSERT INTO samples (at, layer, role, proto, target, ok, latency_ms, class, error, iface)
		VALUES (?, 'internet', 'internet', 'tcp', '1.1.1.1:443', 0, 0, 'timeout', 'i/o timeout', 'eth0')`, ms); err != nil {
		t.Fatalf("insert v3 sample: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO events (at, layer, kind, iface, data)
		VALUES (?, 'gateway', 'gateway.state', 'eth0', '{"ip":"192.168.1.1"}')`, ms); err != nil {
		t.Fatalf("insert v3 event: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO incidents (id, kind, layer, phase, started_at, drop_started_at,
		last_failure_at, ended_at, drops, window_from, window_to, verdict, updated_at)
		VALUES ('inc-v3', 'outage', 'internet', 'recovered', ?, ?, ?, ?, 1, ?, ?, '{}', ?)`,
		ms, ms, ms, ms, ms-1000, ms, ms); err != nil {
		t.Fatalf("insert v3 incident: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	ro, err := OpenReadOnly(path)
	if err != nil {
		t.Fatalf("OpenReadOnly: %v", err)
	}
	defer ro.Close()
	ctx := context.Background()
	inc, ok, err := ro.IncidentByID(ctx, "inc-v3")
	if err != nil || !ok {
		t.Fatalf("IncidentByID on v3 read-only = %+v, %v, %v", inc, ok, err)
	}
	if inc.EvidenceSeq != 0 {
		t.Errorf("v3 incident EvidenceSeq = %d, want 0", inc.EvidenceSeq)
	}
	events, err := ro.IncidentEvidence(ctx, inc)
	if err != nil {
		t.Fatalf("IncidentEvidence on v3 read-only: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("v3 evidence rows = %d, want 2", len(events))
	}
	if got, err := ro.MaxSeq(ctx); err != nil || got != 0 {
		t.Fatalf("MaxSeq on v3 read-only = %d, %v; want 0", got, err)
	}
}

func TestConcurrentAppends(t *testing.T) {
	s := openTest(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				s.Append(probeEvent(t0.Add(time.Duration(j)*time.Millisecond), n%2 == 0))
			}
		}(i)
	}
	wg.Wait()
	if got := s.Pending(); got != 400 {
		t.Fatalf("pending = %d, want 400", got)
	}
	res, err := s.Flush(context.Background())
	if err != nil || res.Samples != 400 {
		t.Fatalf("flush = %+v, %v", res, err)
	}
}
