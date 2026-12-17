package store

import (
	"context"
	"errors"
	"path/filepath"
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
	s.Close() // simulate a crash: no EndWatching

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
	if len(rows) < 2 {
		t.Fatalf("coverage rows = %d", len(rows))
	}
	if rows[0].EndedAt.IsZero() {
		t.Error("dangling interval was not closed")
	}
	if rows[0].Note == "" {
		t.Error("closed dangling interval should say why")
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
