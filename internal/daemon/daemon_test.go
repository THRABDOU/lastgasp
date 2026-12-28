package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lanpus/lastgasp/internal/event"
	"github.com/lanpus/lastgasp/internal/probe"
	"github.com/lanpus/lastgasp/internal/store"
	"github.com/lanpus/lastgasp/internal/watch"
)

// --- fakes -------------------------------------------------------------------

type fakeSnapshotter struct {
	mu   sync.Mutex
	snap watch.Snapshot
}

func (f *fakeSnapshotter) Snapshot(context.Context) (watch.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.snap
	if s.At.IsZero() {
		s.At = time.Now()
	}
	return s, nil
}

func (f *fakeSnapshotter) set(s watch.Snapshot) {
	f.mu.Lock()
	f.snap = s
	f.mu.Unlock()
}

func baseSnap() watch.Snapshot {
	return watch.Snapshot{
		Hostname: "testhost",
		Platform: "test",
		Interfaces: []watch.Iface{{
			Name: "eth0", Index: 2, Up: true, Carrier: true,
			MAC: "aa:bb:cc:dd:ee:01", Addrs: []string{"192.168.1.42/24"},
		}},
		DefaultRoute: watch.DefaultRoute{Iface: "eth0", Gateway: "192.168.1.1", Metric: 100, HasGateway: true},
		GatewayMAC:   "aa:bb:cc:dd:ee:ff",
		GatewayNeigh: watch.NeighReachable,
		DNS:          []string{"192.168.1.1"},
	}
}

type fakePinger struct {
	calls atomic.Int64
	err   error
}

func (p *fakePinger) Ping(_ context.Context, _ netip.Addr, _ time.Duration) (time.Duration, error) {
	p.calls.Add(1)
	if p.err != nil {
		return 0, p.err
	}
	return 5 * time.Millisecond, nil
}

func noopWatcher() watch.Watcher {
	return watch.WatcherFunc(func(ctx context.Context, _ func(event.Event)) error {
		<-ctx.Done()
		return nil
	})
}

func noopLifecycle(ctx context.Context, _ func(event.Event)) { <-ctx.Done() }

func okTCP(_ context.Context, layer event.Layer, role, target string, _ time.Duration) probe.Result {
	return probe.Result{Layer: layer, Role: role, Proto: "tcp", Target: target, OK: true, Latency: 3 * time.Millisecond}
}

func okDNS(_ context.Context, role string, server netip.Addr, _ string, _ time.Duration) probe.Result {
	return probe.Result{Layer: event.LayerDNS, Role: role, Proto: "dns-udp", Target: server.String(), OK: true, Latency: time.Millisecond}
}

// fastOptions runs every loop at tens of milliseconds with fake probes and a
// fake snapshot, so one test covers scheduling, probing, batching and storage.
func fastOptions(t *testing.T) Options {
	t.Helper()
	return Options{
		DBPath:           filepath.Join(t.TempDir(), "lastgasp.db"),
		Version:          "test",
		Timeout:          50 * time.Millisecond,
		IntervalGateway:  40 * time.Millisecond,
		IntervalInternet: 50 * time.Millisecond,
		IntervalDNS:      60 * time.Millisecond,
		IntervalApp:      70 * time.Millisecond,
		MonitorInterval:  30 * time.Millisecond,
		FlushInterval:    25 * time.Millisecond,
		WatchRetry:       40 * time.Millisecond,
		InternetTargets:  []string{"192.0.2.10:443", "192.0.2.11:443"},
		AppTargets:       []string{"198.51.100.5:443"},
		PublicResolver:   "198.51.100.53",
		DNSName:          "example.test",
		Pinger:           &fakePinger{},
		Snapshotter:      &fakeSnapshotter{snap: baseSnap()},
		Watcher:          noopWatcher(),
		Lifecycle:        noopLifecycle,
		TCPProbe:         okTCP,
		DNSProbe:         okDNS,
		BudgetPerMinute:  6000,
		MaxParallel:      2,
	}
}

// --- run helper ----------------------------------------------------------------

type runningDaemon struct {
	d      *Daemon
	cancel context.CancelFunc
	done   chan error
	once   sync.Once
	err    error
}

func (r *runningDaemon) stop(t *testing.T) error {
	t.Helper()
	r.once.Do(func() {
		r.cancel()
		select {
		case r.err = <-r.done:
		case <-time.After(10 * time.Second):
			t.Errorf("daemon did not stop within 10s")
		}
	})
	return r.err
}

func startDaemon(t *testing.T, opts Options) *runningDaemon {
	t.Helper()
	d, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &runningDaemon{d: d, cancel: cancel, done: make(chan error, 1)}
	go func() { r.done <- d.Run(ctx) }()
	t.Cleanup(func() { _ = r.stop(t) })
	return r
}

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s", timeout, what)
}

// --- tests ---------------------------------------------------------------------

func TestRecorderContinuesProbingUnderStoragePressure(t *testing.T) {
	opts := fastOptions(t)
	opts.Retention = &store.RetentionPolicy{
		RawAge: time.Hour, DiskBytes: 1 << 30, ReserveBytes: 1<<63 - 1,
	}
	r := startDaemon(t, opts)
	ctx := context.Background()
	waitFor(t, 5*time.Second, "storage pause and continuing probes", func() bool {
		st := r.d.Status(ctx)
		return st.Store.Storage != nil && st.Store.Storage.Paused && st.Probes["internet"].Probes >= 2
	})
	st := r.d.Status(ctx)
	if st.Store.SamplesWritten != 0 || st.Store.PendingSamples == 0 || st.Store.Storage.Reason == "" {
		t.Fatalf("unexpected storage status: %+v", st.Store)
	}
	if err := r.stop(t); err == nil {
		t.Fatal("shutdown silently discarded pending observations")
	}
}

func TestRecorderRunsRetentionAtStartup(t *testing.T) {
	opts := fastOptions(t)
	s, err := store.Open(opts.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	s.Append(event.New(time.Now().Add(-48*time.Hour), "eth0", event.LayerLink, event.KindLinkState, nil))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	opts.Retention = &store.RetentionPolicy{RawAge: time.Hour, DiskBytes: 1 << 30, ReserveBytes: 1}
	r := startDaemon(t, opts)
	waitFor(t, 5*time.Second, "automatic retention", func() bool {
		st := r.d.Status(context.Background())
		return st.Store.Storage != nil && st.Store.Storage.DeletedEvents == 1 && st.Store.SamplesWritten > 0
	})
}

func TestDaemonRecordsProbesEventsCoverageAndMemory(t *testing.T) {
	opts := fastOptions(t)
	r := startDaemon(t, opts)
	d := r.d
	ctx := context.Background()

	waitFor(t, 10*time.Second, "probes across all four layers", func() bool {
		st := d.Status(ctx)
		for _, layer := range []string{"gateway", "internet", "dns", "app"} {
			pc, ok := st.Probes[layer]
			if !ok || pc.OK < 2 {
				return false
			}
		}
		return true
	})

	st := d.Status(ctx)
	if st.Schema != StatusSchema || st.Source != "daemon" || !st.DaemonRunning {
		t.Errorf("status header = %q %q running=%v", st.Schema, st.Source, st.DaemonRunning)
	}
	if st.ActiveIface != "eth0" || st.Gateway != "192.168.1.1" {
		t.Errorf("active iface/gateway = %q %q", st.ActiveIface, st.Gateway)
	}
	if len(st.DNS) != 1 || st.DNS[0] != "192.168.1.1" {
		t.Errorf("dns = %v", st.DNS)
	}
	if st.Network == "" || len(st.Networks) == 0 {
		t.Errorf("network identity not observed: network=%q networks=%v", st.Network, st.Networks)
	} else {
		n := st.Networks[0]
		if n.Iface != "eth0" || n.GatewayIP != "192.168.1.1" || n.GatewayMAC != "aa:bb:cc:dd:ee:ff" {
			t.Errorf("observed network = %+v", n)
		}
	}
	if st.CurrentCoverage == nil || !st.CurrentCoverage.Watching {
		t.Errorf("current coverage = %+v, want open watching interval", st.CurrentCoverage)
	}
	if st.Scheduler == nil || st.Scheduler.BudgetTaken == 0 || st.Scheduler.Intervals["gateway"] != "40ms" {
		t.Errorf("scheduler status = %+v", st.Scheduler)
	}
	if st.Bus == nil || st.Bus.Published == 0 || st.Bus.Dropped != 0 {
		t.Errorf("bus status = %+v", st.Bus)
	}
	if st.Store.SamplesTotal == 0 || st.Store.EventsTotal == 0 {
		t.Errorf("store totals = %+v", st.Store)
	}
	if st.Process == nil || st.Process.Goroutines < 1 || st.Process.RSSBytes == 0 || st.Process.UptimeS <= 0 {
		t.Errorf("process stats = %+v", st.Process)
	}
	if st.Watcher == nil || !st.Watcher.Configured || st.Watcher.Restarts != 0 {
		t.Errorf("watcher status = %+v", st.Watcher)
	}
	if len(st.RecentSamples) == 0 || len(st.RecentEvents) == 0 {
		t.Errorf("recent samples/events missing: %d / %d", len(st.RecentSamples), len(st.RecentEvents))
	}
	// Probe counts add up as counters, and the probe targets hit every layer.
	gw := st.Probes["gateway"]
	inet := st.Probes["internet"]
	if gw.Failed != 0 || gw.OK == 0 || !gw.LastOK {
		t.Errorf("gateway counters = %+v", gw)
	}
	if inet.Probes < 4 || inet.OK != inet.Probes {
		t.Errorf("internet counters = %+v (each cycle probes two targets)", inet)
	}

	if err := r.stop(t); err != nil {
		t.Fatalf("Run returned error on clean shutdown: %v", err)
	}

	// The database alone tells the whole story after the daemon is gone.
	off, err := OfflineStatus(ctx, opts.DBPath)
	if err != nil {
		t.Fatalf("OfflineStatus: %v", err)
	}
	if off.Source != "db" || off.DaemonRunning {
		t.Errorf("offline header = %q running=%v", off.Source, off.DaemonRunning)
	}
	if off.CurrentCoverage != nil {
		t.Errorf("offline shows an open coverage interval after clean stop: %+v", off.CurrentCoverage)
	}
	if off.Coverage.Open || off.Coverage.Gaps != 0 || off.Coverage.GapS != 0 {
		t.Errorf("offline coverage = %+v, want closed with no gaps", off.Coverage)
	}
	if off.Coverage.WatchingS <= 0 || off.Coverage.Covered < 0.99 {
		t.Errorf("offline coverage fraction = %+v", off.Coverage)
	}
	if off.Store.SamplesTotal == 0 || off.Store.EventsTotal == 0 {
		t.Errorf("offline totals = %+v", off.Store)
	}

	// Every layer has ok samples; state baseline events are in the timeline.
	ro, err := store.OpenReadOnly(opts.DBPath)
	if err != nil {
		t.Fatalf("open read-only: %v", err)
	}
	defer ro.Close()
	counts, err := ro.LayerCounts(ctx, time.Unix(0, 0))
	if err != nil {
		t.Fatalf("LayerCounts: %v", err)
	}
	seen := map[string]store.LayerCount{}
	for _, lc := range counts {
		seen[lc.Layer] = lc
	}
	for _, layer := range []string{"gateway", "internet", "dns", "app"} {
		lc, ok := seen[layer]
		if !ok || lc.Total == 0 || lc.OK != lc.Total {
			t.Errorf("layer %s counts = %+v (present=%v), want all ok", layer, lc, ok)
		}
	}
	rows, err := ro.RecentEvents(ctx, 200)
	if err != nil {
		t.Fatalf("RecentEvents: %v", err)
	}
	kinds := map[string]bool{}
	for _, ev := range rows {
		kinds[ev.Kind] = true
	}
	for _, kind := range []string{event.KindLinkState, event.KindAddressState, event.KindGatewayState} {
		if !kinds[kind] {
			t.Errorf("baseline state event %q missing from stored timeline (have %v)", kind, kinds)
		}
	}
}

func TestDaemonSuspendCreatesCoverageGapNotOutage(t *testing.T) {
	opts := fastOptions(t)
	var d *Daemon
	opts.Lifecycle = func(ctx context.Context, emit func(event.Event)) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(150 * time.Millisecond):
		}
		started := d.Status(ctx).StartedAt
		from := started.Add(50 * time.Millisecond)
		to := from.Add(100 * time.Millisecond)
		for time.Now().Before(to) {
			time.Sleep(5 * time.Millisecond)
		}
		// What WatchLifecycle emits when it sees boot time jump ahead of
		// monotonic time after a lid closes.
		watch.EmitJump(watch.Jump{Kind: watch.JumpSuspend, Duration: to.Sub(from), From: from, To: to}, emit)
		<-ctx.Done()
	}
	r := startDaemon(t, opts)
	d = r.d
	ctx := context.Background()

	waitFor(t, 8*time.Second, "suspend/resume recorded with a coverage gap", func() bool {
		st := d.Status(ctx)
		return st.Lifecycle != nil && st.Lifecycle.Suspends >= 1 && st.Lifecycle.Resumes >= 1 &&
			st.Coverage.Gaps >= 1 && st.Probes["internet"].OK >= 2
	})

	st := d.Status(ctx)
	if st.Coverage.LastGapReason != "suspend" {
		t.Errorf("gap reason = %q, want suspend", st.Coverage.LastGapReason)
	}
	if st.Coverage.GapS < 0.08 || st.Coverage.GapS > 0.13 {
		t.Errorf("gap = %.3fs, want ~0.1s", st.Coverage.GapS)
	}
	if st.CurrentCoverage == nil || !st.CurrentCoverage.Watching {
		t.Errorf("after resume coverage should be watching again: %+v", st.CurrentCoverage)
	}

	if err := r.stop(t); err != nil {
		t.Fatalf("stop: %v", err)
	}
	off, err := OfflineStatus(ctx, opts.DBPath)
	if err != nil {
		t.Fatalf("OfflineStatus: %v", err)
	}
	if off.Coverage.Gaps != 1 || off.Coverage.LastGapReason != "suspend" {
		t.Errorf("offline coverage = %+v, want exactly one suspend gap", off.Coverage)
	}
	if off.Coverage.GapS < 0.08 || off.Coverage.GapS > 0.13 {
		t.Errorf("offline gap = %.3fs, want ~0.1s", off.Coverage.GapS)
	}
	// The 100ms sleep is a real, visible hole: coverage is strictly less than
	// full, and watching + gap account for the whole window.
	if off.Coverage.Covered <= 0.2 || off.Coverage.Covered >= 0.95 {
		t.Errorf("covered fraction = %.3f, want strictly between 0.2 and 0.95", off.Coverage.Covered)
	}
	window := off.Coverage.Until.Sub(off.Coverage.Since).Seconds()
	if off.Coverage.WatchingS <= 0 || off.Coverage.GapS < 0.09 {
		t.Errorf("coverage = %+v, want positive watching and ~0.1s gap", off.Coverage)
	}
	if sum := off.Coverage.WatchingS + off.Coverage.GapS; sum < window-0.05 || sum > window+0.010 {
		t.Errorf("watching %.3fs + gap %.3fs != window %.3fs", off.Coverage.WatchingS, off.Coverage.GapS, window)
	}

	ro, err := store.OpenReadOnly(opts.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	cov, err := ro.CoverageSince(ctx, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(cov) != 3 {
		t.Fatalf("coverage rows = %d (%+v), want watching, gap, watching", len(cov), cov)
	}
	if !cov[0].Watching || cov[1].Watching || !cov[2].Watching {
		t.Errorf("watching flags = %v, %v, %v; want true, false, true", cov[0].Watching, cov[1].Watching, cov[2].Watching)
	}
	if cov[1].Reason != "suspend" || cov[1].EndedAt.Sub(cov[1].StartedAt) != 100*time.Millisecond {
		t.Errorf("gap row = %+v, want suspend of 100ms", cov[1])
	}
	if !cov[2].EndedAt.IsZero() && cov[2].EndedAt.Before(cov[2].StartedAt) {
		t.Errorf("reopened row ends before it starts: %+v", cov[2])
	}
	// The suspend and resume themselves are on the timeline.
	evs, err := ro.RecentEvents(ctx, 200)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, e := range evs {
		kinds[e.Kind]++
	}
	if kinds[event.KindSuspend] != 1 || kinds[event.KindResume] != 1 {
		t.Errorf("timeline suspend/resume counts = %d/%d, want 1/1", kinds[event.KindSuspend], kinds[event.KindResume])
	}
}

func TestDaemonClockStepIsRecordedWithoutCreatingAGap(t *testing.T) {
	opts := fastOptions(t)
	opts.Lifecycle = func(ctx context.Context, emit func(event.Event)) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(80 * time.Millisecond):
		}
		watch.EmitJump(watch.Jump{Kind: watch.JumpClockStep, Duration: 30 * time.Second, From: time.Now().Add(-30 * time.Second), To: time.Now()}, emit)
		<-ctx.Done()
	}
	r := startDaemon(t, opts)
	d := r.d
	ctx := context.Background()

	waitFor(t, 8*time.Second, "clock step recorded", func() bool {
		st := d.Status(ctx)
		return st.Lifecycle != nil && st.Lifecycle.ClockSteps >= 1 && st.Probes["internet"].OK >= 1
	})
	st := d.Status(ctx)
	if st.Coverage.Gaps != 0 || st.Coverage.GapS != 0 {
		t.Errorf("clock step must not create a coverage gap: %+v", st.Coverage)
	}
	if st.CurrentCoverage == nil || !st.CurrentCoverage.Watching {
		t.Errorf("coverage should remain watching after a clock step: %+v", st.CurrentCoverage)
	}
	if err := r.stop(t); err != nil {
		t.Fatalf("stop: %v", err)
	}
	off, err := OfflineStatus(ctx, opts.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	if off.Coverage.Gaps != 0 {
		t.Errorf("offline gaps after clock step = %d, want 0", off.Coverage.Gaps)
	}
	found := false
	for _, e := range off.RecentEvents {
		if e.Kind == event.KindClockStep {
			found = true
		}
	}
	if !found {
		t.Error("clock.step event missing from stored timeline")
	}
}

func TestDaemonRecordsFailedProbesAsSamples(t *testing.T) {
	opts := fastOptions(t)
	opts.TCPProbe = func(_ context.Context, layer event.Layer, role, target string, _ time.Duration) probe.Result {
		if layer == event.LayerInternet {
			return probe.Result{Layer: layer, Role: role, Proto: "tcp", Target: target, Class: probe.ClassTimeout, Err: "i/o timeout"}
		}
		return probe.Result{Layer: layer, Role: role, Proto: "tcp", Target: target, OK: true, Latency: time.Millisecond}
	}
	r := startDaemon(t, opts)
	d := r.d
	ctx := context.Background()

	// Probe counters advance before the store flushes. DNS and gateway
	// samples alone can satisfy the total, so wait for the timeout itself.
	var st Status
	waitFor(t, 8*time.Second, "stored internet timeout sample", func() bool {
		st = d.Status(ctx)
		if st.Probes["internet"].Failed < 2 || st.Store.SamplesTotal < 2 {
			return false
		}
		for _, s := range st.RecentSamples {
			if s.Layer == "internet" && !s.OK && s.Class == string(probe.ClassTimeout) && s.Error == "i/o timeout" {
				return true
			}
		}
		return false
	})
	if st.Probes["internet"].LastOK {
		t.Errorf("internet LastOK = true after failures: %+v", st.Probes["internet"])
	}
	if st.Probes["gateway"].Failed != 0 {
		t.Errorf("gateway should stay healthy: %+v", st.Probes["gateway"])
	}
	if err := r.stop(t); err != nil {
		t.Fatalf("stop: %v", err)
	}
}

type flakyWatcher struct{ calls atomic.Int64 }

func (w *flakyWatcher) Watch(ctx context.Context, _ func(event.Event)) error {
	if w.calls.Add(1) == 1 {
		return errors.New("netlink socket closed")
	}
	<-ctx.Done()
	return nil
}

func TestDaemonRestartsFailedWatcherAndRecordsIt(t *testing.T) {
	opts := fastOptions(t)
	opts.Watcher = &flakyWatcher{}
	r := startDaemon(t, opts)
	d := r.d
	ctx := context.Background()

	waitFor(t, 8*time.Second, "watcher restart recorded", func() bool {
		st := d.Status(ctx)
		return st.Watcher != nil && st.Watcher.Restarts >= 1 && st.Watcher.Running && st.Probes["internet"].OK >= 1
	})
	st := d.Status(ctx)
	if st.Watcher.LastError != "netlink socket closed" {
		t.Errorf("watcher last error = %q", st.Watcher.LastError)
	}
	found := false
	for _, e := range st.RecentEvents {
		if e.Kind == event.KindStateChange && e.Layer == "system" {
			var data map[string]any
			if json.Unmarshal(e.Data, &data) == nil && data["component"] == "watcher" {
				found = true
			}
		}
	}
	if !found {
		t.Errorf("watcher restart event missing from timeline: %+v", st.RecentEvents)
	}
	if err := r.stop(t); err != nil {
		t.Fatalf("stop: %v", err)
	}
}

func TestOfflineStatusOnMissingAndEmptyDatabase(t *testing.T) {
	dir := t.TempDir()
	if _, err := OfflineStatus(context.Background(), filepath.Join(dir, "missing.db")); !errors.Is(err, store.ErrNoDatabase) {
		t.Fatalf("missing db error = %v, want store.ErrNoDatabase", err)
	}
	path := filepath.Join(dir, "empty.db")
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	off, err := OfflineStatus(context.Background(), path)
	if err != nil {
		t.Fatalf("OfflineStatus on empty db: %v", err)
	}
	if off.Store.SamplesTotal != 0 || off.Store.EventsTotal != 0 {
		t.Errorf("empty db totals = %+v", off.Store)
	}
	if len(off.Notes) == 0 {
		t.Error("empty db should say no coverage was recorded")
	}
}

// --- pure pieces ---------------------------------------------------------------

func TestDiffSnapshotsBaselineAndChanges(t *testing.T) {
	at := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	base := baseSnap()

	// First snapshot: link, address and gateway baseline states.
	evs := diffSnapshots(watch.Snapshot{}, false, base, "", at)
	if len(evs) != 3 {
		t.Fatalf("baseline events = %d (%+v), want link+address+gateway", len(evs), evs)
	}
	kinds := map[string]event.Event{}
	for _, e := range evs {
		kinds[e.Kind] = e
		if e.Iface != "eth0" {
			t.Errorf("%s iface = %q, want eth0", e.Kind, e.Iface)
		}
	}
	if e := kinds[event.KindLinkState]; !e.Bool("up") || !e.Bool("carrier") {
		t.Errorf("link.state data = %+v", e.Data)
	}
	if e := kinds[event.KindAddressState]; len(stringsOf(e.Data["usable"])) != 1 || stringsOf(e.Data["usable"])[0] != "192.168.1.42/24" {
		t.Errorf("address.state data = %+v", e.Data)
	}
	if e := kinds[event.KindGatewayState]; !e.Bool("resolved") || e.Str("ip") != "192.168.1.1" || e.Str("mac") != "aa:bb:cc:dd:ee:ff" {
		t.Errorf("gateway.state data = %+v", e.Data)
	}

	// Identical snapshot: nothing emitted.
	if evs := diffSnapshots(base, true, base, "", at); len(evs) != 0 {
		t.Errorf("unchanged snapshot emitted %+v", evs)
	}

	// Cable unplugged: only the link state changes.
	down := base
	down.Interfaces = append([]watch.Iface{}, base.Interfaces...)
	down.Interfaces[0].Up = false
	down.Interfaces[0].Carrier = false
	evs = diffSnapshots(base, true, down, "", at)
	if len(evs) != 1 || evs[0].Kind != event.KindLinkState || evs[0].Bool("up") || evs[0].Bool("carrier") {
		t.Errorf("link-down diff = %+v, want one link.state down", evs)
	}

	// DHCP lease lost: only the address state changes, to link-local only.
	noDHCP := base
	noDHCP.Interfaces = append([]watch.Iface{}, base.Interfaces...)
	noDHCP.Interfaces[0].Addrs = []string{"169.254.10.42/16"}
	evs = diffSnapshots(base, true, noDHCP, "", at)
	if len(evs) != 1 || evs[0].Kind != event.KindAddressState {
		t.Fatalf("address diff = %+v, want one address.state", evs)
	}
	if got := stringsOf(evs[0].Data["usable"]); len(got) != 0 {
		t.Errorf("usable = %v, want none", got)
	}
	if got := stringsOf(evs[0].Data["link_local"]); len(got) != 1 || got[0] != "169.254.10.42/16" {
		t.Errorf("link_local = %v", got)
	}

	// Gateway stops answering ARP: gateway.state changes to resolved=false.
	arpFail := base
	arpFail.GatewayMAC = ""
	arpFail.GatewayNeigh = watch.NeighFailed
	evs = diffSnapshots(base, true, arpFail, "", at)
	if len(evs) != 1 || evs[0].Kind != event.KindGatewayState || evs[0].Bool("resolved") {
		t.Errorf("gateway diff = %+v, want gateway.state resolved=false", evs)
	}

	// Default route moves to another interface: a fresh baseline for it.
	wifi := base
	wifi.Interfaces = append(append([]watch.Iface{}, base.Interfaces...), watch.Iface{
		Name: "wlan0", Index: 3, Up: true, Carrier: true, Wireless: true, Addrs: []string{"10.1.2.3/24"},
	})
	wifi.DefaultRoute = watch.DefaultRoute{Iface: "wlan0", Gateway: "10.1.2.1", Metric: 50, HasGateway: true}
	wifi.GatewayMAC, wifi.GatewayNeigh = "11:22:33:44:55:66", watch.NeighReachable
	wifi.DNS = []string{"10.1.2.1"}
	evs = diffSnapshots(base, true, wifi, "", at)
	if len(evs) != 3 {
		t.Fatalf("interface switch events = %d (%+v), want link+address+gateway", len(evs), evs)
	}
	for _, e := range evs {
		if e.Iface != "wlan0" {
			t.Errorf("%s iface = %q, want wlan0", e.Kind, e.Iface)
		}
	}

	// Explicit interface override changes which interface is tracked.
	evs = diffSnapshots(watch.Snapshot{}, false, wifi, "eth0", at)
	if len(evs) != 3 || evs[0].Iface != "eth0" {
		t.Errorf("override baseline = %+v, want eth0", evs)
	}
}

func stringsOf(v any) []string {
	switch s := v.(type) {
	case []string:
		return s
	case []any:
		out := make([]string, 0, len(s))
		for _, item := range s {
			if str, ok := item.(string); ok {
				out = append(out, str)
			}
		}
		return out
	}
	return nil
}

func TestRunProbesCapsConcurrencyPerLayer(t *testing.T) {
	d := &Daemon{
		bus:        event.NewBus(),
		probeStats: map[event.Layer]*probeCounter{},
		opts:       Options{MaxParallel: 2, Timeout: time.Second, Now: time.Now},
	}
	var inFlight, peak atomic.Int64
	tasks := make([]func(context.Context) probe.Result, 6)
	for i := range tasks {
		tasks[i] = func(context.Context) probe.Result {
			n := inFlight.Add(1)
			for {
				p := peak.Load()
				if n <= p || peak.CompareAndSwap(p, n) {
					break
				}
			}
			time.Sleep(20 * time.Millisecond)
			inFlight.Add(-1)
			return probe.Result{Layer: event.LayerInternet, Role: event.RoleInternet, OK: true}
		}
	}
	if !d.runProbes(context.Background(), tasks) {
		t.Fatal("all-ok tasks reported unhealthy")
	}
	if peak.Load() > 2 {
		t.Errorf("peak in-flight probes = %d, want <= MaxParallel 2", peak.Load())
	}
	if peak.Load() < 2 {
		t.Errorf("peak in-flight probes = %d; test never exercised the cap", peak.Load())
	}
	c := d.probeStats[event.LayerInternet]
	if c == nil || c.Probes != 6 || c.OK != 6 || c.Failed != 0 {
		t.Errorf("probe counters = %+v, want 6/6 ok", c)
	}
}

func TestBudgetStopsProbesWhenExhausted(t *testing.T) {
	opts := fastOptions(t)
	opts.BudgetPerMinute = 1 // one token, then refused until a minute passes
	r := startDaemon(t, opts)
	d := r.d
	ctx := context.Background()

	waitFor(t, 8*time.Second, "budget refusal visible in status", func() bool {
		st := d.Status(ctx)
		return st.Scheduler != nil && st.Scheduler.BudgetRefused > 0
	})
	st := d.Status(ctx)
	if st.Scheduler.BudgetTaken == 0 {
		t.Errorf("scheduler status = %+v, want at least one token taken", st.Scheduler)
	}
	if st.Probes["internet"].Probes > 2 {
		t.Errorf("internet probes = %d despite a 1/min budget", st.Probes["internet"].Probes)
	}
	if err := r.stop(t); err != nil {
		t.Fatalf("stop: %v", err)
	}
}
