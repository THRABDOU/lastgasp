package daemon

import (
	"context"
	"fmt"
	"time"

	"github.com/lanpus/lastgasp/internal/event"
	"github.com/lanpus/lastgasp/internal/platform"
	"github.com/lanpus/lastgasp/internal/stats"
	"github.com/lanpus/lastgasp/internal/store"
)

// StatusSchema tags the JSON emitted by `lastgasp status` and GET /v1/status.
const StatusSchema = "lastgasp.status.v1"

// ProbeCounters is one layer's probe tally since the daemon started.
type ProbeCounters struct {
	Probes      uint64    `json:"probes"`
	OK          uint64    `json:"ok"`
	Failed      uint64    `json:"failed"`
	LastProbeAt time.Time `json:"last_probe_at,omitempty"`
	LastOK      bool      `json:"last_ok"`
}

// WatcherStatus reports the netlink/wifi watcher's health.
type WatcherStatus struct {
	Configured bool   `json:"configured"`
	Running    bool   `json:"running"`
	Restarts   uint64 `json:"restarts"`
	LastError  string `json:"last_error,omitempty"`
}

// LifecycleCounters counts suspend/resume and clock-step detections.
type LifecycleCounters struct {
	Suspends   uint64 `json:"suspends"`
	Resumes    uint64 `json:"resumes"`
	ClockSteps uint64 `json:"clock_steps"`
}

// SchedulerStatus exposes the probe cadence, fast-mode hook and budget use.
type SchedulerStatus struct {
	Fast          bool              `json:"fast"`
	Speedup       float64           `json:"speedup"`
	BudgetTaken   uint64            `json:"budget_taken"`
	BudgetRefused uint64            `json:"budget_refused"`
	Intervals     map[string]string `json:"intervals"`
}

// BusStatus reports events published and whether any consumer fell behind.
// Drops are counted, never hidden.
type BusStatus struct {
	Published uint64 `json:"published"`
	Delivered uint64 `json:"delivered"`
	Dropped   uint64 `json:"dropped"`
}

// StoreStatus combines writer-session counters with table totals.
type StoreStatus struct {
	Storage        *store.StorageStatus `json:"storage,omitempty"`
	SamplesTotal   int64                `json:"samples_total"`
	EventsTotal    int64                `json:"events_total"`
	SamplesWritten int64                `json:"samples_written"`
	EventsWritten  int64                `json:"events_written"`
	PendingSamples int64                `json:"pending_samples"`
	PendingEvents  int64                `json:"pending_events"`
	Flushes        int64                `json:"flushes"`
	FlushErrors    int64                `json:"flush_errors"`
	RowsDropped    int64                `json:"rows_dropped"`
	LastFlushAt    time.Time            `json:"last_flush_at,omitempty"`
	LastFlushMS    float64              `json:"last_flush_ms"`
	LastFlushRows  int                  `json:"last_flush_rows"`
}

func storeStatus(s store.Stats) StoreStatus {
	return StoreStatus{
		Storage:        s.Storage,
		SamplesWritten: s.SamplesWritten,
		EventsWritten:  s.EventsWritten,
		PendingSamples: s.PendingSamples,
		PendingEvents:  s.PendingEvents,
		Flushes:        s.Flushes,
		FlushErrors:    s.Errors,
		RowsDropped:    s.Dropped,
		LastFlushAt:    s.LastFlushAt.UTC(),
		LastFlushMS:    s.LastFlushMS,
		LastFlushRows:  s.LastFlushRows,
	}
}

// IncidentStatus summarizes what the detector has found so far.
type IncidentStatus struct {
	Open   int    `json:"open"`
	Total  int    `json:"total"`
	Latest string `json:"latest_id,omitempty"`
	Layer  string `json:"latest_layer,omitempty"`
	Phase  string `json:"latest_phase,omitempty"`
	Kind   string `json:"latest_kind,omitempty"`
}

// DetectorStatus reports the detector's own health. A detector that cannot
// write its incidents is a silent failure, so its errors are counted and
// surfaced rather than swallowed.
type DetectorStatus struct {
	Errors    uint64 `json:"errors"`
	LastError string `json:"last_error,omitempty"`
}

// Status is the complete JSON snapshot of the daemon or, when the daemon is
// not reachable, of the stored database.
type Status struct {
	Capabilities    *platform.Capabilities   `json:"capabilities,omitempty"`
	Schema          string                   `json:"schema"`
	Source          string                   `json:"source"` // daemon | db | none
	Version         string                   `json:"version,omitempty"`
	DaemonRunning   bool                     `json:"daemon_running"`
	At              time.Time                `json:"at"`
	StartedAt       time.Time                `json:"started_at,omitempty"`
	UptimeS         float64                  `json:"uptime_s"`
	DBPath          string                   `json:"db_path,omitempty"`
	ActiveIface     string                   `json:"active_iface,omitempty"`
	Gateway         string                   `json:"gateway,omitempty"`
	DNS             []string                 `json:"dns,omitempty"`
	Network         string                   `json:"network,omitempty"`
	SSID            string                   `json:"ssid,omitempty"`
	Coverage        store.CoverageSummary    `json:"coverage"`
	CurrentCoverage *store.Coverage          `json:"current_coverage,omitempty"`
	Store           StoreStatus              `json:"store"`
	Probes          map[string]ProbeCounters `json:"probes,omitempty"`
	Scheduler       *SchedulerStatus         `json:"scheduler,omitempty"`
	Bus             *BusStatus               `json:"bus,omitempty"`
	Watcher         *WatcherStatus           `json:"watcher,omitempty"`
	Lifecycle       *LifecycleCounters       `json:"lifecycle,omitempty"`
	Incidents       *IncidentStatus          `json:"incidents,omitempty"`
	Detector        *DetectorStatus          `json:"detector,omitempty"`
	Capture         *CaptureStatus           `json:"capture,omitempty"`
	Process         *stats.Snapshot          `json:"process,omitempty"`
	Networks        []store.Network          `json:"networks,omitempty"`
	RecentSamples   []store.Sample           `json:"recent_samples,omitempty"`
	RecentEvents    []store.TimelineEvent    `json:"recent_events,omitempty"`
	Notes           []string                 `json:"notes,omitempty"`
}

// incidentStatus summarizes the stored incidents.
func incidentStatus(rows []store.Incident) *IncidentStatus {
	if len(rows) == 0 {
		return &IncidentStatus{}
	}
	s := &IncidentStatus{Total: len(rows)}
	for _, inc := range rows {
		if inc.Phase == store.IncidentOpen {
			s.Open++
		}
	}
	latest := rows[0]
	s.Latest = latest.ID
	s.Layer = latest.Layer
	s.Phase = latest.Phase
	s.Kind = latest.Kind
	return s
}

// Status assembles a live snapshot. It reads the database, so it does real
// work per call (counts, coverage, a few recent rows); it is meant for the
// status command and the localhost API, not for a hot loop.
func (d *Daemon) Status(ctx context.Context) Status {
	now := d.now()

	d.mu.RLock()
	startedAt := d.startedAt
	st := Status{
		Capabilities:  &d.opts.Host.Capabilities,
		Schema:        StatusSchema,
		Source:        "daemon",
		Version:       d.opts.Version,
		DaemonRunning: true,
		At:            now.UTC(),
		DBPath:        d.opts.DBPath,
		ActiveIface:   d.activeIface,
		Network:       d.networkIdentity,
		SSID:          d.activeSSID,
		Watcher: &WatcherStatus{
			Configured: d.opts.Watcher != nil,
			Running:    d.watcherRunning,
			Restarts:   d.watcherRestarts,
			LastError:  d.watcherLastErr,
		},
		Lifecycle: &LifecycleCounters{
			Suspends:   d.suspends,
			Resumes:    d.resumes,
			ClockSteps: d.clockSteps,
		},
		Detector: &DetectorStatus{
			Errors:    d.detectErrors,
			LastError: d.detectLastErr,
		},
	}
	if d.capture != nil {
		cs := d.capture.status()
		st.Capture = &cs
	}
	if gw := d.snap.Gateway(); gw.IsValid() {
		st.Gateway = gw.String()
	}
	if len(d.snap.DNS) > 0 {
		st.DNS = append([]string{}, d.snap.DNS...)
	}
	if d.snapshotErr != "" {
		st.Notes = append(st.Notes, "host snapshot failed: "+d.snapshotErr)
	}
	if d.snap.Partial {
		st.Notes = append(st.Notes, d.snap.Notes...)
	}
	// Probe counters for every configured layer, even before the first cycle.
	layers := []event.Layer{event.LayerGateway, event.LayerInternet, event.LayerDNS}
	if len(d.opts.AppTargets) > 0 {
		layers = append(layers, event.LayerApp)
	}
	st.Probes = make(map[string]ProbeCounters, len(layers))
	for _, l := range layers {
		pc := ProbeCounters{}
		if c := d.probeStats[l]; c != nil {
			pc = ProbeCounters{Probes: c.Probes, OK: c.OK, Failed: c.Failed, LastProbeAt: c.LastAt.UTC(), LastOK: c.LastOK}
		}
		st.Probes[l.String()] = pc
	}
	subs := []*event.Subscription{d.storeSub, d.stateSub, d.lifeSub, d.detectSub}
	d.mu.RUnlock()

	if !startedAt.IsZero() {
		st.StartedAt = startedAt.UTC()
		st.UptimeS = now.Sub(startedAt).Seconds()
		if st.UptimeS < 0 {
			st.UptimeS = 0
		}
		cov, err := d.st.CoverageSummary(ctx, startedAt, now)
		if err != nil {
			st.Notes = append(st.Notes, "coverage summary failed: "+err.Error())
		} else {
			st.Coverage = cov
		}
	}
	if cur, ok, err := d.st.CurrentCoverage(ctx); err == nil && ok {
		c := cur
		st.CurrentCoverage = &c
	}

	sstats := d.st.Stats()
	st.Store = storeStatus(sstats)
	if storage := st.Store.Storage; storage != nil && storage.Paused {
		st.Notes = append(st.Notes, "history writes paused: "+storage.Reason)
	}
	st.Store.SamplesTotal, _ = d.st.CountSamples(ctx, time.Unix(0, 0))
	st.Store.EventsTotal, _ = d.st.CountEvents(ctx, time.Unix(0, 0))

	taken, refused := d.sched.BudgetCounters()
	speed := d.sched.Speedup()
	intervals := map[string]string{
		"gateway":  d.opts.IntervalGateway.String(),
		"internet": d.opts.IntervalInternet.String(),
		"dns":      d.opts.IntervalDNS.String(),
	}
	if len(d.opts.AppTargets) > 0 {
		intervals["app"] = d.opts.IntervalApp.String()
	}
	st.Scheduler = &SchedulerStatus{
		Fast:          speed > 1,
		Speedup:       speed,
		BudgetTaken:   taken,
		BudgetRefused: refused,
		Intervals:     intervals,
	}

	bus := &BusStatus{Published: d.bus.Published()}
	for _, sub := range subs {
		if sub != nil {
			bus.Delivered += sub.Delivered()
			bus.Dropped += sub.Dropped()
		}
	}
	st.Bus = bus

	proc := d.statsReader.Read()
	st.Process = &proc

	if recent, err := d.st.RecentSamples(ctx, 10); err == nil {
		st.RecentSamples = recent
	}
	if events, err := d.st.RecentEvents(ctx, 10); err == nil {
		st.RecentEvents = events
	}
	if nets, err := d.st.Networks(ctx, 10); err == nil {
		st.Networks = nets
	}
	if rows, err := d.st.Incidents(ctx, 100); err == nil {
		st.Incidents = incidentStatus(rows)
	}
	return st
}

// OfflineStatus reads an existing database read-only and returns the same
// shape of snapshot without live process data. It never writes.
func OfflineStatus(ctx context.Context, dbPath string) (Status, error) {
	st, err := store.OpenReadOnly(dbPath)
	if err != nil {
		return Status{}, err
	}
	defer st.Close()

	now := time.Now()
	out := Status{
		Schema:        StatusSchema,
		Source:        "db",
		DaemonRunning: false,
		At:            now.UTC(),
		DBPath:        dbPath,
	}

	rows, err := st.CoverageSince(ctx, time.Unix(0, 0))
	if err != nil {
		return Status{}, fmt.Errorf("read coverage: %w", err)
	}
	// The offline window runs from the first recorded interval to the last
	// recorded moment, not to the wall clock when status happened to be read:
	// time since the daemon stopped is accounted for as a "not running" gap
	// when the next daemon starts, and must not silently shrink coverage now.
	since, until := now, now
	if len(rows) > 0 {
		since = rows[0].StartedAt
		last := rows[len(rows)-1]
		if !last.EndedAt.IsZero() {
			until = last.EndedAt
		}
		if until.After(now) {
			until = now
		}
	}
	cov, err := st.CoverageSummary(ctx, since, until)
	if err != nil {
		return Status{}, fmt.Errorf("summarise coverage: %w", err)
	}
	out.Coverage = cov
	if cur, ok, err := st.CurrentCoverage(ctx); err == nil && ok {
		c := cur
		out.CurrentCoverage = &c
		out.Notes = append(out.Notes, "the last coverage interval is still open: the previous daemon may not have shut down cleanly")
	}
	if len(rows) == 0 {
		out.Notes = append(out.Notes, "no coverage has been recorded yet")
	}

	sstats := st.Stats()
	out.Store = storeStatus(sstats)
	out.Store.SamplesTotal, _ = st.CountSamples(ctx, time.Unix(0, 0))
	out.Store.EventsTotal, _ = st.CountEvents(ctx, time.Unix(0, 0))
	if recent, err := st.RecentSamples(ctx, 10); err == nil {
		out.RecentSamples = recent
	}
	if events, err := st.RecentEvents(ctx, 10); err == nil {
		out.RecentEvents = events
	}
	if nets, err := st.Networks(ctx, 10); err == nil {
		out.Networks = nets
	}
	if rows, err := st.Incidents(ctx, 100); err == nil {
		out.Incidents = incidentStatus(rows)
	}
	return out, nil
}

// --- read access for the localhost API ---------------------------------------

// RecentSamples returns the newest samples.
func (d *Daemon) RecentSamples(ctx context.Context, limit int) ([]store.Sample, error) {
	return d.st.RecentSamples(ctx, limit)
}

// RecentEvents returns the newest timeline events.
func (d *Daemon) RecentEvents(ctx context.Context, limit int) ([]store.TimelineEvent, error) {
	return d.st.RecentEvents(ctx, limit)
}

// Networks returns known network identities, newest activity first.
func (d *Daemon) Networks(ctx context.Context, limit int) ([]store.Network, error) {
	return d.st.Networks(ctx, limit)
}

// CoverageSince returns coverage intervals overlapping [since, now].
func (d *Daemon) CoverageSince(ctx context.Context, since time.Time) ([]store.Coverage, error) {
	return d.st.CoverageSince(ctx, since)
}

// SamplesBetween returns samples in [since, until], ascending.
func (d *Daemon) SamplesBetween(ctx context.Context, since, until time.Time) ([]store.Sample, error) {
	return d.st.SamplesBetween(ctx, since, until)
}

// EventsBetween returns timeline events in [since, until], ascending.
func (d *Daemon) EventsBetween(ctx context.Context, since, until time.Time) ([]store.TimelineEvent, error) {
	return d.st.EventsBetween(ctx, since, until)
}

// IncidentEvidence reconstructs the event stream the detector used to compute
// an incident's verdict.
func (d *Daemon) IncidentEvidence(ctx context.Context, inc store.Incident) ([]event.Event, error) {
	return d.st.IncidentEvidence(ctx, inc)
}

// EvidenceForIncident returns the evidence files recorded for one incident id.
func (d *Daemon) EvidenceForIncident(ctx context.Context, id string) ([]store.Evidence, error) {
	return d.st.EvidenceForIncident(ctx, id)
}
