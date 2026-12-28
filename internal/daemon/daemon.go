// Package daemon is LastGasp's always-on core: it watches the host's network
// state, probes each layer of the ladder on its own cadence, puts every result
// and state change on one event bus, and persists all of it to SQLite —
// including the stretches of time when it was not watching.
//
// Nothing in this package diagnoses. It records. Phase 3 adds detection on top
// of the same event stream.
package daemon

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lanpus/lastgasp/internal/detect"
	"github.com/lanpus/lastgasp/internal/event"
	"github.com/lanpus/lastgasp/internal/platform"
	"github.com/lanpus/lastgasp/internal/probe"
	"github.com/lanpus/lastgasp/internal/schedule"
	"github.com/lanpus/lastgasp/internal/stats"
	"github.com/lanpus/lastgasp/internal/store"
	"github.com/lanpus/lastgasp/internal/watch"
)

// Options configures a Daemon. Zero values pick the documented defaults, so
// the only required field is nothing at all; DBPath defaults to the platform
// data path. Probe functions and Pinger are injectable for tests.
type Options struct {
	Host    *platform.Host
	DBPath  string
	Version string
	Iface   string // test this interface instead of the default-route one

	Timeout          time.Duration // per-probe timeout (default 1s)
	IntervalGateway  time.Duration // default 2s
	IntervalInternet time.Duration // default 5s
	IntervalDNS      time.Duration // default 10s
	IntervalApp      time.Duration // default 30s
	MonitorInterval  time.Duration // host snapshot diff period (default 2s)
	FlushInterval    time.Duration // database batch interval (default 1s)
	WatchRetry       time.Duration // wait before re-arming a failed watcher (default 5s)

	InternetTargets []string
	AppTargets      []string // app-layer TCP targets; none means no app probes
	PublicResolver  string
	DNSName         string
	NoICMP          bool

	// Shared probe budget (token bucket). Default 240 per minute.
	BudgetPerMinute int
	// MaxParallel caps concurrent probes within one layer cycle. Default 2.
	MaxParallel int

	Now func() time.Time

	// Detect tunes the incident detector. Zero values use the defaults from
	// the build plan (3-of-5 threshold, 30 s recovery, 2-minute flap merge).
	Detect detect.Config

	// Retention is optional. A nil policy keeps all history.
	Retention *store.RetentionPolicy

	// Capture turns the flight recorder on. It is off by default.
	Capture CaptureConfig
	// CaptureSource replaces the privileged packet socket. Tests use it to
	// feed frames without any privileges.
	CaptureSource CaptureSource

	Pinger      probe.Pinger
	Snapshotter watch.Snapshotter
	Watcher     watch.Watcher
	// Lifecycle detects suspend/resume and clock steps. Default WatchLifecycle.
	Lifecycle func(ctx context.Context, emit func(event.Event))

	TCPProbe func(ctx context.Context, layer event.Layer, role, target string, timeout time.Duration) probe.Result
	DNSProbe func(ctx context.Context, role string, server netip.Addr, name string, timeout time.Duration) probe.Result
}

// DefaultOptions exposes the recorder defaults to configuration and CLI help.
func DefaultOptions() Options {
	var opts Options
	opts.applyDefaults()
	opts.Capture = opts.Capture.withDefaults(opts.DBPath)
	return opts
}

func (o *Options) applyDefaults() {
	if o.DBPath == "" {
		o.DBPath = DefaultDBPath()
	}
	if o.Version == "" {
		o.Version = "dev"
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Timeout <= 0 {
		o.Timeout = time.Second
	}
	if o.IntervalGateway <= 0 {
		o.IntervalGateway = 2 * time.Second
	}
	if o.IntervalInternet <= 0 {
		o.IntervalInternet = 5 * time.Second
	}
	if o.IntervalDNS <= 0 {
		o.IntervalDNS = 10 * time.Second
	}
	if o.IntervalApp <= 0 {
		o.IntervalApp = 30 * time.Second
	}
	if o.MonitorInterval <= 0 {
		o.MonitorInterval = 2 * time.Second
	}
	if o.FlushInterval <= 0 {
		o.FlushInterval = time.Second
	}
	if o.WatchRetry <= 0 {
		o.WatchRetry = 5 * time.Second
	}
	if len(o.InternetTargets) == 0 {
		o.InternetTargets = append([]string{}, probe.DefaultInternetTargets...)
	}
	if o.PublicResolver == "" {
		o.PublicResolver = probe.DefaultPublicResolver
	}
	if o.DNSName == "" {
		o.DNSName = probe.DefaultDNSName
	}
	if o.BudgetPerMinute <= 0 {
		o.BudgetPerMinute = 240
	}
	if o.MaxParallel <= 0 {
		o.MaxParallel = 2
	}
	if o.TCPProbe == nil {
		o.TCPProbe = probe.TCP
	}
	if o.DNSProbe == nil {
		o.DNSProbe = probe.DNS
	}
	if o.Host == nil {
		host := platform.Native()
		o.Host = &host
	}
	if o.Snapshotter == nil {
		o.Snapshotter = o.Host.Snapshotter
	}
	if o.Watcher == nil {
		o.Watcher = o.Host.Watcher
	}
	if o.Lifecycle == nil {
		o.Lifecycle = o.Host.Lifecycle
	}
}

type probeCounter struct {
	Probes uint64
	OK     uint64
	Failed uint64
	LastAt time.Time
	LastOK bool
}

// Daemon owns the bus, the store, the scheduler and the live state.
type Daemon struct {
	opts        Options
	bus         *event.Bus
	st          *store.Store
	sched       *schedule.Scheduler
	statsReader *stats.Reader
	detector    *detect.Engine
	capture     *captureManager

	mu sync.RWMutex
	// lifecycle / run
	startedAt time.Time
	stopped   bool
	// host view
	snap            watch.Snapshot
	haveSnap        bool
	activeIface     string
	activeSSID      string
	snapshotErr     string
	ssids           map[string]string
	lastNetworkKey  string
	networkIdentity string
	// subscription handles, set once at Run
	storeSub  *event.Subscription
	stateSub  *event.Subscription
	lifeSub   *event.Subscription
	detectSub *event.Subscription
	// health counters
	probeStats      map[event.Layer]*probeCounter
	suspends        uint64
	resumes         uint64
	clockSteps      uint64
	watcherRunning  bool
	watcherRestarts uint64
	watcherLastErr  string
	detectErrors    uint64
	detectLastErr   string
	// forceSnapshot asks the monitor to re-emit the full state.
	forceSnapshot atomic.Bool
	// cycleSeq numbers the probe rounds.
	cycleSeq atomic.Uint64
	// emitMu serializes publication so every subscriber observes events in
	// the same order, and eventSeq is the resulting global publish sequence.
	// Store rows carry it and each verdict records the sequence it saw, which
	// is what makes replay exact when timestamps tie.
	emitMu   sync.Mutex
	eventSeq uint64
}

// New opens the database and wires the pieces. It does not start watching;
// call Run for that.
func New(opts Options) (*Daemon, error) {
	opts.applyDefaults()
	st, err := store.Open(opts.DBPath)
	if err != nil {
		return nil, err
	}
	if opts.Retention != nil {
		st.SetRetention(*opts.Retention)
	}
	d := &Daemon{
		opts:        opts,
		bus:         event.NewBus(),
		st:          st,
		statsReader: stats.New(opts.Now),
		ssids:       make(map[string]string),
		probeStats:  make(map[event.Layer]*probeCounter),
	}
	d.sched = schedule.New(schedule.Config{
		Jobs:            d.jobs(),
		BudgetPerMinute: opts.BudgetPerMinute,
		Now:             opts.Now,
	})
	detectCfg := opts.Detect
	if detectCfg.Now == nil {
		detectCfg.Now = opts.Now
	}
	d.detector = detect.New(detectCfg)
	if opts.Capture.Enabled {
		d.capture = newCaptureManager(opts.Capture.withDefaults(opts.DBPath), opts.Now, st)
	}
	return d, nil
}

// Close releases the database. Run already closes it on return; Close is for
// callers that built a Daemon and never ran it.
func (d *Daemon) Close() error {
	if d == nil || d.st == nil {
		return nil
	}
	var diskErr error
	if d.capture != nil && d.capture.disk != nil {
		diskErr = d.capture.disk.Close()
	}
	return errors.Join(diskErr, d.st.Close())
}

// DBPath returns the database file this daemon writes.
func (d *Daemon) DBPath() string { return d.opts.DBPath }

// Bus exposes the event bus so Phase 3 detection (or a test) can subscribe.
func (d *Daemon) Bus() *event.Bus { return d.bus }

// Scheduler exposes the probe scheduler (fast-mode hook, budget counters).
func (d *Daemon) Scheduler() *schedule.Scheduler { return d.sched }

func (d *Daemon) now() time.Time { return d.opts.Now() }

func (d *Daemon) jobs() []schedule.Job {
	const jitter = 0.2
	jobs := []schedule.Job{
		{
			Layer: event.LayerGateway,
			Plan:  schedule.Plan{Interval: d.opts.IntervalGateway, Jitter: jitter},
			Probe: d.probeGateway,
		},
		{
			Layer: event.LayerInternet,
			Plan:  schedule.Plan{Interval: d.opts.IntervalInternet, Jitter: jitter},
			Probe: d.probeInternet,
		},
		{
			Layer: event.LayerDNS,
			Plan:  schedule.Plan{Interval: d.opts.IntervalDNS, Jitter: jitter},
			Probe: d.probeDNS,
		},
	}
	if len(d.opts.AppTargets) > 0 {
		jobs = append(jobs, schedule.Job{
			Layer: event.LayerApp,
			Plan:  schedule.Plan{Interval: d.opts.IntervalApp, Jitter: jitter},
			Probe: d.probeApp,
		})
	}
	return jobs
}

func (d *Daemon) emit(ev event.Event) {
	d.emitMu.Lock()
	defer d.emitMu.Unlock()
	d.eventSeq++
	ev.Seq = d.eventSeq
	d.bus.Publish(ev)
}

// Run watches and records until ctx is done, then closes the coverage
// interval, flushes the queue and closes the database. It returns nil after a
// clean shutdown.
func (d *Daemon) Run(ctx context.Context) error {
	start := d.now()
	d.mu.Lock()
	d.startedAt = start
	d.mu.Unlock()

	if _, err := d.st.BeginWatching(ctx, start, 0, "daemon start"); err != nil {
		d.Close()
		return err
	}

	// Continue the publish sequence where the previous run stopped so older
	// incidents' EvidenceSeq cutoffs stay meaningful.
	if maxSeq, err := d.st.MaxSeq(ctx); err == nil {
		d.emitMu.Lock()
		if maxSeq > d.eventSeq {
			d.eventSeq = maxSeq
		}
		d.emitMu.Unlock()
	}

	// The time between two runs was not watched. Record that hole and close
	// whatever the previous run left open as unknown, before anything else
	// looks at the timeline.
	d.recordRestartGap(ctx, start)

	// Consumers are attached before any producer starts.
	storeSub := d.bus.Subscribe("store", 8192)
	stateSub := d.bus.Subscribe("state", 512)
	lifeSub := d.bus.Subscribe("lifecycle", 64)
	detectSub := d.bus.Subscribe("detect", 4096)
	d.mu.Lock()
	d.storeSub, d.stateSub, d.lifeSub, d.detectSub = storeSub, stateSub, lifeSub, detectSub
	d.mu.Unlock()

	var consumers sync.WaitGroup
	consumers.Add(4)
	go func() {
		defer consumers.Done()
		for ev := range storeSub.C() {
			d.st.Append(ev)
		}
	}()
	go func() {
		defer consumers.Done()
		d.stateConsumer(stateSub)
	}()
	go func() {
		defer consumers.Done()
		d.lifecycleConsumer(lifeSub)
	}()
	go func() {
		defer consumers.Done()
		d.detectConsumer(detectSub)
	}()

	// Establish the initial snapshot and active interface before probes run.
	d.monitorOnce(ctx)

	var workers sync.WaitGroup
	run := func(fn func()) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			fn()
		}()
	}
	run(func() { d.sched.Run(ctx) })
	run(func() { d.monitorLoop(ctx) })
	run(func() { d.flushLoop(ctx) })
	if d.opts.Watcher != nil {
		run(func() { d.watchLoop(ctx) })
	}
	if d.opts.Lifecycle != nil {
		run(func() { d.opts.Lifecycle(ctx, d.emit) })
	}
	if d.capture != nil {
		run(func() { d.runCapture(ctx, d.opts.CaptureSource) })
		run(func() { d.runFreezer(ctx) })
	}

	<-ctx.Done()
	// Let probes and watchers observe cancellation and return before the bus
	// closes, so nothing in flight is lost on a graceful stop.
	workers.Wait()
	d.bus.Close()
	consumers.Wait()
	if d.capture != nil {
		d.freezePending(true)
	}

	ectx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var errs []error
	if err := d.st.EndWatching(ectx, d.now(), "daemon stop"); err != nil {
		errs = append(errs, err)
	}
	if _, err := d.st.Flush(ectx); err != nil {
		errs = append(errs, err)
	}
	if err := d.Close(); err != nil {
		errs = append(errs, err)
	}
	d.mu.Lock()
	d.stopped = true
	d.mu.Unlock()
	return errors.Join(errs...)
}

func (d *Daemon) stateConsumer(sub *event.Subscription) {
	for ev := range sub.C() {
		if ev.Kind == event.KindWifiChange && ev.Iface != "" {
			d.mu.Lock()
			d.ssids[ev.Iface] = ev.Str("ssid")
			d.mu.Unlock()
		}
	}
}

// lifecycleConsumer turns suspend/resume and clock-step notifications into
// coverage rows and scheduler resets. A suspend closes the open watching row
// at sleep time, records the sleep as a gap, and opens a new watching row at
// resume — so a laptop that was asleep is provably "not watched", never an
// outage.
func (d *Daemon) lifecycleConsumer(sub *event.Subscription) {
	for ev := range sub.C() {
		switch ev.Kind {
		case event.KindSuspend:
			d.mu.Lock()
			d.suspends++
			d.mu.Unlock()
			from := time.UnixMilli(int64(ev.Float("from_ms")))
			to := time.UnixMilli(int64(ev.Float("to_ms")))
			if to.After(from) {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = d.st.Suspend(ctx, from, to, "suspend")
				cancel()
			}
			d.sched.ResetBackoff()
		case event.KindResume:
			d.mu.Lock()
			d.resumes++
			d.mu.Unlock()
			d.sched.ResetBackoff()
		case event.KindClockStep:
			d.mu.Lock()
			d.clockSteps++
			d.mu.Unlock()
			d.sched.ResetBackoff()
		}
	}
}

func (d *Daemon) flushLoop(ctx context.Context) {
	t := time.NewTicker(d.opts.FlushInterval)
	defer t.Stop()
	var nextCleanup time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case tick := <-t.C:
			if d.opts.Retention != nil && !tick.Before(nextCleanup) {
				d.st.Maintain(ctx, d.now())
				nextCleanup = tick.Add(time.Minute)
			}
			_, _ = d.st.Flush(ctx)
		}
	}
}

// watchLoop keeps the netlink watcher armed. A watcher that fails (or returns
// early) is restarted after WatchRetry; the failure is recorded as a
// system.state.change event, never hidden. Polling continues meanwhile.
func (d *Daemon) watchLoop(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		d.mu.Lock()
		d.watcherRunning = true
		d.mu.Unlock()

		err := d.opts.Watcher.Watch(ctx, d.emit)

		d.mu.Lock()
		d.watcherRunning = false
		d.mu.Unlock()
		if ctx.Err() != nil {
			return
		}
		msg := "watcher stopped unexpectedly"
		if err != nil {
			msg = err.Error()
		}
		d.mu.Lock()
		d.watcherRestarts++
		d.watcherLastErr = msg
		restarts := d.watcherRestarts
		d.mu.Unlock()
		d.emit(event.New(d.now(), "", event.LayerSystem, event.KindStateChange, map[string]any{
			"component": "watcher",
			"state":     "restarting",
			"restarts":  restarts,
			"error":     msg,
		}))

		t := time.NewTimer(d.opts.WatchRetry)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}
