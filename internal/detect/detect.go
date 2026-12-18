// Package detect turns the event stream into incidents.
//
// Each ladder layer has its own small state machine:
//
//	Healthy → Suspect → Incident → Recovering → Healthy
//
// Probe layers judge one *cycle* at a time: every probe result of one
// scheduled round (all internet targets, for example) counts as a single
// outcome, so one dead target never looks like an outage. Three failing cycles
// out of the last five make an incident. Successes do not clear an incident
// immediately: the layer must stay healthy for 30 seconds. A flap within two
// minutes of closing reopens the same incident and counts another drop, so
// flapping is one incident with several drops rather than many.
//
// State layers (link, address, gateway) are judged by snapshots, which are
// persistent facts rather than samples: a failing snapshot escalates at once,
// because "the cable is out" is not a packet that can be lost.
//
// Only the lowest broken layer opens an incident. When a lower layer breaks,
// the layers above it are covered by that incident instead of opening their
// own, which is what keeps one physical fault to one incident.
//
// On top of hard outages, a per-network baseline (keyed by gateway MAC) spots
// latency or loss far above that network's own normal and opens a degradation
// incident. The baseline is a ratchet: it only learns while the network is
// healthy, so a sustained degradation stays flagged instead of quietly
// becoming the new normal.
//
// Suspend, clock steps, coverage gaps and daemon restarts close open
// incidents as unknown: the observer was not watching, so the outcome can
// never be called recovered.
//
// The engine is pure: it reads Events and event timestamps, never sockets or
// SQLite. It keeps the evidence it used for every verdict, and the same
// evidence can be read back from the database, so a verdict recomputed from
// stored rows is identical to the live one (see VerdictFor).
package detect

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lanpus/lastgasp/internal/diagnose"
	"github.com/lanpus/lastgasp/internal/event"
	"github.com/lanpus/lastgasp/internal/store"
)

// Machine phases reported by Phase.
const (
	PhaseHealthy    = "healthy"
	PhaseSuspect    = "suspect"
	PhaseIncident   = "incident"
	PhaseRecovering = "recovering"
)

type machinePhase int

const (
	phaseHealthy machinePhase = iota
	phaseSuspect
	phaseIncident
	phaseRecovering
)

func (p machinePhase) String() string {
	switch p {
	case phaseSuspect:
		return PhaseSuspect
	case phaseIncident:
		return PhaseIncident
	case phaseRecovering:
		return PhaseRecovering
	default:
		return PhaseHealthy
	}
}

// Config tunes detection. Zero values pick the defaults from the build plan.
type Config struct {
	Now func() time.Time

	Window         int           // cycle outcomes kept per layer (default 5)
	Threshold      int           // failing outcomes in the window for an incident (default 3)
	ClearStreak    int           // consecutive good cycles that cancel suspicion (default 3)
	RecoverStable  time.Duration // stability required before recovered (default 30s)
	MergeWindow    time.Duration // flap merge window after closing (default 2m)
	FastSpeedup    float64       // scheduler speedup while suspect/incident (default 2)
	ContextWindow  time.Duration // state context kept before an incident (default 10m)
	StateRetention int           // state events kept while healthy (default 200)
	ProbeRetention int           // probe events kept while healthy (default 500)

	Baseline baselineConfig
}

func (c Config) withDefaults() Config {
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Window <= 0 {
		c.Window = 5
	}
	if c.Threshold <= 0 {
		c.Threshold = 3
	}
	if c.Threshold > c.Window {
		c.Threshold = c.Window
	}
	if c.ClearStreak <= 0 {
		c.ClearStreak = 3
	}
	if c.RecoverStable <= 0 {
		c.RecoverStable = 30 * time.Second
	}
	if c.MergeWindow <= 0 {
		c.MergeWindow = 2 * time.Minute
	}
	if c.FastSpeedup <= 1 {
		c.FastSpeedup = 2
	}
	if c.ContextWindow <= 0 {
		c.ContextWindow = 10 * time.Minute
	}
	if c.StateRetention <= 0 {
		c.StateRetention = 200
	}
	if c.ProbeRetention <= 0 {
		c.ProbeRetention = 500
	}
	c.Baseline = c.Baseline.withDefaults()
	return c
}

// Step is what one event changed: incidents to persist (new or updated ones),
// whether probing should run fast, and whether the daemon should re-emit a
// full state snapshot.
type Step struct {
	Incidents     []store.Incident
	Fast          bool
	Speedup       float64
	ForceSnapshot bool
}

type machine struct {
	phase          machinePhase
	outcomes       []bool // recent cycle outcomes, newest last
	streakOK       int
	pendingOutcome bool      // the next round's outcome is the first of this drop
	incidentStart  time.Time // first failure of the current drop
	lastFailureAt  time.Time
	lastSignalAt   time.Time
	lastSignalOK   bool
	recoverStart   time.Time
	lastClosedAt   time.Time
	lastIncident   *active
}

type active struct {
	inc       store.Incident
	lastBadAt time.Time // degradation only: last sample above baseline
}

// roleOutcome is what one probe role reported inside a cycle.
type roleOutcome struct {
	ok     bool
	failed bool
}

// cycle accumulates the probe results of one scheduled round of one layer.
type cycle struct {
	started    time.Time
	last       time.Time
	lastOKAt   time.Time
	lastFailAt time.Time
	roles      map[string]*roleOutcome
}

// healthy reports whether the layer looked healthy in this cycle.
//
// A layer is healthy when at least one of its targets answered: one dead
// target out of many is a partial loss, not an outage, and the baseline
// notices it separately. The DNS layer is judged by the configured resolver,
// with the public resolver as the comparison.
func (c *cycle) healthy(layer event.Layer) bool {
	switch layer {
	case event.LayerDNS:
		if r := c.roles[event.RoleDNSConfigured]; r != nil {
			return r.ok
		}
		if r := c.roles[event.RoleDNSPublic]; r != nil {
			return r.ok
		}
		return true
	default:
		for _, r := range c.roles {
			if r.ok {
				return true
			}
		}
		return len(c.roles) == 0
	}
}

// Engine is one detector over one event stream. It is not safe for concurrent
// use; the daemon feeds it from a single consumer goroutine.
type Engine struct {
	cfg Config
	now func() time.Time

	machines     map[event.Layer]*machine
	order        []event.Layer
	outages      map[event.Layer]*active // hard outage incidents by layer
	degradations map[event.Layer]*active // baseline degradation incidents by layer

	// Probe cycles waiting to be judged, keyed by layer and cycle id.
	cycles    map[event.Layer]*cycle
	lastCycle map[event.Layer]string

	// Evidence buffers. stateEvents holds the non-probe events (the context
	// every verdict is read against); probeEvents holds the probe results.
	// Both are pruned only while every layer is healthy, so an open incident
	// always has the evidence it was judged on.
	stateEvents []event.Event
	probeEvents []event.Event
	retaining   bool

	// lastSeq is the publish sequence of the event currently being handled.
	// Every verdict computed during Handle records it as the incident's
	// EvidenceSeq, so replay stops at exactly the evidence the verdict saw.
	lastSeq uint64

	// Network identity for baselines.
	network   string
	baselines map[string]*baseline

	// Latest link/wifi state, combined because Wi-Fi association is a second
	// link-layer signal that can fail while the interface stays up.
	linkKnown      bool
	linkUp         bool
	linkCarrier    bool
	activeIface    string
	wifiKnown      bool
	wifiAssociated bool
	wifiIface      string
}

// New builds an engine with the documented defaults.
func New(cfg Config) *Engine {
	cfg = cfg.withDefaults()
	e := &Engine{
		cfg:          cfg,
		now:          cfg.Now,
		machines:     make(map[event.Layer]*machine),
		outages:      make(map[event.Layer]*active),
		degradations: make(map[event.Layer]*active),
		baselines:    make(map[string]*baseline),
		cycles:       make(map[event.Layer]*cycle),
		lastCycle:    make(map[event.Layer]string),
	}
	for _, l := range event.AllLayers() {
		e.machines[l] = &machine{}
		e.order = append(e.order, l)
	}
	return e
}

// Phase reports a layer's state machine phase.
func (e *Engine) Phase(layer event.Layer) string {
	m := e.machines[layer]
	if m == nil {
		return PhaseHealthy
	}
	return m.phase.String()
}

// Fast reports whether any layer is suspect, in an incident, recovering or
// degraded, so probing should run fast.
func (e *Engine) Fast() bool {
	if len(e.outages) > 0 || len(e.degradations) > 0 {
		return true
	}
	for _, m := range e.machines {
		if m.phase != phaseHealthy {
			return true
		}
	}
	return false
}

// Speedup is the scheduler factor to apply right now (1 when normal).
func (e *Engine) Speedup() float64 {
	if e.Fast() {
		return e.cfg.FastSpeedup
	}
	return 1
}

// Network returns the identity baselines are currently grouped by.
func (e *Engine) Network() string { return e.network }

// BaselineStats exposes one network+layer baseline for tests and diagnostics.
// ok is false when nothing has been recorded yet.
func (e *Engine) BaselineStats(network string, layer event.Layer, role string) (p50, p95, loss float64, samples int, ok bool) {
	b := e.baselines[baselineKey(network, layer, role)]
	if b == nil || len(b.ring) == 0 {
		return 0, 0, 0, 0, false
	}
	p50, p95, loss, _ = b.stats()
	return p50, p95, loss, len(b.ring), true
}

// ActiveIncidents returns the currently open incidents in layer order.
func (e *Engine) ActiveIncidents() []store.Incident {
	var out []store.Incident
	for _, l := range e.order {
		if a := e.outages[l]; a != nil {
			out = append(out, a.inc)
		}
	}
	for _, l := range e.order {
		if a := e.degradations[l]; a != nil {
			out = append(out, a.inc)
		}
	}
	return out
}

// Handle consumes one event and reports what changed.
func (e *Engine) Handle(ev event.Event) Step {
	if ev.At.IsZero() {
		ev.At = e.now()
	}
	// The database stores millisecond timestamps, so the detector works in
	// milliseconds too. A live verdict and the same verdict recomputed from
	// stored rows then carry identical timestamps.
	ev.At = ev.At.UTC().Truncate(time.Millisecond)
	var step Step

	switch ev.Kind {
	case event.KindSuspend, event.KindClockStep, event.KindCoverageGap:
		// The observer stopped being able to prove anything: close open
		// incidents as unknown and forget every failure streak.
		e.keep(ev)
		step.Incidents = append(step.Incidents, e.closeAllUnknown(ev)...)
		e.resetAfterGap()
		step.ForceSnapshot = true
		step.Fast = false
		step.Speedup = 1
		sortIncidents(step.Incidents)
		return step
	case event.KindResume:
		// Fresh snapshots after resume replace anything from before sleep.
		step.ForceSnapshot = true
		step.Fast = e.Fast()
		step.Speedup = e.Speedup()
		return step
	}

	// The event is evidence before it is judged.
	e.lastSeq = ev.Seq
	e.keep(ev)

	if ev.IsProbe() {
		e.handleProbe(ev, &step)
	} else {
		e.handleState(ev, &step)
	}

	// Recovery is confirmed by time, not by another failing snapshot: any
	// event proves the layer had to stay healthy for the whole window.
	e.checkRecoveries(ev.At, &step)

	e.trim()
	step.Fast = e.Fast()
	step.Speedup = e.Speedup()
	sortIncidents(step.Incidents)
	return step
}

// sortIncidents puts the incidents of one step in a stable order and keeps
// only the newest version of each: the same incident can change twice while
// one event is handled.
func sortIncidents(list []store.Incident) {
	sort.SliceStable(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	if len(list) < 2 {
		return
	}
	out := list[:0]
	for i := 0; i < len(list); i++ {
		if i+1 < len(list) && list[i].ID == list[i+1].ID {
			continue // the next one is newer
		}
		out = append(out, list[i])
	}
	copy(list, out)
}

// keep records an event as evidence. It happens before the event is judged,
// so a verdict can always see the event that caused it.
func (e *Engine) keep(ev event.Event) {
	if ev.IsProbe() {
		e.probeEvents = append(e.probeEvents, ev)
		return
	}
	e.stateEvents = append(e.stateEvents, ev)
}

// trim keeps the evidence buffers in step with what the engine has seen.
// While every layer is healthy the buffers are trimmed; while anything is
// wrong they keep everything, because an open incident must stay able to
// reproduce its verdict.
func (e *Engine) trim() {
	if e.anyUnhealthy() {
		e.retaining = true
		return
	}
	e.retaining = false
	// Trim to the newest entries; the oldest retained event is the lower
	// bound of the context every future verdict may use.
	if len(e.stateEvents) > e.cfg.StateRetention {
		e.stateEvents = append([]event.Event(nil), e.stateEvents[len(e.stateEvents)-e.cfg.StateRetention:]...)
	}
	if len(e.probeEvents) > e.cfg.ProbeRetention {
		e.probeEvents = append([]event.Event(nil), e.probeEvents[len(e.probeEvents)-e.cfg.ProbeRetention:]...)
	}
}

func (e *Engine) anyUnhealthy() bool {
	if len(e.outages) > 0 || len(e.degradations) > 0 {
		return true
	}
	for _, m := range e.machines {
		if m.phase != phaseHealthy {
			return true
		}
	}
	return false
}

// --- state events ------------------------------------------------------------

func (e *Engine) handleState(ev event.Event, step *Step) {
	switch ev.Kind {
	case event.KindGatewayState:
		e.network = baselineNetwork(ev.Iface, ev.Str("ip"), ev.Str("mac"))
	case event.KindLinkState:
		e.linkKnown = true
		e.linkUp = ev.Bool("up")
		e.linkCarrier = ev.Bool("carrier")
		if ev.Iface != "" {
			e.activeIface = ev.Iface
		}
		ok := e.linkUp && e.linkCarrier
		if e.wifiKnown && e.wifiIface == e.activeIface && !e.wifiAssociated {
			ok = false
		}
		e.feedState(ev, event.LayerLink, ok, step)
	case event.KindWifiChange:
		if e.activeIface != "" && ev.Iface != "" && ev.Iface != e.activeIface {
			return
		}
		e.wifiKnown = true
		e.wifiIface = ev.Iface
		e.wifiAssociated = ev.Str("ssid") != ""
		if !e.linkKnown {
			// Wait for the matching link.state before judging the link; the
			// wifi state is remembered and combined when it arrives.
			return
		}
		e.feedState(ev, event.LayerLink, e.linkUp && e.linkCarrier && e.wifiAssociated, step)
	case event.KindAddressState:
		e.feedState(ev, event.LayerAddress, len(strSlice(ev, "usable")) > 0, step)
	case event.KindDHCPNAK:
		e.feedState(ev, event.LayerAddress, false, step)
	case event.KindDHCPLease:
		switch strings.ToLower(ev.Str("state")) {
		case "expired", "unanswered", "failed", "lost", "declined":
			e.feedState(ev, event.LayerAddress, false, step)
		case "bound", "renewing", "rebinding", "renewed":
			e.feedState(ev, event.LayerAddress, true, step)
		}
	}
}

// feedState feeds a state snapshot into a layer. A snapshot is a persistent
// fact, so a failing one escalates at once.
func (e *Engine) feedState(ev event.Event, layer event.Layer, ok bool, step *Step) {
	if e.covered(layer) {
		return
	}
	m := e.machines[layer]
	if m == nil {
		return
	}
	t := ev.At
	m.lastSignalAt = t
	m.lastSignalOK = ok

	if ok {
		switch m.phase {
		case phaseIncident:
			m.phase = phaseRecovering
			m.recoverStart = t
		case phaseRecovering:
			// Stay recovering until the stability window has passed.
		}
		return
	}

	switch m.phase {
	case phaseHealthy:
		if m.lastIncident != nil && !m.lastClosedAt.IsZero() && t.Sub(m.lastClosedAt) <= e.cfg.MergeWindow {
			m.outcomes = nil
			e.reopen(m, layer, t, step)
			return
		}
		m.incidentStart = t
		m.lastFailureAt = t
		m.phase = phaseIncident
		e.openOutage(m, layer, t, t, step)
	case phaseSuspect:
		m.lastFailureAt = t
		m.phase = phaseIncident
		e.openOutage(m, layer, t, m.incidentStart, step)
	case phaseIncident:
		e.updateFailure(m, layer, t, step)
	case phaseRecovering:
		m.phase = phaseIncident
		m.recoverStart = time.Time{}
		e.updateFailure(m, layer, t, step)
	}
}

// --- probe events ------------------------------------------------------------

func (e *Engine) handleProbe(ev event.Event, step *Step) {
	layer, role, ok, tracked := e.probeSignal(ev)
	if !tracked {
		// Gateway ICMP is evidence, never a health signal on its own: many
		// routers ignore or rate-limit ping while forwarding traffic fine.
		return
	}
	cycleID := ev.Cycle
	if cycleID == "" {
		cycleID = fmt.Sprintf("t%d", ev.At.UnixMilli()/1000)
	}

	// A new round for this layer closes the previous one.
	if prev, okp := e.lastCycle[layer]; okp && prev != cycleID {
		if c := e.cycles[layer]; c != nil {
			e.closeCycle(c, layer, step)
		}
	}
	e.lastCycle[layer] = cycleID

	c := e.cycles[layer]
	if c == nil {
		c = &cycle{started: ev.At, roles: map[string]*roleOutcome{}}
		e.cycles[layer] = c
	}
	c.last = ev.At
	r := c.roles[role]
	if r == nil {
		r = &roleOutcome{}
		c.roles[role] = r
	}
	if ok {
		r.ok = true
		c.lastOKAt = ev.At
	} else {
		r.failed = true
		c.lastFailAt = ev.At
	}

	// Baselines learn from every sample, healthy or not.
	e.updateBaseline(ev, layer, role, ok, step)

	// A failure is noticed at once, even before the round is complete: the
	// layer becomes suspect and probing speeds up.
	if !ok {
		e.probeFailed(ev, layer, step)
	}
}

// probeFailed reacts to one failed probe. The round it belongs to may still
// turn out healthy (one dead target out of many is a partial loss), so this
// only raises suspicion and keeps the open incident's evidence current. The
// decision to open or merge an incident waits for the round's outcome.
func (e *Engine) probeFailed(ev event.Event, layer event.Layer, step *Step) {
	if e.covered(layer) {
		return
	}
	m := e.machines[layer]
	if m == nil {
		return
	}
	t := ev.At
	switch m.phase {
	case phaseHealthy:
		m.phase = phaseSuspect
		m.pendingOutcome = true
		m.incidentStart = t
		m.lastFailureAt = t
	case phaseSuspect:
		m.lastFailureAt = t
	case phaseIncident:
		e.updateFailure(m, layer, t, step)
	case phaseRecovering:
		m.phase = phaseIncident
		m.recoverStart = time.Time{}
		e.updateFailure(m, layer, t, step)
	}
}

// closeCycle turns one probe round into a single layer outcome. The outcome
// is timed by the probe that decided it, not by the moment the round was
// closed, so the incident window matches what was observed.
func (e *Engine) closeCycle(c *cycle, layer event.Layer, step *Step) {
	delete(e.cycles, layer)
	if len(c.roles) == 0 {
		return
	}
	healthy := c.healthy(layer)
	at := c.last
	if healthy && !c.lastOKAt.IsZero() {
		at = c.lastOKAt
	}
	if !healthy && !c.lastFailAt.IsZero() {
		at = c.lastFailAt
	}
	e.feedCycle(layer, healthy, at, step)
}

func (e *Engine) feedCycle(layer event.Layer, ok bool, at time.Time, step *Step) {
	if e.covered(layer) {
		return
	}
	m := e.machines[layer]
	if m == nil {
		return
	}
	m.outcomes = append(m.outcomes, ok)
	if len(m.outcomes) > e.cfg.Window {
		m.outcomes = m.outcomes[len(m.outcomes)-e.cfg.Window:]
	}
	m.lastSignalAt = at
	m.lastSignalOK = ok
	first := m.pendingOutcome
	m.pendingOutcome = false

	if ok {
		m.streakOK++
		switch m.phase {
		case phaseHealthy:
			if m.streakOK >= e.cfg.ClearStreak {
				m.outcomes = nil
			}
		case phaseSuspect:
			if m.streakOK >= e.cfg.ClearStreak {
				m.phase = phaseHealthy
				m.outcomes = nil
				m.streakOK = 0
				m.incidentStart = time.Time{}
				m.lastFailureAt = time.Time{}
			}
		case phaseIncident:
			m.phase = phaseRecovering
			m.recoverStart = at
		case phaseRecovering:
			// Keep waiting for the stability window.
		}
		return
	}

	m.streakOK = 0
	switch m.phase {
	case phaseHealthy:
		// The failure was already noticed when the probe failed.
	case phaseSuspect:
		m.lastFailureAt = at
		if first {
			// The first failure of this drop may belong to an incident that
			// just closed: a flap is one incident with several drops.
			if m.lastIncident != nil && !m.lastClosedAt.IsZero() && at.Sub(m.lastClosedAt) <= e.cfg.MergeWindow {
				e.reopen(m, layer, at, step)
				return
			}
		}
		if e.failures(m) >= e.cfg.Threshold {
			m.phase = phaseIncident
			e.openOutage(m, layer, at, m.incidentStart, step)
		}
	case phaseIncident:
		e.updateFailure(m, layer, at, step)
	case phaseRecovering:
		m.phase = phaseIncident
		m.recoverStart = time.Time{}
		e.updateFailure(m, layer, at, step)
	}
}

func (e *Engine) failures(m *machine) int {
	n := 0
	for _, ok := range m.outcomes {
		if !ok {
			n++
		}
	}
	return n
}

// probeSignal maps a probe event to the layer it judges.
func (e *Engine) probeSignal(ev event.Event) (event.Layer, string, bool, bool) {
	ok := ev.Kind == event.KindProbeOK
	switch ev.Layer {
	case event.LayerGateway:
		// Gateway ICMP is evidence, never a health signal on its own.
		return 0, "", false, false
	case event.LayerInternet:
		return event.LayerInternet, event.RoleInternet, ok, true
	case event.LayerDNS:
		switch ev.Str("role") {
		case event.RoleDNSConfigured:
			return event.LayerDNS, event.RoleDNSConfigured, ok, true
		case event.RoleDNSPublic:
			return event.LayerDNS, event.RoleDNSPublic, ok, true
		}
		return 0, "", false, false
	case event.LayerApp:
		return event.LayerApp, event.RoleApp, ok, true
	}
	return 0, "", false, false
}

// covered reports whether a lower layer is currently broken, in which case
// this layer's failures are part of that fault and must not open an incident
// of their own.
func (e *Engine) covered(layer event.Layer) bool {
	for _, l := range e.order {
		if l == layer {
			return false
		}
		if e.outages[l] != nil {
			return true
		}
	}
	return false
}

// --- incident lifecycle ------------------------------------------------------

// contextStart is the lower bound of the state evidence a verdict may use:
// the incident's own start minus the context window, never older than the
// oldest event the engine still holds.
func (e *Engine) contextStart(started time.Time) time.Time {
	from := started.Add(-e.cfg.ContextWindow)
	if len(e.stateEvents) > 0 && e.stateEvents[0].At.After(from) {
		return e.stateEvents[0].At
	}
	return from
}

func incidentID(prefix string, startedAt time.Time, layer event.Layer) string {
	return fmt.Sprintf("%s-%d-%s", prefix, startedAt.UTC().UnixMilli(), layer.String())
}

func (e *Engine) newIncident(kind string, layer event.Layer, startedAt, at time.Time) store.Incident {
	return store.Incident{
		ID:            incidentID("inc", startedAt, layer),
		Kind:          kind,
		Layer:         layer.String(),
		Phase:         store.IncidentOpen,
		StartedAt:     startedAt,
		DropStartedAt: startedAt,
		LastFailureAt: at,
		EndedAt:       at,
		WindowFrom:    e.contextStart(startedAt),
		WindowTo:      at,
		Drops:         1,
		Network:       e.network,
		UpdatedAt:     at,
	}
}

// openOutage opens an incident for a layer and judges it with the evidence so
// far.
func (e *Engine) openOutage(m *machine, layer event.Layer, at, started time.Time, step *Step) {
	inc := e.newIncident(store.KindOutage, layer, started, at)
	a := &active{inc: inc}
	e.outages[layer] = a
	m.lastIncident = a
	// The samples of a broken layer are not normal samples: they must not
	// pollute the baseline.
	e.resetRecent(layer)
	e.finishVerdict(&a.inc)
	step.Incidents = append(step.Incidents, a.inc)
	// A lower layer breaking covers the layers above it.
	e.coverHigher(layer, at, step)
}

// updateFailure records another failure of an open incident: the evidence
// window grows with it.
func (e *Engine) updateFailure(m *machine, layer event.Layer, at time.Time, step *Step) {
	a := e.outages[layer]
	if a == nil {
		return
	}
	a.inc.LastFailureAt = at
	a.inc.EndedAt = at
	a.inc.WindowTo = at
	m.lastFailureAt = at
	e.finishVerdict(&a.inc)
	step.Incidents = append(step.Incidents, a.inc)
}

// coverHigher closes open incidents of layers above the one that just broke
// and forgets their failure history: they were never the fault.
func (e *Engine) coverHigher(layer event.Layer, at time.Time, step *Step) {
	for _, l := range e.order {
		if l == layer || e.index(l) <= e.index(layer) {
			continue
		}
		m := e.machines[l]
		if m != nil {
			m.phase = phaseHealthy
			m.outcomes = nil
			m.streakOK = 0
			m.pendingOutcome = false
			m.incidentStart = time.Time{}
			m.lastFailureAt = time.Time{}
		}
		a := e.outages[l]
		if a == nil {
			continue
		}
		a.inc.Phase = store.IncidentCovered
		a.inc.CloseReason = "covered by " + layer.String()
		a.inc.ClosedAt = at
		a.inc.UpdatedAt = at
		step.Incidents = append(step.Incidents, a.inc)
		delete(e.outages, l)
		if m != nil {
			m.lastIncident = a
			m.lastClosedAt = at
		}
	}
}

func (e *Engine) index(layer event.Layer) int {
	for i, l := range e.order {
		if l == layer {
			return i
		}
	}
	return len(e.order)
}

// reopen merges a new drop into the incident that just closed: one incident,
// several drops.
func (e *Engine) reopen(m *machine, layer event.Layer, at time.Time, step *Step) {
	act := m.lastIncident
	if act == nil {
		m.incidentStart = at
		m.lastFailureAt = at
		m.phase = phaseIncident
		e.openOutage(m, layer, at, at, step)
		return
	}
	inc := &act.inc
	inc.Phase = store.IncidentOpen
	inc.Drops++
	inc.DropStartedAt = at
	inc.LastFailureAt = at
	inc.EndedAt = at
	inc.WindowTo = at
	inc.WindowFrom = e.contextStart(at)
	inc.ClosedAt = time.Time{}
	inc.CloseReason = ""
	inc.CoverageGap = false
	inc.UpdatedAt = at
	inc.Network = e.network
	e.outages[layer] = act
	m.phase = phaseIncident
	m.lastClosedAt = time.Time{}
	m.recoverStart = time.Time{}
	m.incidentStart = inc.StartedAt
	m.streakOK = 0
	e.resetRecent(layer)
	e.finishVerdict(inc)
	step.Incidents = append(step.Incidents, *inc)
}

// checkRecoveries closes incidents whose layer has been healthy for the whole
// stability window.
func (e *Engine) checkRecoveries(now time.Time, step *Step) {
	for _, l := range e.order {
		m := e.machines[l]
		if m == nil || m.phase != phaseRecovering {
			continue
		}
		a := e.outages[l]
		if a == nil {
			continue
		}
		if now.Sub(m.recoverStart) < e.cfg.RecoverStable {
			continue
		}
		if !m.lastSignalOK || m.lastSignalAt.Before(m.recoverStart) {
			continue
		}
		e.closeOutage(l, m, a, now, store.IncidentRecovered, "recovered", false, step)
	}
}

func (e *Engine) closeOutage(layer event.Layer, m *machine, act *active, now time.Time, phase, reason string, gap bool, step *Step) {
	inc := &act.inc
	inc.Phase = phase
	inc.CloseReason = reason
	inc.CoverageGap = gap
	inc.ClosedAt = now
	inc.UpdatedAt = now
	if gap {
		// The fault's end is unknown: the gap is the last moment we can see.
		inc.EndedAt = now
		inc.WindowTo = now
	}
	e.finishVerdict(inc)
	step.Incidents = append(step.Incidents, *inc)
	delete(e.outages, layer)
	m.phase = phaseHealthy
	m.outcomes = nil
	m.streakOK = 0
	m.pendingOutcome = false
	m.recoverStart = time.Time{}
	m.lastClosedAt = now
	m.lastIncident = act
	e.resetRecent(layer)
}

// --- baseline degradation ----------------------------------------------------

func (e *Engine) updateBaseline(ev event.Event, layer event.Layer, role string, ok bool, step *Step) {
	if e.network == "" || e.covered(layer) {
		return
	}
	key := baselineKey(e.network, layer, role)
	b := e.baselines[key]
	if b == nil {
		b = &baseline{}
		e.baselines[key] = b
	}
	ms := 0.0
	if ok {
		ms = ev.Float("latency_ms")
	}
	bad := b.observe(probeSample{ok: ok, ms: ms}, e.cfg.Baseline)
	e.evaluateDegradation(ev, layer, b, bad, step)
}

func (e *Engine) evaluateDegradation(ev event.Event, layer event.Layer, b *baseline, bad bool, step *Step) {
	t := ev.At
	m := e.machines[layer]
	act := e.degradations[layer]

	if act != nil {
		if bad {
			act.lastBadAt = t
			act.inc.LastFailureAt = t
			act.inc.EndedAt = t
			act.inc.WindowTo = t
			e.finishVerdict(&act.inc)
			return
		}
		if m.phase != phaseHealthy {
			e.closeDegradation(layer, act, "covered by outage", act.lastBadAt, t, step)
			return
		}
		if t.Sub(act.lastBadAt) >= e.cfg.RecoverStable {
			e.closeDegradation(layer, act, "recovered", act.lastBadAt, t, step)
		}
		return
	}

	if !bad || m.phase != phaseHealthy {
		return
	}
	inc := e.newIncident(store.KindDegradation, layer, t, t)
	inc.ID = incidentID("deg", t, layer)
	a := &active{inc: inc, lastBadAt: t}
	e.degradations[layer] = a
	e.finishVerdict(&a.inc)
	step.Incidents = append(step.Incidents, a.inc)
}

func (e *Engine) closeDegradation(layer event.Layer, act *active, reason string, endedAt, now time.Time, step *Step) {
	inc := &act.inc
	inc.Phase = store.IncidentRecovered
	inc.CloseReason = reason
	inc.EndedAt = endedAt
	inc.LastFailureAt = endedAt
	inc.ClosedAt = now
	inc.WindowTo = endedAt
	inc.CoverageGap = false
	inc.UpdatedAt = now
	e.finishVerdict(inc)
	step.Incidents = append(step.Incidents, *inc)
	delete(e.degradations, layer)
}

// resetRecent forgets the recent window of a layer's baselines. The samples
// of a broken layer say nothing about what is normal.
func (e *Engine) resetRecent(layer event.Layer) {
	prefix := e.network + "|" + layer.String() + "|"
	for key, b := range e.baselines {
		if strings.HasPrefix(key, prefix) {
			b.resetRecent()
		}
	}
}

// strSlice reads a list of strings from event data, accepting both the
// in-memory shape and the JSON round-tripped one.
func strSlice(e event.Event, key string) []string {
	v, ok := e.Data[key]
	if !ok {
		return nil
	}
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

// --- lifecycle closure --------------------------------------------------------
// closeAllUnknown closes every open incident with the lifecycle event as the
// last piece of evidence. The verdict becomes unknown with coverage_gap set;
// it is never reported as recovered.
func (e *Engine) closeAllUnknown(ev event.Event) []store.Incident {
	t := ev.At
	var out []store.Incident
	reason := ev.Kind
	for _, l := range e.order {
		a := e.outages[l]
		if a == nil {
			continue
		}
		inc := &a.inc
		inc.Phase = store.IncidentUnknown
		inc.CloseReason = reason
		inc.CoverageGap = true
		inc.EndedAt = t
		inc.ClosedAt = t
		inc.WindowTo = t
		inc.UpdatedAt = t
		e.finishVerdict(inc)
		out = append(out, *inc)
		if m := e.machines[l]; m != nil {
			m.lastIncident = a
			m.lastClosedAt = t
		}
	}
	for _, l := range e.order {
		a := e.degradations[l]
		if a == nil {
			continue
		}
		inc := &a.inc
		inc.Phase = store.IncidentUnknown
		inc.CloseReason = reason
		inc.CoverageGap = true
		inc.EndedAt = t
		inc.ClosedAt = t
		inc.WindowTo = t
		inc.UpdatedAt = t
		e.finishVerdict(inc)
		out = append(out, *inc)
	}
	return out
}

// resetAfterGap forgets all failure history after a suspend, clock step or
// coverage gap. Fresh state snapshots (forced by ForceSnapshot) rebuild the
// link/address/gateway context for future incidents.
func (e *Engine) resetAfterGap() {
	for _, l := range e.order {
		e.machines[l] = &machine{}
	}
	e.outages = make(map[event.Layer]*active)
	e.degradations = make(map[event.Layer]*active)
	e.cycles = make(map[event.Layer]*cycle)
	e.lastCycle = make(map[event.Layer]string)
	e.network = ""
	e.linkKnown, e.linkUp, e.linkCarrier = false, false, false
	e.activeIface = ""
	e.wifiKnown, e.wifiAssociated, e.wifiIface = false, false, ""
	for _, b := range e.baselines {
		b.resetRecent()
	}
}

// --- verdict ------------------------------------------------------------------

// marshalVerdict renders a verdict as the JSON stored with an incident.
func marshalVerdict(v diagnose.Verdict) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return b
}

// FinalizeVerdict applies degradation wording when a baseline incident's
// evidence would otherwise read healthy (slow probes are still answering, so
// the hard-fault rules have nothing to name). Replay applies the same
// function, keeping live and replayed verdicts identical.
func FinalizeVerdict(v diagnose.Verdict, inc store.Incident) diagnose.Verdict {
	v.IncidentID = inc.ID
	if inc.Kind == store.KindDegradation && v.Status == diagnose.StatusHealthy {
		v.Status = diagnose.StatusDegraded
		v.BrokenLayer = diagnose.BrokenNone
		v.Confidence = diagnose.Medium
		v.Verdict = "The probes are answering, but latency or loss is far above this network's own rolling baseline. This is degraded, not an outage; the cause is most likely local congestion, Wi-Fi interference, or the access link."
		v.NextStep = "No action is needed for an outage; if calls or video suffer, check for local congestion or Wi-Fi interference and compare another device on the same network."
	}
	return v
}

// finishVerdict judges an incident with the evidence the engine holds and
// stores the result with it. EvidenceSeq pins the judgment to the event being
// handled: events published later, even in the same millisecond, are not
// evidence this verdict saw.
func (e *Engine) finishVerdict(inc *store.Incident) {
	inc.EvidenceSeq = e.lastSeq
	v := VerdictFor(*inc, e.evidence(*inc))
	inc.Verdict = marshalVerdict(v)
}

// evidence returns the events a verdict is read against: the state context
// and the probe samples of the current drop, in the same ranges the database
// uses (store.IncidentEvidence).
func (e *Engine) evidence(inc store.Incident) []event.Event {
	out := make([]event.Event, 0, 32)
	hi := inc.WindowTo
	if inc.EndedAt.After(hi) {
		hi = inc.EndedAt
	}
	for _, ev := range e.stateEvents {
		if ev.IsProbe() {
			continue
		}
		if ev.Seq > inc.EvidenceSeq {
			continue
		}
		if ev.At.Before(inc.WindowFrom) || ev.At.After(hi) {
			continue
		}
		out = append(out, ev)
	}
	lo := inc.DropStartedAt
	if lo.IsZero() {
		lo = inc.StartedAt
	}
	for _, ev := range e.probeEvents {
		if !ev.IsProbe() {
			continue
		}
		if ev.Seq > inc.EvidenceSeq {
			continue
		}
		if ev.At.Before(lo) || ev.At.After(hi) {
			continue
		}
		out = append(out, ev)
	}
	return out
}

// VerdictJSON renders a verdict as the JSON stored with an incident.
func VerdictJSON(v diagnose.Verdict) json.RawMessage { return marshalVerdict(v) }

// VerdictFor computes the verdict of one incident from the events that were
// recorded for it. Live mode and replay both call it, which is what makes the
// two identical by construction: a verdict that cannot be recomputed from
// stored events does not exist.
func VerdictFor(inc store.Incident, events []event.Event) diagnose.Verdict {
	ended := inc.EndedAt
	if ended.IsZero() {
		ended = inc.WindowTo
	}
	v := diagnose.EvaluateIncident(events, inc.StartedAt, ended)
	return FinalizeVerdict(v, inc)
}
