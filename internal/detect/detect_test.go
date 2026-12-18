package detect

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/lanpus/lastgasp/internal/diagnose"
	"github.com/lanpus/lastgasp/internal/event"
	"github.com/lanpus/lastgasp/internal/store"
)

var base = time.Date(2026, 12, 16, 3, 12, 0, 0, time.UTC)

func linkState(at time.Time, up, carrier bool) event.Event {
	return event.New(at, "eth0", event.LayerLink, event.KindLinkState, map[string]any{
		"up": up, "carrier": carrier,
	})
}

func addrState(at time.Time, usable ...string) event.Event {
	if usable == nil {
		usable = []string{}
	}
	return event.New(at, "eth0", event.LayerAddress, event.KindAddressState, map[string]any{
		"usable": usable, "link_local": []string{},
	})
}

func gwState(at time.Time, resolved bool) event.Event {
	return event.New(at, "eth0", event.LayerGateway, event.KindGatewayState, map[string]any{
		"ip": "192.168.1.1", "mac": "aa:bb:cc:dd:ee:ff", "neigh": "reachable", "resolved": resolved,
	})
}

func probe(at time.Time, layer event.Layer, role, target, cycle string, ok bool, latency float64) event.Event {
	kind := event.KindProbeFail
	data := map[string]any{
		"layer": layer.String(), "role": role, "proto": "tcp", "target": target, "ok": ok,
	}
	if ok {
		kind = event.KindProbeOK
		data["latency_ms"] = latency
	} else {
		data["class"] = "timeout"
	}
	ev := event.New(at, "eth0", layer, kind, data)
	ev.Cycle = cycle
	return ev
}

func dnsProbe(at time.Time, role, target, cycle string, ok bool, latency float64) event.Event {
	kind := event.KindProbeFail
	data := map[string]any{
		"layer": event.LayerDNS.String(), "role": role, "proto": "dns-udp", "target": target, "ok": ok,
	}
	if ok {
		kind = event.KindProbeOK
		data["latency_ms"] = latency
	} else {
		data["class"] = "timeout"
	}
	ev := event.New(at, "eth0", event.LayerDNS, kind, data)
	ev.Cycle = cycle
	return ev
}

// healthy feeds the state context every verdict is read against.
func healthyContext(e *Engine, at time.Time) {
	e.Handle(linkState(at, true, true))
	e.Handle(addrState(at, "192.168.1.42/24"))
	e.Handle(gwState(at, true))
}

func incidentFor(step Step, layer event.Layer) (store.Incident, bool) {
	for _, inc := range step.Incidents {
		if inc.Layer == layer.String() {
			return inc, true
		}
	}
	return store.Incident{}, false
}

func verdictOf(t *testing.T, inc store.Incident) diagnose.Verdict {
	t.Helper()
	var v diagnose.Verdict
	if err := json.Unmarshal(inc.Verdict, &v); err != nil {
		t.Fatalf("incident %s: verdict is not valid JSON: %v", inc.ID, err)
	}
	return v
}

// failInternet feeds n failing internet rounds. The outcome of a round is
// known when the next round starts, so n rounds produce n-1 outcomes.
func failInternet(e *Engine, start time.Time, n int, every time.Duration) []Step {
	var steps []Step
	for i := 0; i < n; i++ {
		at := start.Add(time.Duration(i) * every)
		steps = append(steps, e.Handle(probe(at, event.LayerInternet, event.RoleInternet,
			"1.1.1.1:443", fmt.Sprintf("c%d", i+1), false, 0)))
	}
	return steps
}

func TestProbeThresholdOpensIncidentAfterThreeFailingRounds(t *testing.T) {
	e := New(Config{})
	healthyContext(e, base)

	steps := failInternet(e, base.Add(5*time.Second), 4, 5*time.Second)

	for i, step := range steps {
		if i < 3 {
			if len(step.Incidents) != 0 {
				t.Fatalf("after %d failing rounds: got %d incidents, want none", i+1, len(step.Incidents))
			}
		}
	}

	inc, ok := incidentFor(steps[3], event.LayerInternet)
	if !ok {
		t.Fatalf("no internet incident after three failing rounds")
	}
	if inc.Kind != store.KindOutage {
		t.Errorf("kind = %q, want %q", inc.Kind, store.KindOutage)
	}
	if inc.Phase != store.IncidentOpen {
		t.Errorf("phase = %q, want %q", inc.Phase, store.IncidentOpen)
	}
	if inc.Drops != 1 {
		t.Errorf("drops = %d, want 1", inc.Drops)
	}
	if got := e.Phase(event.LayerInternet); got != PhaseIncident {
		t.Errorf("phase = %q, want %q", got, PhaseIncident)
	}
}

func TestTwoFailingRoundsStaySuspect(t *testing.T) {
	e := New(Config{})
	healthyContext(e, base)

	steps := failInternet(e, base.Add(5*time.Second), 3, 5*time.Second)
	for i, step := range steps {
		if len(step.Incidents) != 0 {
			t.Fatalf("after %d rounds: got %d incidents, want none", i+1, len(step.Incidents))
		}
	}
	if got := e.Phase(event.LayerInternet); got != PhaseSuspect {
		t.Errorf("phase = %q, want %q", got, PhaseSuspect)
	}
}

func TestSuspectTurnsProbingFast(t *testing.T) {
	e := New(Config{})
	healthyContext(e, base)

	step := e.Handle(probe(base.Add(5*time.Second), event.LayerInternet, event.RoleInternet,
		"1.1.1.1:443", "c1", false, 0))
	if !step.Fast {
		t.Errorf("Fast = false after the first failure, want true")
	}
	if step.Speedup <= 1 {
		t.Errorf("Speedup = %v after the first failure, want > 1", step.Speedup)
	}

	// Three good rounds cancel the suspicion and probing slows down again.
	for i := 0; i < 4; i++ {
		step = e.Handle(probe(base.Add(time.Duration(10+i*5)*time.Second), event.LayerInternet,
			event.RoleInternet, "1.1.1.1:443", fmt.Sprintf("g%d", i+1), true, 12))
	}
	if got := e.Phase(event.LayerInternet); got != PhaseHealthy {
		t.Errorf("phase = %q after three good rounds, want %q", got, PhaseHealthy)
	}
	if step.Fast {
		t.Errorf("Fast = true while healthy, want false")
	}
	if step.Speedup != 1 {
		t.Errorf("Speedup = %v while healthy, want 1", step.Speedup)
	}
}

func TestStateFailureOpensIncidentAtOnce(t *testing.T) {
	e := New(Config{})
	healthyContext(e, base)

	step := e.Handle(linkState(base.Add(2*time.Second), false, false))
	inc, ok := incidentFor(step, event.LayerLink)
	if !ok {
		t.Fatalf("no link incident after the link went down")
	}
	if inc.Phase != store.IncidentOpen {
		t.Errorf("phase = %q, want %q", inc.Phase, store.IncidentOpen)
	}
	v := verdictOf(t, inc)
	if v.BrokenLayer != event.LayerLink.String() {
		t.Errorf("broken_layer = %q, want %q", v.BrokenLayer, event.LayerLink.String())
	}
	if v.Status != diagnose.StatusBroken {
		t.Errorf("status = %q, want %q", v.Status, diagnose.StatusBroken)
	}
	if v.Confidence != diagnose.High {
		t.Errorf("confidence = %q, want %q", v.Confidence, diagnose.High)
	}
}

func TestHigherLayersAreCoveredByTheLowestBrokenLayer(t *testing.T) {
	e := New(Config{})
	healthyContext(e, base)

	step := e.Handle(linkState(base.Add(2*time.Second), false, false))
	if _, ok := incidentFor(step, event.LayerLink); !ok {
		t.Fatalf("no link incident after the link went down")
	}

	// The internet goes with it, but that is the same fault.
	for i := 0; i < 4; i++ {
		step = e.Handle(probe(base.Add(time.Duration(10+i*5)*time.Second), event.LayerInternet,
			event.RoleInternet, "1.1.1.1:443", fmt.Sprintf("c%d", i+1), false, 0))
	}
	if _, ok := incidentFor(step, event.LayerInternet); ok {
		t.Fatalf("an internet incident opened while the link was down")
	}
}

func TestRecoveryNeedsThirtyStableSeconds(t *testing.T) {
	e := New(Config{})
	healthyContext(e, base)
	steps := failInternet(e, base.Add(5*time.Second), 4, 5*time.Second)
	inc, ok := incidentFor(steps[3], event.LayerInternet)
	if !ok {
		t.Fatalf("no internet incident after three failing rounds")
	}

	// A good round closes the previous one: the layer is recovering.
	recoverAt := base.Add(25 * time.Second)
	e.Handle(probe(recoverAt, event.LayerInternet, event.RoleInternet, "1.1.1.1:443", "g1", true, 12))
	e.Handle(probe(recoverAt.Add(5*time.Second), event.LayerInternet, event.RoleInternet,
		"1.1.1.1:443", "g2", true, 12))
	if got := e.Phase(event.LayerInternet); got != PhaseRecovering {
		t.Fatalf("phase = %q, want %q", got, PhaseRecovering)
	}

	// 29 seconds is not enough.
	step := e.Handle(gwState(recoverAt.Add(29*time.Second), true))
	if _, ok := incidentFor(step, event.LayerInternet); ok {
		t.Fatalf("the incident closed before the stability window was over")
	}

	// 30 seconds is.
	step = e.Handle(gwState(recoverAt.Add(30*time.Second), true))
	closed, ok := incidentFor(step, event.LayerInternet)
	if !ok {
		t.Fatalf("the incident did not close after the stability window")
	}
	if closed.Phase != store.IncidentRecovered {
		t.Errorf("phase = %q, want %q", closed.Phase, store.IncidentRecovered)
	}
	if closed.ID != inc.ID {
		t.Errorf("incident id = %q, want %q", closed.ID, inc.ID)
	}
	if closed.CloseReason != "recovered" {
		t.Errorf("close_reason = %q, want %q", closed.CloseReason, "recovered")
	}
	if got := e.Phase(event.LayerInternet); got != PhaseHealthy {
		t.Errorf("phase = %q, want %q", got, PhaseHealthy)
	}
}

func TestFlapWithinTwoMinutesMergesIntoOneIncident(t *testing.T) {
	e := New(Config{})
	healthyContext(e, base)
	steps := failInternet(e, base.Add(5*time.Second), 4, 5*time.Second)
	inc, ok := incidentFor(steps[3], event.LayerInternet)
	if !ok {
		t.Fatalf("no internet incident after three failing rounds")
	}

	// Recover, then fail again inside the merge window.
	recoverAt := base.Add(25 * time.Second)
	e.Handle(probe(recoverAt, event.LayerInternet, event.RoleInternet, "1.1.1.1:443", "g1", true, 12))
	e.Handle(probe(recoverAt.Add(5*time.Second), event.LayerInternet, event.RoleInternet,
		"1.1.1.1:443", "g2", true, 12))
	e.Handle(gwState(recoverAt.Add(30*time.Second), true))

	flapAt := recoverAt.Add(45 * time.Second)
	// The first failure raises suspicion; the round's outcome decides
	// whether the incident reopens.
	e.Handle(probe(flapAt, event.LayerInternet, event.RoleInternet, "1.1.1.1:443", "f1", false, 0))
	step := e.Handle(probe(flapAt.Add(5*time.Second), event.LayerInternet, event.RoleInternet,
		"1.1.1.1:443", "f2", false, 0))
	merged, ok := incidentFor(step, event.LayerInternet)
	if !ok {
		t.Fatalf("the flapping incident did not reopen")
	}
	if merged.ID != inc.ID {
		t.Errorf("incident id = %q, want %q (one incident, several drops)", merged.ID, inc.ID)
	}
	if merged.Drops != 2 {
		t.Errorf("drops = %d, want 2", merged.Drops)
	}
	if merged.Phase != store.IncidentOpen {
		t.Errorf("phase = %q, want %q", merged.Phase, store.IncidentOpen)
	}
}

func TestFlapAfterTwoMinutesStartsANewIncident(t *testing.T) {
	e := New(Config{})
	healthyContext(e, base)
	steps := failInternet(e, base.Add(5*time.Second), 4, 5*time.Second)
	first, ok := incidentFor(steps[3], event.LayerInternet)
	if !ok {
		t.Fatalf("no internet incident after three failing rounds")
	}

	recoverAt := base.Add(25 * time.Second)
	e.Handle(probe(recoverAt, event.LayerInternet, event.RoleInternet, "1.1.1.1:443", "g1", true, 12))
	e.Handle(probe(recoverAt.Add(5*time.Second), event.LayerInternet, event.RoleInternet,
		"1.1.1.1:443", "g2", true, 12))
	e.Handle(gwState(recoverAt.Add(30*time.Second), true))

	late := recoverAt.Add(3 * time.Minute)
	// Outside the merge window: the next failures are a new incident, so
	// they have to pass the threshold again.
	var second store.Incident
	found := false
	for i := 0; i < 4 && !found; i++ {
		step := e.Handle(probe(late.Add(time.Duration(i*5)*time.Second), event.LayerInternet,
			event.RoleInternet, "1.1.1.1:443", fmt.Sprintf("f%d", i+1), false, 0))
		if inc, ok := incidentFor(step, event.LayerInternet); ok {
			second = inc
			found = true
		}
	}
	if !found {
		t.Fatalf("the incident did not reopen after the merge window")
	}
	if second.ID == first.ID {
		t.Errorf("incident id = %q, want a new one after the merge window", second.ID)
	}
	if second.Drops != 1 {
		t.Errorf("drops = %d, want 1", second.Drops)
	}
}

func TestSuspendClosesOpenIncidentsAsUnknown(t *testing.T) {
	for _, tc := range []struct {
		name string
		kind string
		data map[string]any
	}{
		{"suspend", event.KindSuspend, map[string]any{"gap_s": 600.0}},
		{"clock step", event.KindClockStep, map[string]any{"direction": "forward", "delta_s": 5.0}},
		{"coverage gap", event.KindCoverageGap, map[string]any{"reason": "daemon restarted"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := New(Config{})
			healthyContext(e, base)
			step := e.Handle(linkState(base.Add(2*time.Second), false, false))
			if _, ok := incidentFor(step, event.LayerLink); !ok {
				t.Fatalf("no link incident after the link went down")
			}

			at := base.Add(10 * time.Second)
			step = e.Handle(event.New(at, "", event.LayerSystem, tc.kind, tc.data))
			inc, ok := incidentFor(step, event.LayerLink)
			if !ok {
				t.Fatalf("the incident was not closed")
			}
			if inc.Phase != store.IncidentUnknown {
				t.Errorf("phase = %q, want %q", inc.Phase, store.IncidentUnknown)
			}
			if !inc.CoverageGap {
				t.Errorf("coverage_gap = false, want true")
			}
			v := verdictOf(t, inc)
			if v.Status != diagnose.StatusUnknown {
				t.Errorf("status = %q, want %q", v.Status, diagnose.StatusUnknown)
			}
			if !v.CoverageGap {
				t.Errorf("verdict coverage_gap = false, want true")
			}
			if v.BrokenLayer != diagnose.BrokenUnknown {
				t.Errorf("broken_layer = %q, want %q", v.BrokenLayer, diagnose.BrokenUnknown)
			}
			if !step.ForceSnapshot {
				t.Errorf("ForceSnapshot = false, want true: the daemon must re-read the state")
			}
			if got := e.Phase(event.LayerLink); got != PhaseHealthy {
				t.Errorf("phase = %q after the gap, want %q", got, PhaseHealthy)
			}
		})
	}
}

func TestBaselineColdStartReportsNothing(t *testing.T) {
	e := New(Config{})
	healthyContext(e, base)

	// A new network: not enough samples to say anything about it.
	for i := 0; i < 10; i++ {
		step := e.Handle(probe(base.Add(time.Duration(i+1)*time.Second), event.LayerInternet,
			event.RoleInternet, "1.1.1.1:443", fmt.Sprintf("c%d", i+1), true, 200))
		if len(step.Incidents) != 0 {
			t.Fatalf("cold start produced an incident after %d samples", i+1)
		}
	}
	p50, p95, loss, samples, ok := e.BaselineStats("mac:aa:bb:cc:dd:ee:ff", event.LayerInternet, event.RoleInternet)
	if !ok {
		t.Fatalf("no baseline recorded")
	}
	if samples != 10 {
		t.Errorf("baseline samples = %d, want 10", samples)
	}
	if p50 != 200 || p95 != 200 {
		t.Errorf("baseline p50/p95 = %v/%v, want 200/200", p50, p95)
	}
	if loss != 0 {
		t.Errorf("baseline loss = %v, want 0", loss)
	}
}

func TestDegradationOpensAfterBaselineIsLearnedAndRecovers(t *testing.T) {
	e := New(Config{})
	healthyContext(e, base)

	// Learn the normal: 30 good rounds at 10 ms.
	for i := 0; i < 30; i++ {
		e.Handle(probe(base.Add(time.Duration(i+1)*time.Second), event.LayerInternet,
			event.RoleInternet, "1.1.1.1:443", fmt.Sprintf("c%d", i+1), true, 10))
	}
	p50, p95, _, samples, ok := e.BaselineStats("mac:aa:bb:cc:dd:ee:ff", event.LayerInternet, event.RoleInternet)
	if !ok || samples < 30 {
		t.Fatalf("baseline not learned: samples=%d ok=%v", samples, ok)
	}
	if p50 != 10 || p95 != 10 {
		t.Errorf("baseline p50/p95 = %v/%v, want 10/10", p50, p95)
	}

	// The network gets much slower.
	var opened store.Incident
	found := false
	for i := 0; i < 8; i++ {
		at := base.Add(time.Duration(40+i) * time.Second)
		step := e.Handle(probe(at, event.LayerInternet, event.RoleInternet, "1.1.1.1:443",
			fmt.Sprintf("d%d", i+1), true, 400))
		if inc, ok := incidentFor(step, event.LayerInternet); ok && inc.Kind == store.KindDegradation {
			opened = inc
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("no degradation incident after the network got slow")
	}
	if opened.Phase != store.IncidentOpen {
		t.Errorf("phase = %q, want %q", opened.Phase, store.IncidentOpen)
	}
	v := verdictOf(t, opened)
	if v.Status != diagnose.StatusDegraded {
		t.Errorf("status = %q, want %q", v.Status, diagnose.StatusDegraded)
	}
	if v.BrokenLayer != diagnose.BrokenNone {
		t.Errorf("broken_layer = %q, want %q", v.BrokenLayer, diagnose.BrokenNone)
	}

	// The network recovers: after the recent window is normal again and the
	// stability window has passed, the degradation closes.
	closed := false
	for i := 0; i < 40; i++ {
		at := base.Add(time.Duration(60+i) * time.Second)
		step := e.Handle(probe(at, event.LayerInternet, event.RoleInternet, "1.1.1.1:443",
			fmt.Sprintf("r%d", i+1), true, 10))
		if inc, ok := incidentFor(step, event.LayerInternet); ok && inc.Phase == store.IncidentRecovered {
			closed = true
			break
		}
	}
	if !closed {
		t.Fatalf("the degradation incident never closed")
	}
}

func TestBaselineIsPerNetwork(t *testing.T) {
	e := New(Config{})
	healthyContext(e, base)
	for i := 0; i < 30; i++ {
		e.Handle(probe(base.Add(time.Duration(i+1)*time.Second), event.LayerInternet,
			event.RoleInternet, "1.1.1.1:443", fmt.Sprintf("c%d", i+1), true, 10))
	}

	// A different gateway means a different baseline: the same latency is
	// normal there and must not be called degraded.
	e.Handle(event.New(base.Add(40*time.Second), "eth0", event.LayerGateway, event.KindGatewayState,
		map[string]any{"ip": "192.168.2.1", "mac": "11:22:33:44:55:66", "neigh": "reachable", "resolved": true}))

	step := e.Handle(probe(base.Add(41*time.Second), event.LayerInternet, event.RoleInternet,
		"1.1.1.1:443", "n1", true, 10))
	for _, inc := range step.Incidents {
		if inc.Kind == store.KindDegradation {
			t.Fatalf("a degradation incident opened on a network with no baseline yet")
		}
	}
	if _, _, _, samples, ok := e.BaselineStats("mac:11:22:33:44:55:66", event.LayerInternet, event.RoleInternet); ok && samples > 1 {
		t.Errorf("the new network shares the old baseline (%d samples)", samples)
	}
}

func TestDegradationDoesNotOpenWhileTheLinkIsDown(t *testing.T) {
	e := New(Config{})
	healthyContext(e, base)
	for i := 0; i < 30; i++ {
		e.Handle(probe(base.Add(time.Duration(i+1)*time.Second), event.LayerInternet,
			event.RoleInternet, "1.1.1.1:443", fmt.Sprintf("c%d", i+1), true, 10))
	}
	e.Handle(linkState(base.Add(40*time.Second), false, false))

	for i := 0; i < 8; i++ {
		at := base.Add(time.Duration(41+i) * time.Second)
		step := e.Handle(probe(at, event.LayerInternet, event.RoleInternet, "1.1.1.1:443",
			fmt.Sprintf("d%d", i+1), false, 0))
		for _, inc := range step.Incidents {
			if inc.Kind == store.KindDegradation {
				t.Fatalf("a degradation incident opened while the link was down")
			}
		}
	}
}

func TestVerdictEvidenceStopsAtItsPublishSequence(t *testing.T) {
	e := New(Config{})
	seq := uint64(0)
	feed := func(ev event.Event) Step {
		seq++
		ev.Seq = seq
		return e.Handle(ev)
	}
	feed(linkState(base, true, true))
	feed(addrState(base, "192.168.1.42/24"))
	feed(gwState(base, true))

	var opened store.Incident
	var at time.Time
	for i := 0; i < 4; i++ {
		at = base.Add(time.Duration(5+i*5) * time.Second)
		step := feed(probe(at, event.LayerInternet, event.RoleInternet,
			"1.1.1.1:443", fmt.Sprintf("c%d", i+1), false, 0))
		if inc, ok := incidentFor(step, event.LayerInternet); ok {
			opened = inc
		}
	}
	if opened.EvidenceSeq == 0 {
		t.Fatalf("opened incident has no EvidenceSeq: %+v", opened)
	}
	if opened.EvidenceSeq != seq {
		t.Fatalf("EvidenceSeq = %d, want the trigger's publish seq %d", opened.EvidenceSeq, seq)
	}
	triggerSeq := opened.EvidenceSeq

	// A gateway probe that finishes in the same millisecond but is published
	// later must not appear in the stored verdict's evidence.
	gwAtSame := event.New(at, "eth0", event.LayerGateway, event.KindProbeOK, map[string]any{
		"layer": "gateway", "role": event.RoleGateway, "proto": "icmp", "target": "192.168.1.1",
		"ok": true, "latency_ms": 4.0,
		"at_marker": "published after the verdict",
	})
	feed(gwAtSame)
	if got := e.evidence(opened); len(got) != 0 && got[len(got)-1].At.Equal(at) && got[len(got)-1].Layer == event.LayerGateway {
		t.Fatalf("later publish leaked into the earlier verdict's evidence: %+v", got)
	}
	for _, ev := range e.evidence(opened) {
		if ev.Seq > triggerSeq {
			t.Fatalf("evidence includes seq %d after cutoff %d", ev.Seq, triggerSeq)
		}
	}

	// When a later failure updates the same incident, its new verdict includes
	// the same-millisecond gateway probe because it is now before the cutoff.
	step := feed(probe(at, event.LayerInternet, event.RoleInternet,
		"1.1.1.1:443", "c4", false, 0))
	updated, ok := incidentFor(step, event.LayerInternet)
	if !ok {
		t.Fatalf("no incident update after another failure")
	}
	if updated.EvidenceSeq != seq {
		t.Fatalf("updated EvidenceSeq = %d, want %d", updated.EvidenceSeq, seq)
	}
	seenGateway := false
	for _, ev := range e.evidence(updated) {
		if ev.Layer == event.LayerGateway && ev.At.Equal(at) {
			seenGateway = true
		}
	}
	if !seenGateway {
		t.Errorf("updated verdict evidence does not include the same-millisecond gateway probe")
	}
}

func TestVerdictCanBeRecomputedFromTheSameEvents(t *testing.T) {
	e := New(Config{})
	healthyContext(e, base)
	steps := failInternet(e, base.Add(5*time.Second), 4, 5*time.Second)
	inc, ok := incidentFor(steps[3], event.LayerInternet)
	if !ok {
		t.Fatalf("no internet incident after three failing rounds")
	}

	live := verdictOf(t, inc)
	replayed := VerdictFor(inc, e.evidence(inc))
	if live.BrokenLayer != replayed.BrokenLayer || live.Status != replayed.Status ||
		live.Confidence != replayed.Confidence || live.Verdict != replayed.Verdict {
		t.Fatalf("replayed verdict differs:\n live: %+v\n replay: %+v", live, replayed)
	}
	if len(live.Evidence) == 0 {
		t.Errorf("the verdict has no evidence")
	}
	for _, ev := range live.Evidence {
		if ev.Ref == "" {
			t.Errorf("evidence %+v has no ref", ev)
		}
	}
}

func TestDNSIncidentNamesTheConfiguredResolver(t *testing.T) {
	e := New(Config{})
	healthyContext(e, base)

	// The configured resolver fails while the public one answers.
	var opened store.Incident
	found := false
	for i := 0; i < 6 && !found; i++ {
		at := base.Add(time.Duration(5+i*5) * time.Second)
		cycle := fmt.Sprintf("d%d", i+1)
		e.Handle(dnsProbe(at, event.RoleDNSPublic, "1.1.1.1:53", cycle, true, 12))
		step := e.Handle(dnsProbe(at.Add(time.Second), event.RoleDNSConfigured, "192.168.1.1:53", cycle, false, 0))
		if inc, ok := incidentFor(step, event.LayerDNS); ok {
			opened = inc
			found = true
		}
	}
	if !found {
		t.Fatalf("no DNS incident after the configured resolver kept failing")
	}
	v := verdictOf(t, opened)
	if v.BrokenLayer != event.LayerDNS.String() {
		t.Errorf("broken_layer = %q, want %q", v.BrokenLayer, event.LayerDNS.String())
	}
	if v.Confidence != diagnose.High {
		t.Errorf("confidence = %q, want %q", v.Confidence, diagnose.High)
	}
}
