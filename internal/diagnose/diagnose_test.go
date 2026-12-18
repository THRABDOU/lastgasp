package diagnose

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lanpus/lastgasp/internal/event"
)

func scenarioFiles(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("testdata", "scenarios", "*.json"))
	if err != nil {
		t.Fatalf("glob scenarios: %v", err)
	}
	if len(files) < 10 {
		t.Fatalf("expected at least 10 golden scenarios, found %d", len(files))
	}
	return files
}

// TestGoldenScenarios is the contract of Phase 1: every recorded fault keeps
// producing the verdict it was recorded for. A wrong verdict in the field
// becomes one more file in testdata/scenarios.
func TestGoldenScenarios(t *testing.T) {
	seen := map[string]string{}
	for _, path := range scenarioFiles(t) {
		path := path
		name := filepath.Base(path)
		t.Run(name, func(t *testing.T) {
			sc, err := LoadScenario(path)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if prev, dup := seen[sc.ID]; dup {
				t.Fatalf("duplicate scenario id %q (also in %s)", sc.ID, prev)
			}
			seen[sc.ID] = name

			verdict, problems := sc.Run()
			for _, p := range problems {
				t.Errorf("%s", p)
			}
			if verdict.Verdict == "" {
				t.Error("verdict sentence is empty")
			}
			if verdict.NextStep == "" {
				t.Error("next_step is empty")
			}
			if len(verdict.Evidence) != len(sc.Events) {
				t.Errorf("evidence count = %d, want %d (one per event)", len(verdict.Evidence), len(sc.Events))
			}
		})
	}
}

// TestScenariosSurviveStorageJSON checks replay parity across the boundary the
// database will introduce later: verdicts computed from events that went
// through JSON must equal verdicts computed from the original events.
func TestScenariosSurviveStorageJSON(t *testing.T) {
	for _, path := range scenarioFiles(t) {
		sc, err := LoadScenario(path)
		if err != nil {
			t.Fatalf("load %s: %v", path, err)
		}
		live := Evaluate(sc.Events)

		blob, err := json.Marshal(sc.Events)
		if err != nil {
			t.Fatalf("marshal %s: %v", path, err)
		}
		var stored []event.Event
		if err := json.Unmarshal(blob, &stored); err != nil {
			t.Fatalf("unmarshal %s: %v", path, err)
		}
		replayed := Evaluate(stored)

		a, _ := json.Marshal(live)
		b, _ := json.Marshal(replayed)
		if string(a) != string(b) {
			t.Errorf("%s: verdict differs after JSON round trip\n live: %s\n replay: %s", path, a, b)
		}
	}
}

// TestEvaluateIsPureAndDeterministic guards the "no clock, no I/O" rule.
func TestEvaluateIsPureAndDeterministic(t *testing.T) {
	at := time.Date(2026, 12, 16, 3, 12, 7, 0, time.UTC)
	events := []event.Event{
		event.New(at, "eth0", event.LayerLink, event.KindLinkState, map[string]any{"up": true, "carrier": true}),
		event.New(at, "eth0", event.LayerAddress, event.KindAddressState, map[string]any{"usable": []string{"192.168.1.42/24"}, "link_local": []string{}}),
		event.New(at, "eth0", event.LayerGateway, event.KindGatewayState, map[string]any{"ip": "192.168.1.1", "mac": "aa:bb:cc:dd:ee:ff", "neigh": "reachable", "resolved": true}),
		event.New(at, "eth0", event.LayerGateway, event.KindProbeOK, map[string]any{"role": "gateway", "proto": "icmp", "target": "192.168.1.1", "ok": true, "latency_ms": 1.2}),
		event.New(at, "eth0", event.LayerInternet, event.KindProbeFail, map[string]any{"role": "internet", "proto": "tcp", "target": "1.1.1.1:443", "ok": false, "class": "timeout"}),
		event.New(at, "eth0", event.LayerInternet, event.KindProbeFail, map[string]any{"role": "internet", "proto": "tcp", "target": "8.8.8.8:443", "ok": false, "class": "timeout"}),
	}
	first := Evaluate(events)
	for i := 0; i < 20; i++ {
		again := Evaluate(events)
		a, _ := json.Marshal(first)
		b, _ := json.Marshal(again)
		if string(a) != string(b) {
			t.Fatalf("run %d differed:\n%s\n%s", i, a, b)
		}
	}
	if first.Status != StatusBroken || first.BrokenLayer != "internet" || first.Confidence != High {
		t.Fatalf("unexpected verdict: %+v", first)
	}
}

// Without a gateway liveness signal the upstream verdict drops to medium
// confidence: the host knows the router resolved ARP, but has not seen it answer.
func TestUpstreamWithoutGatewayPingIsMediumConfidence(t *testing.T) {
	at := time.Date(2026, 12, 16, 3, 12, 7, 0, time.UTC)
	events := []event.Event{
		event.New(at, "eth0", event.LayerLink, event.KindLinkState, map[string]any{"up": true, "carrier": true}),
		event.New(at, "eth0", event.LayerAddress, event.KindAddressState, map[string]any{"usable": []string{"192.168.1.42/24"}}),
		event.New(at, "eth0", event.LayerGateway, event.KindGatewayState, map[string]any{"ip": "192.168.1.1", "mac": "aa:bb:cc:dd:ee:ff", "neigh": "stale", "resolved": true}),
		event.New(at, "eth0", event.LayerInternet, event.KindProbeFail, map[string]any{"role": "internet", "proto": "tcp", "target": "1.1.1.1:443", "ok": false, "class": "timeout"}),
		event.New(at, "eth0", event.LayerInternet, event.KindProbeFail, map[string]any{"role": "internet", "proto": "tcp", "target": "8.8.8.8:443", "ok": false, "class": "timeout"}),
	}
	v := Evaluate(events)
	if v.BrokenLayer != "internet" {
		t.Fatalf("broken_layer = %q, want internet", v.BrokenLayer)
	}
	if v.Confidence != Medium {
		t.Fatalf("confidence = %q, want medium when the gateway never answered a ping", v.Confidence)
	}
}

func TestExitCodes(t *testing.T) {
	cases := []struct {
		status string
		want   int
	}{
		{StatusHealthy, 0},
		{StatusDegraded, 1},
		{StatusUnknown, 1},
		{StatusBroken, 2},
	}
	for _, c := range cases {
		if got := (Verdict{Status: c.status}).ExitCode(); got != c.want {
			t.Errorf("ExitCode(%s) = %d, want %d", c.status, got, c.want)
		}
	}
}

// The ladder picture and the verdict must never disagree.
func TestLadderAgreesWithVerdict(t *testing.T) {
	for _, path := range scenarioFiles(t) {
		sc, err := LoadScenario(path)
		if err != nil {
			t.Fatalf("load %s: %v", path, err)
		}
		v := Evaluate(sc.Events)
		rows := Ladder(sc.Events)
		if len(rows) != len(event.AllLayers()) {
			t.Fatalf("%s: ladder has %d rows, want %d", path, len(rows), len(event.AllLayers()))
		}
		byLayer := map[string]Row{}
		for _, r := range rows {
			byLayer[r.Layer] = r
			if r.Summary == "" {
				t.Errorf("%s: ladder row %s has no summary", path, r.Layer)
			}
		}
		switch v.Status {
		case StatusBroken:
			if got := byLayer[v.BrokenLayer].Status; got != RowBroken {
				t.Errorf("%s: verdict says %s is broken but ladder row is %q", path, v.BrokenLayer, got)
			}
		case StatusHealthy:
			for layer, r := range byLayer {
				if r.Status != RowOK && r.Status != RowSkipped {
					t.Errorf("%s: healthy verdict but ladder row %s is %q", path, layer, r.Status)
				}
			}
		case StatusDegraded:
			if v.BrokenLayer != BrokenNone {
				t.Errorf("%s: degraded verdict should not name a broken layer, got %q", path, v.BrokenLayer)
			}
		}
	}
}

func TestLadderSkipsAppInP1(t *testing.T) {
	sc, err := LoadScenario(filepath.Join("testdata", "scenarios", "healthy.json"))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	for _, r := range Ladder(sc.Events) {
		if r.Layer == "app" && r.Status != RowSkipped {
			t.Errorf("app row status = %q, want skipped", r.Status)
		}
	}
}

// TestRestartGapBeforeIncidentDoesNotTaintIt pins the boundary between the
// daemon's own restart marker and an incident that opens after it. The daemon
// writes a "daemon restarted" coverage gap at the moment it starts watching;
// a replay reads it back from the events table, but it ended before the
// incident started, so the incident stays broken. A gap inside the incident
// window still makes it unknown (that is how a stale incident is closed).
func TestRestartGapBeforeIncidentDoesNotTaintIt(t *testing.T) {
	base := time.Date(2026, 12, 16, 3, 12, 0, 0, time.UTC)
	events := []event.Event{
		event.New(base, "", event.LayerSystem, event.KindCoverageGap, map[string]any{"reason": "daemon restarted"}),
		event.New(base.Add(50*time.Millisecond), "eth0", event.LayerLink, event.KindLinkState, map[string]any{"up": false, "carrier": false}),
	}
	started := base.Add(50 * time.Millisecond)
	v := EvaluateIncident(events, started, base.Add(10*time.Second))
	if v.Status != StatusBroken || v.BrokenLayer != "link" || v.CoverageGap {
		t.Errorf("gap before the incident tainted it: status=%q layer=%q coverage_gap=%v (%s)", v.Status, v.BrokenLayer, v.CoverageGap, v.Verdict)
	}
	// The same gap inside the incident window still yields unknown.
	v = EvaluateIncident(events, base.Add(-time.Second), base.Add(10*time.Second))
	if v.Status != StatusUnknown || !v.CoverageGap {
		t.Errorf("gap inside the incident: status=%q coverage_gap=%v, want unknown/true", v.Status, v.CoverageGap)
	}
}

func TestLoadScenarioRejectsBadFormat(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"format":"something.else.v9","id":"x","events":[{"layer":"link","kind":"link.state"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadScenario(bad); err == nil {
		t.Fatal("expected an error for an unsupported format")
	}
}
