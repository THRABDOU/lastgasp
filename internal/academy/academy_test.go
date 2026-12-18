package academy

import (
	"strings"
	"testing"
	"time"

	"github.com/lanpus/lastgasp/internal/diagnose"
	"github.com/lanpus/lastgasp/internal/event"
)

func TestAllScenariosStableAndUnique(t *testing.T) {
	all := All()
	if len(all) != 5 {
		t.Fatalf("All() returned %d scenarios, want 5", len(all))
	}
	wantOrder := []string{"rogue-dhcp", "flapping-link", "upstream-blackhole", "dead-resolver", "dns-hijack"}
	seen := map[string]bool{}
	for i, s := range all {
		if s.ID != wantOrder[i] {
			t.Errorf("scenario %d id = %q, want %q", i, s.ID, wantOrder[i])
		}
		if seen[s.ID] {
			t.Errorf("duplicate scenario id %q", s.ID)
		}
		seen[s.ID] = true
		if s.Title == "" || s.Story == "" || s.Explanation == "" || s.NextStep == "" || s.Question == "" {
			t.Errorf("%s: missing text in %+v", s.ID, s)
		}
		if len(s.Choices) < 3 || len(s.Choices) > 4 {
			t.Errorf("%s: %d choices, want 3 or 4", s.ID, len(s.Choices))
		}
		if s.Answer < 0 || s.Answer >= len(s.Choices) {
			t.Fatalf("%s: Answer %d out of range for %d choices", s.ID, s.Answer, len(s.Choices))
		}
		correct := 0
		texts := map[string]bool{}
		for j, c := range s.Choices {
			if c.Text == "" {
				t.Errorf("%s: empty choice %d", s.ID, j)
			}
			if texts[c.Text] {
				t.Errorf("%s: duplicate choice %q", s.ID, c.Text)
			}
			texts[c.Text] = true
			if s.Check(j) {
				correct++
				if j != s.Answer {
					t.Errorf("%s: Check(%d) true but Answer is %d", s.ID, j, s.Answer)
				}
			}
		}
		if correct != 1 {
			t.Errorf("%s: exactly one choice must be correct, got %d", s.ID, correct)
		}
		if s.Check(-1) || s.Check(len(s.Choices)) {
			t.Errorf("%s: out-of-range answers must not be correct", s.ID)
		}
		if len(s.Events) < 3 {
			t.Errorf("%s: only %d events; a scenario should tell a story with evidence", s.ID, len(s.Events))
		}
	}
}

func TestByID(t *testing.T) {
	for _, id := range []string{"rogue-dhcp", "flapping-link", "upstream-blackhole", "dead-resolver", "dns-hijack"} {
		s, ok := ByID(id)
		if !ok {
			t.Errorf("ByID(%q) not found", id)
			continue
		}
		if s.ID != id {
			t.Errorf("ByID(%q) returned %q", id, s.ID)
		}
	}
	if _, ok := ByID("no-such-scenario"); ok {
		t.Error("ByID(no-such-scenario) found something")
	}
	if _, ok := ByID(""); ok {
		t.Error("ByID(\"\") found something")
	}
}

func TestAllReturnsDeepCopies(t *testing.T) {
	a := All()
	a[0].Title = "mutated"
	a[0].Choices[0].Text = "mutated"
	a[0].Events[0].Kind = "mutated"
	a[0].Events[0].Data["carrier"] = false
	// flapping-link has a non-empty usable address slice to mutate.
	if u, ok := a[1].Events[1].Data["usable"].([]string); ok {
		u[0] = "mutated"
	} else {
		t.Fatal("expected a usable []string in flapping-link")
	}
	b := All()
	if b[0].Title == "mutated" || b[0].Choices[0].Text == "mutated" || b[0].Events[0].Kind == "mutated" || b[0].Events[0].Data["carrier"] == false {
		t.Fatal("All() shares state between calls")
	}
	if u, ok := b[1].Events[1].Data["usable"].([]string); !ok || u[0] == "mutated" {
		t.Fatal("Event.Data slices are shared between All() calls")
	}
}

func TestScenarioVerdicts(t *testing.T) {
	cases := []struct {
		id           string
		brokenLayer  string
		status       string
		confidence   diagnose.Confidence // "" means don't care beyond non-empty
		verdictHas   []string
		ruledOut     []string
		evidenceSeen []string // kinds that must appear in evidence
	}{
		{
			id: "rogue-dhcp", brokenLayer: "address", status: diagnose.StatusBroken, confidence: diagnose.High,
			verdictHas:   []string{"DHCP NAK", "refused the lease", "lease problem"},
			ruledOut:     []string{"link"},
			evidenceSeen: []string{"dhcp.nak", "link.state"},
		},
		{
			id: "flapping-link", brokenLayer: "link", status: diagnose.StatusBroken, confidence: diagnose.High,
			verdictHas:   []string{"no carrier", "eth0"},
			ruledOut:     nil,
			evidenceSeen: []string{"link.state", "probe.fail", "probe.ok"},
		},
		{
			id: "upstream-blackhole", brokenLayer: "internet", status: diagnose.StatusBroken, confidence: diagnose.High,
			verdictHas:   []string{"beyond the router", "upstream"},
			ruledOut:     []string{"link", "address", "gateway"},
			evidenceSeen: []string{"gateway.state", "probe.fail"},
		},
		{
			id: "dead-resolver", brokenLayer: "dns", status: diagnose.StatusBroken, confidence: diagnose.High,
			verdictHas:   []string{"configured DNS resolver", "public DNS works"},
			ruledOut:     []string{"link", "address", "gateway", "internet"},
			evidenceSeen: []string{"probe.fail", "probe.ok"},
		},
		{
			id: "dns-hijack", brokenLayer: "dns", status: diagnose.StatusBroken, confidence: diagnose.High,
			verdictHas:   []string{"configured DNS resolver", "public DNS works"},
			ruledOut:     []string{"link", "address", "gateway", "internet"},
			evidenceSeen: []string{"probe.fail", "probe.ok"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			s, ok := ByID(tc.id)
			if !ok {
				t.Fatalf("scenario %q not found", tc.id)
			}
			v := s.Verdict()
			if v.BrokenLayer != tc.brokenLayer {
				t.Errorf("broken_layer = %q, want %q (verdict: %s)", v.BrokenLayer, tc.brokenLayer, v.Verdict)
			}
			if v.Status != tc.status {
				t.Errorf("status = %q, want %q", v.Status, tc.status)
			}
			if tc.confidence != "" && v.Confidence != tc.confidence {
				t.Errorf("confidence = %q, want %q", v.Confidence, tc.confidence)
			}
			if s.Layer != tc.brokenLayer {
				t.Errorf("Scenario.Layer = %q, verdict broken_layer = %q", s.Layer, tc.brokenLayer)
			}
			for _, want := range tc.verdictHas {
				if !strings.Contains(v.Verdict, want) {
					t.Errorf("verdict %q does not contain %q", v.Verdict, want)
				}
			}
			if v.NextStep == "" {
				t.Error("verdict next_step is empty")
			}
			gotRuled := map[string]bool{}
			for _, l := range v.RuledOut {
				gotRuled[l] = true
			}
			for _, want := range tc.ruledOut {
				if !gotRuled[want] {
					t.Errorf("ruled_out %v does not contain %q", v.RuledOut, want)
				}
			}
			if len(v.RuledOut) != len(tc.ruledOut) {
				t.Errorf("ruled_out = %v, want exactly %v", v.RuledOut, tc.ruledOut)
			}
			if v.BrokenLayer != "none" && gotRuled[v.BrokenLayer] {
				t.Errorf("broken layer %q is also in ruled_out %v", v.BrokenLayer, v.RuledOut)
			}
			// Every event shows up as evidence with a ref, time and detail.
			if len(v.Evidence) != len(s.Events) {
				t.Errorf("evidence has %d items, want one per event (%d)", len(v.Evidence), len(s.Events))
			}
			kinds := map[string]bool{}
			refs := map[string]bool{}
			for _, ev := range v.Evidence {
				if ev.Ref == "" {
					t.Errorf("evidence item has no ref: %+v", ev)
				}
				// Refs are timestamp-based; several probes in the same
				// second legitimately share samples:<ms>.
				refs[ev.Ref] = true
				if ev.At.IsZero() || ev.Detail == "" || ev.Layer == "" {
					t.Errorf("incomplete evidence item: %+v", ev)
				}
				// Probe refs point into samples, state changes into events.
				if strings.HasPrefix(ev.Kind, "probe.") && !strings.HasPrefix(ev.Ref, "samples:") {
					t.Errorf("probe evidence ref = %q, want samples:<ms>", ev.Ref)
				}
				if !strings.HasPrefix(ev.Kind, "probe.") && !strings.HasPrefix(ev.Ref, "events:") {
					t.Errorf("state evidence ref = %q, want events:<ms>:<kind>", ev.Ref)
				}
				kinds[ev.Kind] = true
			}
			for _, k := range tc.evidenceSeen {
				if !kinds[k] {
					t.Errorf("evidence is missing a %q item", k)
				}
			}
			if v.DurationS <= 0 {
				t.Errorf("duration_s = %v, want > 0", v.DurationS)
			}
			// Determinism: evaluating again yields the same verdict text and evidence.
			v2 := s.Verdict()
			if v2.Verdict != v.Verdict || len(v2.Evidence) != len(v.Evidence) || v2.BrokenLayer != v.BrokenLayer {
				t.Error("Verdict() is not deterministic")
			}
		})
	}
}

func TestScenarioTimesArePinned(t *testing.T) {
	want := time.Date(2026, 12, 1, 3, 12, 0, 0, time.UTC)
	for _, s := range All() {
		prev := time.Time{}
		for i, e := range s.Events {
			if e.At.Location() != time.UTC {
				t.Errorf("%s event %d is not in UTC: %v", s.ID, i, e.At)
			}
			if e.At.Before(want) || !e.At.Before(want.Add(5*time.Minute)) {
				t.Errorf("%s event %d at %v is outside the pinned 03:12 window", s.ID, i, e.At)
			}
			if e.At.Before(prev) {
				t.Errorf("%s event %d goes back in time: %v after %v", s.ID, i, e.At, prev)
			}
			prev = e.At
			if e.Kind == "" || e.Layer.String() == "" {
				t.Errorf("%s event %d is missing kind or layer", s.ID, i)
			}
		}
		v := s.Verdict()
		if !v.StartedAt.Equal(s.Events[0].At) {
			t.Errorf("%s verdict started_at = %v, first event %v", s.ID, v.StartedAt, s.Events[0].At)
		}
		if !v.EndedAt.Equal(s.Events[len(s.Events)-1].At) {
			t.Errorf("%s verdict ended_at = %v, last event %v", s.ID, v.EndedAt, s.Events[len(s.Events)-1].At)
		}
	}
}

func TestDNSHijackIsDistinctFromDeadResolver(t *testing.T) {
	dead, _ := ByID("dead-resolver")
	hijack, _ := ByID("dns-hijack")
	// Both land on the dns layer through the real rules, but the hijack
	// timeline carries forged-answer classes (servfail / nxdomain), not timeouts.
	vh := hijack.Verdict()
	if vh.BrokenLayer != "dns" {
		t.Fatalf("dns-hijack broken_layer = %q, want dns", vh.BrokenLayer)
	}
	foundForged := false
	for _, e := range hijack.Events {
		if e.Layer == event.LayerDNS && e.Kind == "probe.fail" {
			switch e.Str("class") {
			case "servfail", "nxdomain":
				foundForged = true
			}
		}
	}
	if !foundForged {
		t.Error("dns-hijack has no forged-answer DNS failure event")
	}
	for _, e := range dead.Events {
		if e.Layer == event.LayerDNS && e.Kind == "probe.fail" && e.Str("class") != "timeout" && e.Str("class") != "refused" && e.Str("class") != "no_response" {
			t.Errorf("dead-resolver should fail with a silent/reset class, got %q", e.Str("class"))
		}
	}
	if dead.Verdict().Verdict == hijack.Verdict().Verdict && dead.Story == hijack.Story {
		t.Error("dead-resolver and dns-hijack should not be the same lesson")
	}
}
