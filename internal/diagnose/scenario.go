package diagnose

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/lanpus/lastgasp/internal/event"
)

// ScenarioFormat is the version tag every fixture must carry. Bump it only
// with a migration plan: fixtures recorded today must stay replayable.
const ScenarioFormat = "lastgasp.scenario.v1"

// Scenario is a recorded fault: the events that were observed and what the
// verdict must be. One fixture per lab fault; every real wrong verdict becomes
// one more fixture.
type Scenario struct {
	Format      string         `json:"format"`
	ID          string         `json:"id"`
	Title       string         `json:"title"`
	Description string         `json:"description,omitempty"`
	Clock       *ScenarioClock `json:"clock,omitempty"`
	Events      []event.Event  `json:"events"`
	Expect      Expect         `json:"expect"`
}

// ScenarioClock pins the replay clock; useful for fixtures whose verdict text
// embeds a time (for example "around 03:12 UTC").
type ScenarioClock struct {
	Start string `json:"start"`
}

// Expect is the assertion half of a fixture.
type Expect struct {
	BrokenLayer      string   `json:"broken_layer"`
	Status           string   `json:"status"`
	Confidence       string   `json:"confidence,omitempty"`
	VerdictContains  []string `json:"verdict_contains,omitempty"`
	NextStepContains []string `json:"next_step_contains,omitempty"`
	RuledOut         []string `json:"ruled_out,omitempty"`
	CoverageGap      *bool    `json:"coverage_gap,omitempty"`
}

// LoadScenario reads and validates one fixture file.
func LoadScenario(path string) (Scenario, error) {
	var sc Scenario
	b, err := os.ReadFile(path)
	if err != nil {
		return sc, err
	}
	if err := json.Unmarshal(b, &sc); err != nil {
		return sc, fmt.Errorf("%s: %w", path, err)
	}
	if sc.Format != ScenarioFormat {
		return sc, fmt.Errorf("%s: unsupported format %q (want %q)", path, sc.Format, ScenarioFormat)
	}
	if sc.ID == "" {
		return sc, fmt.Errorf("%s: missing id", path)
	}
	if len(sc.Events) == 0 {
		return sc, fmt.Errorf("%s: scenario has no events", path)
	}
	return sc, nil
}

// Run evaluates the fixture and returns the verdict plus every expectation
// that did not hold. An empty problem list means the fixture passed.
func (sc Scenario) Run() (Verdict, []string) {
	v := Evaluate(sc.Events)
	return v, sc.Expect.Check(v)
}

// Check compares a verdict against the expectations.
func (e Expect) Check(v Verdict) []string {
	var problems []string
	if v.BrokenLayer != e.BrokenLayer {
		problems = append(problems, fmt.Sprintf("broken_layer = %q, want %q", v.BrokenLayer, e.BrokenLayer))
	}
	if e.Status != "" && v.Status != e.Status {
		problems = append(problems, fmt.Sprintf("status = %q, want %q", v.Status, e.Status))
	}
	if e.Confidence != "" && string(v.Confidence) != e.Confidence {
		problems = append(problems, fmt.Sprintf("confidence = %q, want %q", v.Confidence, e.Confidence))
	}
	for _, sub := range e.VerdictContains {
		if !strings.Contains(v.Verdict, sub) {
			problems = append(problems, fmt.Sprintf("verdict %q does not contain %q", v.Verdict, sub))
		}
	}
	for _, sub := range e.NextStepContains {
		if !strings.Contains(v.NextStep, sub) {
			problems = append(problems, fmt.Sprintf("next_step %q does not contain %q", v.NextStep, sub))
		}
	}
	if len(e.RuledOut) > 0 || len(v.RuledOut) > 0 {
		if !slices.Equal(v.RuledOut, e.RuledOut) {
			problems = append(problems, fmt.Sprintf("ruled_out = %v, want %v", v.RuledOut, e.RuledOut))
		}
	}
	if e.CoverageGap != nil && v.CoverageGap != *e.CoverageGap {
		problems = append(problems, fmt.Sprintf("coverage_gap = %v, want %v", v.CoverageGap, *e.CoverageGap))
	}
	return problems
}
