// Package diagnose holds the ordered rules that turn Events into a Verdict.
//
// Everything in this package is pure: no sockets, no filesystem, no database,
// no time.Now. Given the same events it always returns the same verdict, which
// is what makes live mode and replay mode identical and golden tests possible.
package diagnose

import (
	"fmt"
	"strings"
	"time"

	"github.com/lanpus/lastgasp/internal/event"
)

// Verdict statuses. Status is a small extension of the verdict contract that
// maps cleanly onto CLI exit codes.
const (
	StatusHealthy  = "healthy"
	StatusDegraded = "degraded"
	StatusBroken   = "broken"
	StatusUnknown  = "unknown"
)

// BrokenNone is used as BrokenLayer when no layer is broken.
const BrokenNone = "none"

// BrokenUnknown is used when the evidence is not good enough to name a layer.
const BrokenUnknown = "unknown"

// Confidence says how much one viewpoint can prove.
type Confidence string

const (
	High   Confidence = "high"
	Medium Confidence = "medium"
	Low    Confidence = "low"
)

// Evidence is one timestamped fact behind the verdict.
type Evidence struct {
	At     time.Time `json:"at"`
	Layer  string    `json:"layer"`
	Kind   string    `json:"kind"`
	Ref    string    `json:"ref,omitempty"`
	Detail string    `json:"detail"`
}

// Verdict is the product. Fields follow the verdict contract in the README;
// new fields may be added, existing ones must not change meaning.
type Verdict struct {
	IncidentID  string     `json:"incident_id,omitempty"`
	StartedAt   time.Time  `json:"started_at"`
	EndedAt     time.Time  `json:"ended_at"`
	DurationS   float64    `json:"duration_s"`
	Status      string     `json:"status"`       // healthy | degraded | broken | unknown
	BrokenLayer string     `json:"broken_layer"` // link | address | gateway | internet | dns | app | none | unknown
	Confidence  Confidence `json:"confidence"`
	Verdict     string     `json:"verdict"`
	Evidence    []Evidence `json:"evidence"`
	RuledOut    []string   `json:"ruled_out"`
	NextStep    string     `json:"next_step"`
	CoverageGap bool       `json:"coverage_gap"`
}

// ExitCode maps a verdict to the CLI contract:
// 0 healthy, 1 degraded or unknown, 2 broken.
func (v Verdict) ExitCode() int {
	switch v.Status {
	case StatusHealthy:
		return 0
	case StatusBroken:
		return 2
	default:
		return 1
	}
}

// RuledOutJoined is a helper for one-line renderings.
func (v Verdict) RuledOutJoined() string {
	if len(v.RuledOut) == 0 {
		return "nothing yet"
	}
	return strings.Join(v.RuledOut, ", ")
}

// finalize fills the derived fields every rule shares.
func (v *Verdict) finalize(o obs, events []event.Event) {
	if v.RuledOut == nil {
		v.RuledOut = []string{}
	}
	if !o.first.IsZero() {
		v.StartedAt = o.first
		v.EndedAt = o.last
		if d := o.last.Sub(o.first); d > 0 {
			v.DurationS = d.Seconds()
		}
	}
	v.Evidence = make([]Evidence, 0, len(events))
	for _, e := range events {
		v.Evidence = append(v.Evidence, Evidence{
			At:     e.At,
			Layer:  e.Layer.String(),
			Kind:   e.Kind,
			Detail: describeEvent(e),
		})
	}
}

func describeEvent(e event.Event) string {
	switch e.Kind {
	case event.KindLinkState:
		state := "down"
		if e.Bool("up") && e.Bool("carrier") {
			state = "up, carrier present"
		} else if e.Bool("up") {
			state = "up, no carrier"
		} else {
			state = "administratively down"
		}
		return fmt.Sprintf("%s: %s", e.Iface, state)
	case event.KindAddressState:
		usable := strSlice(e, "usable")
		ll := strSlice(e, "link_local")
		switch {
		case len(usable) > 0:
			return "usable address " + strings.Join(usable, ", ")
		case len(ll) > 0:
			return "self-assigned (link-local) " + strings.Join(ll, ", ")
		default:
			return "no usable address"
		}
	case event.KindGatewayState:
		ip := e.Str("ip")
		mac := e.Str("mac")
		neigh := e.Str("neigh")
		if e.Bool("resolved") {
			return fmt.Sprintf("%s resolved (mac %s, neighbour %s)", ip, mac, neigh)
		}
		return fmt.Sprintf("%s not resolved (mac %q, neighbour %s)", ip, mac, neigh)
	case event.KindProbeOK:
		return fmt.Sprintf("%s %s %s ok, %.1f ms", e.Str("proto"), e.Str("role"), e.Str("target"), e.Float("latency_ms"))
	case event.KindProbeFail:
		detail := fmt.Sprintf("%s %s %s failed: %s", e.Str("proto"), e.Str("role"), e.Str("target"), e.Str("class"))
		if errText := e.Str("error"); errText != "" {
			detail += " (" + errText + ")"
		}
		return detail
	default:
		return e.Kind
	}
}
