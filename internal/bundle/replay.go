package bundle

import (
	"sort"
	"time"

	"github.com/lanpus/lastgasp/internal/capture"
	"github.com/lanpus/lastgasp/internal/event"
)

// Layer states in the replay.
const (
	StateUp       = "up"
	StateDown     = "down"
	StateDegraded = "degraded"
	StateUnknown  = "unknown"
)

// LayerState is what one layer looked like at one moment.
type LayerState struct {
	Layer  string    `json:"layer"`
	State  string    `json:"state"`
	Detail string    `json:"detail,omitempty"`
	At     time.Time `json:"at"`
}

// Step is one line of the replay timeline.
type Step struct {
	At     time.Time `json:"at"`
	Layer  string    `json:"layer"`
	Kind   string    `json:"kind"`
	Detail string    `json:"detail"`
	State  string    `json:"state,omitempty"`
}

// Replay is the timeline of a bundle: the events, the packets, and the layer
// states that can be read at any point in time.
//
// It is pure: it never opens a socket and never touches the database, so a
// bundle can be replayed by a user with no privileges at all.
type Replay struct {
	Events  []event.Event
	Packets []capture.Packet
	From    time.Time
	To      time.Time
}

// NewReplay builds the replay of a bundle.
func NewReplay(b *Bundle) *Replay {
	r := &Replay{}
	if b == nil {
		return r
	}
	r.Events = append(r.Events, b.Events...)
	r.Packets = append(r.Packets, b.Packets...)
	sort.SliceStable(r.Events, func(i, j int) bool { return event.Less(r.Events[i], r.Events[j]) })
	sort.SliceStable(r.Packets, func(i, j int) bool { return r.Packets[i].At.Before(r.Packets[j].At) })
	for _, ev := range r.Events {
		if r.From.IsZero() || ev.At.Before(r.From) {
			r.From = ev.At
		}
		if ev.At.After(r.To) {
			r.To = ev.At
		}
	}
	for _, p := range r.Packets {
		if r.From.IsZero() || p.At.Before(r.From) {
			r.From = p.At
		}
		if p.At.After(r.To) {
			r.To = p.At
		}
	}
	return r
}

// Steps returns the timeline as displayable steps.
func (r *Replay) Steps() []Step {
	out := make([]Step, 0, len(r.Events))
	for _, ev := range r.Events {
		out = append(out, Step{
			At:     ev.At,
			Layer:  ev.Layer.String(),
			Kind:   ev.Kind,
			Detail: eventDetail(ev),
			State:  stateOf(ev),
		})
	}
	return out
}

// stateOf judges one event: did the layer look healthy after it?
func stateOf(ev event.Event) string {
	switch ev.Kind {
	case event.KindProbeOK:
		return StateUp
	case event.KindProbeFail:
		return StateDown
	case event.KindLinkState:
		if ev.Bool("up") && ev.Bool("carrier") {
			return StateUp
		}
		return StateDown
	case event.KindAddressState:
		if usable, ok := ev.Data["usable"].([]any); ok && len(usable) == 0 {
			return StateDown
		}
		if usable, ok := ev.Data["usable"].([]string); ok && len(usable) == 0 {
			return StateDown
		}
		return StateUp
	case event.KindGatewayState:
		if ev.Str("ip") == "" {
			return StateDown
		}
		return StateUp
	case event.KindWifiChange:
		if ev.Str("ssid") == "" {
			return StateDown
		}
		return StateUp
	case event.KindSuspend, event.KindResume, event.KindClockStep, event.KindCoverageGap:
		return StateUnknown
	default:
		return ""
	}
}

// StatesAt returns the state of every layer at one moment. It is the scrubber
// of the replay: move the time and the ladder follows.
func (r *Replay) StatesAt(at time.Time) []LayerState {
	order := []string{
		event.LayerLink.String(),
		event.LayerAddress.String(),
		event.LayerGateway.String(),
		event.LayerInternet.String(),
		event.LayerDNS.String(),
		event.LayerApp.String(),
	}
	latest := map[string]event.Event{}
	for _, ev := range r.Events {
		if ev.At.After(at) {
			continue
		}
		layer := ev.Layer.String()
		if _, ok := latest[layer]; !ok || ev.At.After(latest[layer].At) {
			latest[layer] = ev
		}
	}
	out := make([]LayerState, 0, len(order))
	for _, layer := range order {
		ev, ok := latest[layer]
		if !ok {
			out = append(out, LayerState{Layer: layer, State: StateUnknown, Detail: "nothing recorded before this moment"})
			continue
		}
		state := stateOf(ev)
		if state == "" {
			state = StateUnknown
		}
		out = append(out, LayerState{
			Layer:  layer,
			State:  state,
			Detail: eventDetail(ev),
			At:     ev.At,
		})
	}
	return out
}

// PacketsAround returns the packets within a window around a moment.
func (r *Replay) PacketsAround(at time.Time, window time.Duration) []capture.Packet {
	if window <= 0 {
		window = 30 * time.Second
	}
	from := at.Add(-window)
	to := at.Add(window)
	var out []capture.Packet
	for _, p := range r.Packets {
		if p.At.Before(from) || p.At.After(to) {
			continue
		}
		out = append(out, p)
	}
	return out
}
