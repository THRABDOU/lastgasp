package event

import (
	"encoding/json"
	"time"
)

// Kind values. Kinds are stable identifiers: a stored timeline must stay
// readable after upgrades, so treat these strings as part of the format.
const (
	KindLinkState    = "link.state"
	KindAddressState = "address.state"
	KindGatewayState = "gateway.state"
	KindProbeOK      = "probe.ok"
	KindProbeFail    = "probe.fail"

	// Phase 2: change events from the netlink watcher and the monitor.
	KindLinkUp        = "link.up"
	KindLinkDown      = "link.down"
	KindAddressChange = "address.change"
	KindRouteAdded    = "route.added"
	KindRouteGone     = "route.removed"
	KindNeighChange   = "neigh.change"
	KindWifiChange    = "wifi.change"

	// Lifecycle and coverage. These make "we were not watching" provable.
	KindSuspend       = "system.suspend"
	KindResume        = "system.resume"
	KindClockStep     = "clock.step"
	KindCoverageStart = "coverage.start"
	KindCoverageStop  = "coverage.stop"
	KindCoverageGap   = "coverage.gap"

	// Reserved for later phases; listed here so the vocabulary stays in one place.
	KindDHCPLease   = "dhcp.lease"
	KindDHCPNAK     = "dhcp.nak"
	KindStateChange = "state.change"
)

// Role values for probe events. A role answers "what does this probe test?".
const (
	RoleGateway       = "gateway"
	RoleInternet      = "internet"
	RoleDNSConfigured = "dns-configured"
	RoleDNSPublic     = "dns-public"
	RoleApp           = "app"
)

// IsProbe reports whether e is a probe result. Probes become samples; every
// other event is a state change and is stored in the timeline.
func (e Event) IsProbe() bool {
	return e.Kind == KindProbeOK || e.Kind == KindProbeFail
}

// Event is the only thing that flows through the system. Data is intentionally
// loose: it is a map so new signals do not require a schema migration, and so a
// stored timeline can be replayed by an older binary that ignores unknown keys.
type Event struct {
	At    time.Time `json:"at"`
	Iface string    `json:"iface,omitempty"`
	Layer Layer     `json:"layer"`
	Kind  string    `json:"kind"`
	// Cycle groups the probe results of one scheduled round. One round is one
	// observation of a layer, so the detector can count "three failed rounds
	// out of five" instead of "three failed packets". It is correlation only:
	// it is never evidence, so it is not stored and never reaches a verdict.
	Cycle string         `json:"cycle,omitempty"`
	Data  map[string]any `json:"data,omitempty"`
	// Seq is the daemon's global publish order. Millisecond timestamps tie
	// routinely (two probes finishing in the same millisecond), so an
	// incident's verdict records the last Seq it was judged with and replay
	// stops at the same row even when later rows share its timestamp. It is
	// transport ordering only and never appears in stored JSON or bundles.
	Seq uint64 `json:"-"`
}

// New builds an event with a small amount of ceremony.
func New(at time.Time, iface string, layer Layer, kind string, data map[string]any) Event {
	return Event{At: at, Iface: iface, Layer: layer, Kind: kind, Data: data}
}

// Str returns a string field, or "" when absent or not a string.
func (e Event) Str(key string) string {
	v, ok := e.Data[key]
	if !ok {
		return ""
	}
	s, _ := v.(string)
	return s
}

// Bool returns a boolean field; false when absent or not a bool.
func (e Event) Bool(key string) bool {
	v, ok := e.Data[key]
	if !ok {
		return false
	}
	b, _ := v.(bool)
	return b
}

// Has reports whether a key is present at all. Used to distinguish "false"
// from "we did not measure it".
func (e Event) Has(key string) bool {
	_, ok := e.Data[key]
	return ok
}

// Float returns a numeric field. Values that went through JSON come back as
// float64; locally built events may hold int or int64.
func (e Event) Float(key string) float64 {
	v, ok := e.Data[key]
	if !ok {
		return 0
	}
	switch n := v.(type) {
	case float64:
		return n
	case float32:
		return float64(n)
	case int:
		return float64(n)
	case int64:
		return float64(n)
	case json.Number:
		f, _ := n.Float64()
		return f
	default:
		return 0
	}
}
