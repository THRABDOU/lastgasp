// Package event defines the single currency of LastGasp: the Event.
//
// Every component (probes, watchers, capture, detector) emits Events onto one
// bus. The detector and the diagnosis rules read nothing but Events, which is
// what lets live mode and replay mode run identical code.
package event

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Layer is one rung of the network ladder. Rules walk up the ladder and stop
// at the lowest broken layer, so the ordering is meaningful.
type Layer int

const (
	LayerLink Layer = iota
	LayerAddress
	LayerGateway
	LayerInternet
	LayerDNS
	LayerApp

	// LayerSystem is not a rung of the ladder. Lifecycle events (suspend,
	// resume, clock steps) carry it so they cannot be mistaken for a network
	// layer by the diagnosis rules.
	LayerSystem
)

var layerNames = [...]string{
	"link",
	"address",
	"gateway",
	"internet",
	"dns",
	"app",
	"system",
}

var layerDisplay = [...]string{
	"LINK",
	"ADDRESS",
	"GATEWAY",
	"INTERNET",
	"DNS",
	"APP",
	"SYSTEM",
}

// ladderLayers is the ordered set of network layers. AllLayers returns exactly
// these; LayerSystem is deliberately excluded so the ladder stays six rungs.
var ladderLayers = [...]Layer{
	LayerLink,
	LayerAddress,
	LayerGateway,
	LayerInternet,
	LayerDNS,
	LayerApp,
}

// String returns the stable, lower-case identifier used in JSON and events.
func (l Layer) String() string {
	if l < 0 || int(l) >= len(layerNames) {
		return "unknown"
	}
	return layerNames[l]
}

// Display returns the upper-case label used in the CLI ladder.
func (l Layer) Display() string {
	if l < 0 || int(l) >= len(layerDisplay) {
		return "UNKNOWN"
	}
	return layerDisplay[l]
}

// ParseLayer is the inverse of String.
func ParseLayer(s string) (Layer, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	for i, name := range layerNames {
		if name == s {
			return Layer(i), true
		}
	}
	return 0, false
}

// MarshalJSON encodes the layer as its stable string name.
func (l Layer) MarshalJSON() ([]byte, error) {
	return json.Marshal(l.String())
}

// UnmarshalJSON accepts only known layer names.
func (l *Layer) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	parsed, ok := ParseLayer(s)
	if !ok {
		return fmt.Errorf("event: unknown layer %q", s)
	}
	*l = parsed
	return nil
}

// AllLayers is the ladder order, lowest first. LayerSystem is not included.
func AllLayers() []Layer {
	out := make([]Layer, len(ladderLayers))
	copy(out, ladderLayers[:])
	return out
}
