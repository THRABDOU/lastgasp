package event

import "encoding/json"

// canonicalData renders event data with sorted keys so stored (JSON
// round-tripped) and live events compare identically.
func canonicalData(e Event) string {
	if len(e.Data) == 0 {
		return ""
	}
	b, err := json.Marshal(e.Data)
	if err != nil {
		return ""
	}
	return string(b)
}

// Less defines the one canonical order for events: time first, state events
// before probes at the same instant, then layer, kind, interface and finally
// the canonical data bytes. Detector replay and live diagnosis both use it,
// so the same set of events always produces the same last-writer ordering.
func Less(a, b Event) bool {
	if !a.At.Equal(b.At) {
		return a.At.Before(b.At)
	}
	if a.IsProbe() != b.IsProbe() {
		return !a.IsProbe()
	}
	if a.Layer != b.Layer {
		return a.Layer < b.Layer
	}
	if a.Kind != b.Kind {
		return a.Kind < b.Kind
	}
	if a.Iface != b.Iface {
		return a.Iface < b.Iface
	}
	return canonicalData(a) < canonicalData(b)
}
