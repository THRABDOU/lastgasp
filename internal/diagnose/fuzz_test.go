package diagnose

import (
	"encoding/json"
	"testing"

	"github.com/lanpus/lastgasp/internal/event"
)

// FuzzEvaluate feeds arbitrary event-like JSON into the ordered rules. The
// contract is: never panic, always return a well-formed verdict whose fields
// carry only known values, regardless of how malformed the events are.
func FuzzEvaluate(f *testing.F) {
	seeds := []string{
		`[]`,
		`[{"at":"2026-12-01T03:12:00Z","iface":"eth0","layer":"link","kind":"link.state","data":{"up":true,"carrier":true}}]`,
		`[{"at":"2026-12-01T03:12:07Z","iface":"eth0","layer":"link","kind":"link.state","data":{"up":true,"carrier":true}},
		  {"at":"2026-12-01T03:12:07Z","iface":"eth0","layer":"address","kind":"dhcp.nak","data":{"server":"192.168.1.1","address":"192.168.1.50"}}]`,
		`[{"at":"2026-12-01T03:12:07Z","layer":"dns","kind":"probe.fail","data":{"role":"dns_configured","proto":"dns-udp","target":"192.168.1.1:53","class":"timeout"}},
		  {"at":"2026-12-01T03:12:07Z","layer":"dns","kind":"probe.ok","data":{"role":"dns_public","proto":"dns-udp","target":"1.1.1.1:53","latency_ms":12}}]`,
		`[{"at":"0001-01-01T00:00:00Z","layer":"unknown","kind":"","data":{"usable":"not-an-array","latency_ms":"NaN","up":1}}]`,
		`not json`,
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<16 {
			t.Skip("events fuzz input too large")
		}
		var events []event.Event
		if err := json.Unmarshal(data, &events); err != nil {
			return
		}
		v := Evaluate(events)
		switch v.Status {
		case StatusHealthy, StatusDegraded, StatusBroken, StatusUnknown:
		default:
			t.Fatalf("invalid status %q", v.Status)
		}
		switch v.Confidence {
		case High, Medium, Low:
		default:
			t.Fatalf("invalid confidence %q", v.Confidence)
		}
		if v.Verdict == "" {
			t.Fatal("empty verdict sentence")
		}
		if v.RuledOut == nil {
			t.Fatal("RuledOut is nil")
		}
		if v.Evidence == nil {
			t.Fatal("Evidence is nil")
		}
		if v.ExitCode() < 0 || v.ExitCode() > 2 {
			t.Fatalf("exit code out of range: %d", v.ExitCode())
		}
		for _, l := range v.RuledOut {
			if l == v.BrokenLayer {
				t.Fatalf("broken layer %q is also ruled out", l)
			}
		}
		// Determinism: the same events always produce the same verdict.
		v2 := Evaluate(events)
		if v2.Status != v.Status || v2.BrokenLayer != v.BrokenLayer || v2.Verdict != v.Verdict || len(v2.Evidence) != len(v.Evidence) {
			t.Fatal("Evaluate is not deterministic")
		}
	})
}
