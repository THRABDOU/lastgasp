//go:build ignore

// Emit the sample replay for offline UI tests, without serving a network API.
package main

import (
	"encoding/json"
	"os"
	"time"

	"github.com/lanpus/lastgasp/internal/bundle"
	"github.com/lanpus/lastgasp/internal/capture"
)

func main() {
	b, err := bundle.ReadFile("examples/demo.gasp", bundle.Limits{})
	if err != nil {
		panic(err)
	}
	r := bundle.NewReplay(b)
	packets := make([]capture.PacketSummary, 0, len(b.Packets))
	for _, p := range b.Packets {
		packets = append(packets, capture.Summarize(p))
	}
	at := b.Incident.StartedAt.Add(3 * time.Second)
	if len(os.Args) > 1 {
		at, err = time.Parse(time.RFC3339Nano, os.Args[1])
		if err != nil {
			panic(err)
		}
	}
	err = json.NewEncoder(os.Stdout).Encode(map[string]any{"raw": b.Events, "incident": b.Incident, "states_at": at, "states": r.StatesAt(at), "steps": r.Steps(), "has_capture": b.HasCapture, "packets": packets})
	if err != nil {
		panic(err)
	}
}
