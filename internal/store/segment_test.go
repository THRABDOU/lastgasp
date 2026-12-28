package store

import (
	"context"
	"testing"
	"time"
)

func TestSharedSegmentsStayProtectedUntilEvidenceSaved(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	needed := func(want bool) {
		t.Helper()
		got, err := s.ProtectSegment(ctx, t0, t0.Add(time.Second), time.Minute, time.Minute)
		if err != nil || got != want {
			t.Fatalf("protected = %t, %v, want %t", got, err, want)
		}
	}
	needed(false)
	for _, id := range []string{"one", "two"} {
		inc := Incident{ID: id, Phase: IncidentOpen, StartedAt: t0.Add(30 * time.Second), WindowFrom: t0, WindowTo: t0.Add(time.Minute)}
		if err := s.UpsertIncident(ctx, inc); err != nil {
			t.Fatal(err)
		}
		needed(true)
		inc.Phase = IncidentRecovered
		inc.ClosedAt = t0.Add(2 * time.Minute)
		if err := s.UpsertIncident(ctx, inc); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"one", "two"} {
		needed(true)
		if err := s.UpsertEvidence(ctx, Evidence{IncidentID: id, Path: id + ".pcapng"}); err != nil {
			t.Fatal(err)
		}
	}
	needed(false)
}
