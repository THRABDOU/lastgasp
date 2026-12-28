package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/lanpus/lastgasp/internal/event"
)

func TestPreviewRetentionProtectsIncidentWindows(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	cutoff := t0.Add(5*time.Minute + 30*time.Second)
	for _, at := range []time.Time{t0, t0.Add(time.Minute), t0.Add(2 * time.Minute),
		t0.Add(3 * time.Minute), t0.Add(4 * time.Minute), cutoff.Add(-time.Millisecond), cutoff} {
		s.Append(probeEvent(at, true))
		s.Append(event.New(at, "eth0", event.LayerLink, event.KindLinkState, nil))
	}
	if _, err := s.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	for _, inc := range []Incident{
		{ID: "closed", Phase: IncidentRecovered, StartedAt: t0.Add(2 * time.Minute),
			DropStartedAt: t0.Add(2 * time.Minute), WindowFrom: t0.Add(time.Minute), WindowTo: t0.Add(2 * time.Minute)},
		{ID: "open", Phase: IncidentOpen, StartedAt: t0.Add(4 * time.Minute),
			DropStartedAt: t0.Add(4 * time.Minute), WindowFrom: t0.Add(4 * time.Minute), WindowTo: t0.Add(4 * time.Minute)},
	} {
		if err := s.UpsertIncident(ctx, inc); err != nil {
			t.Fatal(err)
		}
	}
	ro, err := OpenReadOnly(s.Path())
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	now := cutoff.Add(time.Hour)
	want := RetentionPreview{Samples: 2, Events: 2, Rollups: 2, ProtectedSamples: 4, ProtectedEvents: 4, ProtectedRollups: 3}
	for range 2 {
		got, err := ro.PreviewRetention(ctx, now, time.Hour, time.Hour)
		if err != nil || got != want {
			t.Fatalf("preview = %+v, %v, want %+v", got, err, want)
		}
	}
	if n, err := ro.CountSamples(ctx, t0); err != nil || n != 7 {
		t.Fatalf("samples after preview: %d, %v", n, err)
	}
	if _, err := ro.Cleanup(ctx, now, time.Hour, time.Hour); err == nil {
		t.Fatal("read-only cleanup succeeded")
	}
	deleted, err := s.Cleanup(ctx, now, time.Hour, time.Hour)
	if err != nil || deleted != (RetentionPreview{Samples: 2, Events: 2, Rollups: 2}) {
		t.Fatalf("cleanup = %+v, %v", deleted, err)
	}
	got, err := ro.PreviewRetention(ctx, now, time.Hour, time.Hour)
	if err != nil || got != (RetentionPreview{ProtectedSamples: 4, ProtectedEvents: 4, ProtectedRollups: 3}) {
		t.Fatalf("history after cleanup = %+v, %v", got, err)
	}
}

func TestCleanupBoundedAndTransactional(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	for i := 0; i < RetentionBatch+1; i++ {
		s.Append(probeEvent(t0.Add(time.Duration(i)*time.Minute), true))
	}
	s.Append(event.New(t0, "eth0", event.LayerLink, event.KindLinkState, nil))
	if _, err := s.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	now := t0.Add(48 * time.Hour)
	if _, err := s.db.Exec(`CREATE TRIGGER fail_delete BEFORE DELETE ON events
		BEGIN SELECT RAISE(ABORT, 'injected failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Cleanup(ctx, now, time.Hour, time.Hour); err == nil {
		t.Fatal("cleanup ignored an error")
	}
	if n, err := s.CountSamples(ctx, t0); err != nil || n != RetentionBatch+1 {
		t.Fatalf("partial cleanup: %d samples, %v", n, err)
	}
	if _, err := s.db.Exec("DROP TRIGGER fail_delete"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []RetentionPreview{
		{Samples: RetentionBatch, Events: 1, Rollups: RetentionBatch},
		{Samples: 1, Rollups: 1}, {},
	} {
		got, err := s.Cleanup(ctx, now, time.Hour, time.Hour)
		if err != nil || got != want {
			t.Fatalf("deleted %+v, %v, want %+v", got, err, want)
		}
	}
}

func TestStoragePressureAndRecovery(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	s.SetRetention(RetentionPolicy{RawAge: time.Hour, DiskBytes: 1 << 30, ReserveBytes: 1024})
	available := uint64(1024)
	s.freeBytes = func(string) (uint64, error) { return available, nil }
	s.Append(probeEvent(t0, true))
	if _, err := s.Flush(ctx); err == nil || s.Pending() != 1 || !s.Stats().Storage.Paused {
		t.Fatalf("reserve did not pause writes: %+v, %v", s.Stats(), err)
	}
	if err := s.CheckEvidenceSpace(t.TempDir(), 1); err == nil {
		t.Fatal("capture could consume the reserve")
	}
	available = 1 << 30
	if _, err := s.Flush(ctx); err != nil || s.Pending() != 0 || s.Stats().Storage.Paused {
		t.Fatalf("storage did not resume: %+v, %v", s.Stats(), err)
	}
	space := s.Stats().Storage
	if space.UsedBytes <= 0 || space.FileBytes <= 0 {
		t.Fatalf("bad measurement: %+v", space)
	}
	s.policy.DiskBytes = space.UsedBytes
	s.Append(probeEvent(t0.Add(time.Hour), true))
	if _, err := s.Flush(ctx); err == nil || s.Pending() != 1 || !s.Stats().Storage.Paused {
		t.Fatalf("quota did not pause writes: %+v, %v", s.Stats(), err)
	}
	s.policy.DiskBytes = 1 << 30
	s.Maintain(ctx, t0.Add(2*time.Hour))
	if s.Stats().Storage.DeletedSamples != 1 {
		t.Fatalf("maintenance: %+v", s.Stats())
	}
}

func TestPreviewRetentionLegacySchemas(t *testing.T) {
	ctx := context.Background()
	for version := 1; version <= SchemaVersion; version++ {
		path := filepath.Join(t.TempDir(), "old.db")
		db := openOldSchema(t, path, version)
		if _, err := db.Exec("INSERT INTO samples (at, layer, role, proto, ok) VALUES (?, 'dns', 'public', 'udp', 1)", t0.UnixMilli()); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		ro, err := OpenReadOnly(path)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ro.PreviewRetention(ctx, t0.Add(2*time.Hour), time.Hour, 0)
		if err != nil || got != (RetentionPreview{Samples: 1}) {
			t.Fatalf("v%d preview = %+v, %v", version, got, err)
		}
		if v, err := ro.SchemaVersionOf(ctx); err != nil || v != version {
			t.Fatalf("schema changed from %d to %d, %v", version, v, err)
		}
		if err := ro.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
