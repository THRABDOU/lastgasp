package store

import (
	"context"
	"fmt"
	"time"
)

// Evidence kinds.
const (
	// EvidenceCapture is a pcapng file with the packets of an incident.
	EvidenceCapture = "capture.pcapng"
)

// Protect any segment that overlaps an open incident or a closed incident
// whose capture has not been saved yet. Shared segments stay protected until
// every incident that needs them has evidence.
func (s *Store) ProtectSegment(ctx context.Context, from, to time.Time, before, after time.Duration) (bool, error) {
	var needed bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM incidents i
		WHERE i.started_at <= ?
		  AND (i.phase = 'open' OR coalesce(i.closed_at, i.ended_at, i.window_to) >= ?)
		  AND (i.phase = 'open' OR NOT EXISTS (
			SELECT 1 FROM evidence e WHERE e.incident_id = i.id AND e.kind = ?
			AND e.created_at >= coalesce(i.closed_at, i.ended_at, i.window_to)
		  ))
	)`, to.Add(before).UnixMilli(), from.Add(-after).UnixMilli(), EvidenceCapture).Scan(&needed)
	return needed, err
}

// Evidence is one file the recorder wrote as proof. The row keeps the path,
// the size and the SHA-256 of the file, so a report can prove that the file
// it shows is the file that was written.
type Evidence struct {
	ID         int64     `json:"id"`
	IncidentID string    `json:"incident_id,omitempty"`
	Kind       string    `json:"kind"`
	Path       string    `json:"path"`
	SHA256     string    `json:"sha256"`
	Bytes      int64     `json:"bytes"`
	From       time.Time `json:"from"`
	To         time.Time `json:"to"`
	Packets    int       `json:"packets"`
	Truncated  bool      `json:"truncated"`
	CutNote    string    `json:"cut_note,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

// schemaHasEvidence reports whether the database has the evidence table.
func (s *Store) schemaHasEvidence(ctx context.Context) (bool, error) {
	v, err := s.SchemaVersionOf(ctx)
	if err != nil {
		return false, err
	}
	return v >= 3, nil
}

// UpsertEvidence writes one evidence row. The same file may be written twice
// (for example when a daemon restarts and closes a stale incident), so the
// row is keyed by incident and kind and updated in place.
func (s *Store) UpsertEvidence(ctx context.Context, ev Evidence) error {
	if s.readOnly {
		return fmt.Errorf("store: read-only")
	}
	if ev.Kind == "" {
		ev.Kind = EvidenceCapture
	}
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO evidence
		(incident_id, kind, path, sha256, bytes, from_at, to_at, packets, truncated, cut_note, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(incident_id, kind) DO UPDATE SET
			path      = excluded.path,
			sha256    = excluded.sha256,
			bytes     = excluded.bytes,
			from_at   = excluded.from_at,
			to_at     = excluded.to_at,
			packets   = excluded.packets,
			truncated = excluded.truncated,
			cut_note  = excluded.cut_note,
			created_at = excluded.created_at`,
		ev.IncidentID, ev.Kind, ev.Path, ev.SHA256, ev.Bytes,
		ev.From.UnixMilli(), ev.To.UnixMilli(), ev.Packets, boolInt(ev.Truncated),
		ev.CutNote, ev.CreatedAt.UnixMilli())
	if err != nil {
		return fmt.Errorf("store: upsert evidence: %w", err)
	}
	return nil
}

const evidenceColumns = `id, incident_id, kind, path, sha256, bytes, from_at, to_at, packets, truncated, cut_note, created_at`

func scanEvidence(scan func(dest ...any) error) (Evidence, error) {
	var (
		ev                Evidence
		from, to, created int64
		truncated         int
	)
	if err := scan(&ev.ID, &ev.IncidentID, &ev.Kind, &ev.Path, &ev.SHA256, &ev.Bytes,
		&from, &to, &ev.Packets, &truncated, &ev.CutNote, &created); err != nil {
		return Evidence{}, err
	}
	ev.From = time.UnixMilli(from).UTC()
	ev.To = time.UnixMilli(to).UTC()
	ev.CreatedAt = time.UnixMilli(created).UTC()
	ev.Truncated = truncated != 0
	return ev, nil
}

// EvidenceForIncident returns the evidence files of one incident.
func (s *Store) EvidenceForIncident(ctx context.Context, incidentID string) ([]Evidence, error) {
	ok, err := s.schemaHasEvidence(ctx)
	if err != nil || !ok {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+evidenceColumns+` FROM evidence
		WHERE incident_id = ? ORDER BY created_at, id`, incidentID)
	if err != nil {
		return nil, fmt.Errorf("store: query evidence: %w", err)
	}
	defer rows.Close()
	var out []Evidence
	for rows.Next() {
		ev, err := scanEvidence(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan evidence: %w", err)
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// EvidenceByIncidentAndKind returns one evidence file.
func (s *Store) EvidenceByIncidentAndKind(ctx context.Context, incidentID, kind string) (Evidence, bool, error) {
	ok, err := s.schemaHasEvidence(ctx)
	if err != nil || !ok {
		return Evidence{}, false, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+evidenceColumns+` FROM evidence
		WHERE incident_id = ? AND kind = ? LIMIT 1`, incidentID, kind)
	if err != nil {
		return Evidence{}, false, fmt.Errorf("store: query evidence: %w", err)
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return Evidence{}, false, err
		}
		return Evidence{}, false, nil
	}
	ev, err := scanEvidence(rows.Scan)
	if err != nil {
		return Evidence{}, false, fmt.Errorf("store: scan evidence: %w", err)
	}
	return ev, true, nil
}

// EvidenceCount returns how many evidence files are stored.
func (s *Store) EvidenceCount(ctx context.Context) (int64, error) {
	ok, err := s.schemaHasEvidence(ctx)
	if err != nil || !ok {
		return 0, err
	}
	var n int64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence`).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count evidence: %w", err)
	}
	return n, nil
}
