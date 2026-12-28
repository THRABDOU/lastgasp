package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// Coverage is one interval of "we were watching" (watching=true) or "we were
// not watching" (watching=false). Open intervals have a zero EndedAt.
type Coverage struct {
	ID        int64     `json:"id"`
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at,omitzero"`
	Watching  bool      `json:"watching"`
	Reason    string    `json:"reason"`
	Note      string    `json:"note,omitempty"`
}

// Gap describes a stretch of time that was provably not observed.
type Gap struct {
	Start     time.Time `json:"start"`
	End       time.Time `json:"end"`
	DurationS float64   `json:"duration_s"`
	Reason    string    `json:"reason"`
}

// CoverageSummary is the answer to "how much of this window did we watch?".
type CoverageSummary struct {
	Since         time.Time `json:"since"`
	Until         time.Time `json:"until"`
	WatchingS     float64   `json:"watching_s"`
	GapS          float64   `json:"gap_s"`
	Gaps          int       `json:"gaps"`
	Open          bool      `json:"open"`
	LastGapReason string    `json:"last_gap_reason,omitempty"`
	Covered       float64   `json:"covered_fraction"`
}

// BeginWatching closes any dangling interval, records the unobserved window
// since the last one ended as a gap, and opens a new watching interval.
//
// This is what makes "the daemon was off for six hours" visible instead of
// looking like six quiet hours.
func (s *Store) BeginWatching(ctx context.Context, at time.Time, gapAfter time.Duration, reason string) (Gap, error) {
	if s.readOnly {
		return Gap{}, fmt.Errorf("store: read-only")
	}
	now := at.UnixMilli()
	if gapAfter < 0 {
		gapAfter = 0
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Gap{}, fmt.Errorf("store: begin watching: %w", err)
	}
	defer tx.Rollback()

	// Only committed observations can justify coverage after an abrupt stop.
	// A prior run that never flushed anything gets no inferred watching time.
	if _, err := tx.ExecContext(ctx, `UPDATE coverage
		SET ended_at = max(started_at,
			coalesce((SELECT max(at) FROM samples WHERE at >= coverage.started_at AND at <= ?), started_at),
			coalesce((SELECT max(at) FROM events WHERE at >= coverage.started_at AND at <= ?), started_at)),
			note = CASE WHEN note = '' THEN ? ELSE note || '; ' || ? END
		WHERE ended_at IS NULL`, now, now, "closed by restart at last stored observation", "closed by restart at last stored observation"); err != nil {
		return Gap{}, fmt.Errorf("store: close dangling coverage: %w", err)
	}

	var lastEnd sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT MAX(ended_at) FROM coverage`).Scan(&lastEnd); err != nil {
		return Gap{}, fmt.Errorf("store: last coverage end: %w", err)
	}

	var gap Gap
	if lastEnd.Valid && now-lastEnd.Int64 > gapAfter.Milliseconds() {
		start := time.UnixMilli(lastEnd.Int64).UTC()
		if _, err := tx.ExecContext(ctx, `INSERT INTO coverage
			(started_at, ended_at, watching, reason, note) VALUES (?, ?, 0, ?, ?)`,
			lastEnd.Int64, now, "not running", "no lastgasp process was watching"); err != nil {
			return Gap{}, fmt.Errorf("store: insert not-running gap: %w", err)
		}
		gap = Gap{
			Start:     start,
			End:       at.UTC(),
			DurationS: at.Sub(start).Seconds(),
			Reason:    "not running",
		}
	}

	if _, err := tx.ExecContext(ctx, `INSERT INTO coverage
		(started_at, watching, reason) VALUES (?, 1, ?)`, now, reason); err != nil {
		return Gap{}, fmt.Errorf("store: open watching interval: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Gap{}, fmt.Errorf("store: commit begin watching: %w", err)
	}
	return gap, nil
}

// EndWatching closes the open interval at at.
func (s *Store) EndWatching(ctx context.Context, at time.Time, reason string) error {
	if s.readOnly {
		return fmt.Errorf("store: read-only")
	}
	now := at.UnixMilli()
	_, err := s.db.ExecContext(ctx, `UPDATE coverage
		SET ended_at = ?, note = CASE WHEN note = '' THEN ? ELSE note || '; ' || ? END
		WHERE ended_at IS NULL`, now, "ended: "+reason, "ended: "+reason)
	if err != nil {
		return fmt.Errorf("store: end watching: %w", err)
	}
	return nil
}

// Suspend records a window the kernel was asleep: it closes the open interval
// at from, inserts a gap from..to, and opens a fresh watching interval at to.
// A suspend must never look like an outage.
func (s *Store) Suspend(ctx context.Context, from, to time.Time, reason string) error {
	if s.readOnly {
		return fmt.Errorf("store: read-only")
	}
	if !to.After(from) {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin suspend: %w", err)
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `UPDATE coverage
		SET ended_at = ?, note = CASE WHEN note = '' THEN ? ELSE note || '; ' || ? END
		WHERE ended_at IS NULL`, from.UnixMilli(), "suspended", "suspended"); err != nil {
		return fmt.Errorf("store: close coverage at suspend: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO coverage
		(started_at, ended_at, watching, reason, note) VALUES (?, ?, 0, ?, ?)`,
		from.UnixMilli(), to.UnixMilli(), reason, "machine was suspended"); err != nil {
		return fmt.Errorf("store: insert suspend gap: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO coverage
		(started_at, watching, reason) VALUES (?, 1, ?)`, to.UnixMilli(), "resumed"); err != nil {
		return fmt.Errorf("store: reopen coverage after suspend: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit suspend: %w", err)
	}
	return nil
}

// CurrentCoverage returns the open interval, if any.
func (s *Store) CurrentCoverage(ctx context.Context) (Coverage, bool, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id, started_at, watching, reason, note
		FROM coverage WHERE ended_at IS NULL ORDER BY id DESC LIMIT 1`)
	var (
		c      Coverage
		start  int64
		watchI int
	)
	if err := row.Scan(&c.ID, &start, &watchI, &c.Reason, &c.Note); err != nil {
		if err == sql.ErrNoRows {
			return Coverage{}, false, nil
		}
		return Coverage{}, false, err
	}
	c.StartedAt = time.UnixMilli(start).UTC()
	c.Watching = watchI != 0
	return c, true, nil
}

// CoverageSince returns intervals that overlap [since, now].
func (s *Store) CoverageSince(ctx context.Context, since time.Time) ([]Coverage, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, started_at, ended_at, watching, reason, note
		FROM coverage WHERE ended_at IS NULL OR ended_at > ? ORDER BY started_at`, since.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Coverage
	for rows.Next() {
		var (
			c      Coverage
			start  int64
			end    sql.NullInt64
			watchI int
		)
		if err := rows.Scan(&c.ID, &start, &end, &watchI, &c.Reason, &c.Note); err != nil {
			return nil, err
		}
		c.StartedAt = time.UnixMilli(start).UTC()
		if end.Valid {
			c.EndedAt = time.UnixMilli(end.Int64).UTC()
		}
		c.Watching = watchI != 0
		out = append(out, c)
	}
	return out, rows.Err()
}

// CoverageSummary clips the stored intervals to [since, now] and adds them up.
func (s *Store) CoverageSummary(ctx context.Context, since, now time.Time) (CoverageSummary, error) {
	rows, err := s.CoverageSince(ctx, since)
	if err != nil {
		return CoverageSummary{}, err
	}
	sum := CoverageSummary{Since: since.UTC(), Until: now.UTC()}
	var watching, gap time.Duration
	for _, c := range rows {
		start := c.StartedAt
		if start.Before(since) {
			start = since
		}
		end := c.EndedAt
		if end.IsZero() || end.After(now) {
			end = now
			if c.Watching {
				sum.Open = true
			}
		}
		if !end.After(start) {
			continue
		}
		if c.Watching {
			watching += end.Sub(start)
		} else {
			gap += end.Sub(start)
			sum.Gaps++
			sum.LastGapReason = c.Reason
		}
	}
	sum.WatchingS = watching.Seconds()
	sum.GapS = gap.Seconds()
	if total := watching + gap; total > 0 {
		sum.Covered = watching.Seconds() / total.Seconds()
	}
	return sum, nil
}
