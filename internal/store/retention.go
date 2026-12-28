package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// RetentionPreview reports counts from one SQLite snapshot. Raw rows and
// minute aggregates have independent cutoffs. A zero age leaves a tier alone.
type RetentionPreview struct {
	Samples, Events, Rollups                            int64
	ProtectedSamples, ProtectedEvents, ProtectedRollups int64
}

// RetentionPolicy is installed only when enforcement is explicitly enabled.
type RetentionPolicy struct {
	RawAge, RollupAge       time.Duration
	DiskBytes, ReserveBytes int64
}

// RetentionBatch bounds each table's writes so cleanup yields to the recorder.
const RetentionBatch = 512

type retentionTier struct {
	table, candidates string
	cutoff            int64
	eligible, kept    *int64
}

func retentionTiers(now time.Time, rawAge, rollupAge time.Duration, result *RetentionPreview) ([]retentionTier, error) {
	if rawAge < 0 || rollupAge < 0 || (rawAge == 0 && rollupAge == 0) {
		return nil, fmt.Errorf("store: specify at least one positive retention age")
	}
	var tiers []retentionTier
	if rawAge > 0 {
		cutoff := now.Add(-rawAge).UnixMilli()
		tiers = append(tiers,
			retentionTier{"samples", "SELECT rowid AS id, at AS row_start, at AS row_end FROM samples WHERE at < ?", cutoff, &result.Samples, &result.ProtectedSamples},
			retentionTier{"events", "SELECT rowid AS id, at AS row_start, at AS row_end FROM events WHERE at < ?", cutoff, &result.Events, &result.ProtectedEvents},
		)
	}
	if rollupAge > 0 {
		// Only complete minute buckets older than the cutoff qualify.
		const buckets = `SELECT rowid AS id, bucket_start AS row_start, bucket_start + 59999 AS row_end
			FROM rollups WHERE bucket_start <= ? - 60000`
		tiers = append(tiers, retentionTier{"rollups", buckets, now.Add(-rollupAge).UnixMilli(), &result.Rollups, &result.ProtectedRollups})
	}
	return tiers, nil
}

// Protect the entire incident window, including ties and overlapping
// incidents. An open incident's upper bound can still move forward.
const protectedWindow = `EXISTS (SELECT 1 FROM incidents i
	WHERE row_end >= min(i.window_from, i.drop_started_at, i.started_at)
	AND (i.phase = 'open' OR row_start <= max(i.window_to, coalesce(i.ended_at, i.window_to))))`

func (s *Store) PreviewRetention(ctx context.Context, now time.Time, rawAge, rollupAge time.Duration) (RetentionPreview, error) {
	return s.retention(ctx, now, rawAge, rollupAge, false)
}

// Cleanup removes a single bounded batch, rechecking incident protection in
// the same transaction as the deletes. A preview is never a deletion list.
func (s *Store) Cleanup(ctx context.Context, now time.Time, rawAge, rollupAge time.Duration) (RetentionPreview, error) {
	if s.readOnly {
		return RetentionPreview{}, fmt.Errorf("store: read-only")
	}
	return s.retention(ctx, now, rawAge, rollupAge, true)
}

func (s *Store) retention(ctx context.Context, now time.Time, rawAge, rollupAge time.Duration, apply bool) (RetentionPreview, error) {
	var result RetentionPreview
	tiers, err := retentionTiers(now, rawAge, rollupAge, &result)
	if err != nil {
		return result, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: !apply})
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	var version int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return result, err
	}
	if version < 1 || version > SchemaVersion || (apply && version != SchemaVersion) {
		return result, fmt.Errorf("store: unsupported database schema v%d for this operation", version)
	}
	protected := protectedWindow
	if version == 1 {
		protected = "0" // Version 1 predates the incidents table.
	}
	for _, tier := range tiers {
		if apply {
			// Table names and query fragments are fixed above. LIMIT applies
			// after filtering so old protected rows cannot stall cleanup.
			query := "DELETE FROM " + tier.table + " WHERE rowid IN (SELECT id FROM (" +
				tier.candidates + ") WHERE NOT " + protected + " ORDER BY row_start, id LIMIT ?)"
			deleted, err := tx.ExecContext(ctx, query, tier.cutoff, RetentionBatch)
			if err != nil {
				return RetentionPreview{}, fmt.Errorf("store: clean %s: %w", tier.table, err)
			}
			*tier.eligible, err = deleted.RowsAffected()
			if err != nil {
				return RetentionPreview{}, err
			}
			continue
		}
		query := "SELECT count(*), coalesce(sum(" + protected + "), 0) FROM (" + tier.candidates + ")"
		var total int64
		if err := tx.QueryRowContext(ctx, query, tier.cutoff).Scan(&total, tier.kept); err != nil {
			return RetentionPreview{}, fmt.Errorf("store: preview %s: %w", tier.table, err)
		}
		*tier.eligible = total - *tier.kept
	}
	if err := tx.Commit(); err != nil {
		return RetentionPreview{}, err
	}
	return result, nil
}
