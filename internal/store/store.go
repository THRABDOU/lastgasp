// Package store is LastGasp's memory: a single SQLite file in WAL mode that
// survives restarts and records what was measured, what changed, and — just as
// important — when nothing was being watched.
//
// Writes are batched. Probes append to an in-memory queue; Flush writes one
// transaction per interval (once a second in the daemon). A failed flush
// requeues its rows instead of dropping them, and every drop is counted.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite, no CGO

	"github.com/lanpus/lastgasp/internal/event"
)

// SchemaVersion is the version this binary migrates a database to.
const SchemaVersion = 4

// ErrNoDatabase means a read-only open found no database file.
var ErrNoDatabase = errors.New("store: no database at that path")

// maxPending bounds the in-memory queue so a stalled disk cannot grow memory
// without limit. Events beyond the cap are dropped and counted.
const maxPending = 50_000

// Store is one SQLite database plus its write queue.
type Store struct {
	db   *sql.DB
	path string

	mu        sync.Mutex
	samples   []sampleRow
	events    []eventRow
	dropped   int64
	flushes   int64
	errors    int64
	writtenS  int64
	writtenE  int64
	lastAt    time.Time
	lastDur   time.Duration
	lastRows  int
	readOnly  bool
	flushMu   sync.Mutex
	inFlight  int
	policy    *RetentionPolicy
	storage   StorageStatus
	freeBytes func(string) (uint64, error)
}

type sampleRow struct {
	at        int64 // unix milliseconds
	seq       int64
	layer     string
	role      string
	proto     string
	target    string
	ok        bool
	latencyMs float64
	class     string
	errText   string
	iface     string
}

type eventRow struct {
	at    int64
	seq   int64
	layer string
	kind  string
	iface string
	data  string
}

// Open opens (creating if needed) the database at path and runs migrations.
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("store: empty database path")
	}
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("store: create data directory: %w", err)
		}
	}
	db, err := sql.Open("sqlite", dsn(path, false))
	if err != nil {
		return nil, fmt.Errorf("store: open: %w", err)
	}
	// SQLite tolerates one writer; a small pool keeps reads fast without
	// generating SQLITE_BUSY storms.
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)
	db.SetConnMaxLifetime(0)

	s := &Store{db: db, path: path}
	if err := migrate(db); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// OpenReadOnly opens an existing database without migrating it. It is used by
// `lastgasp status`, which must never modify evidence.
func OpenReadOnly(path string) (*Store, error) {
	return openExisting(path, true)
}

// OpenForCleanup only opens an existing database. Cleanup checks the schema
// inside its transaction and never runs migrations or creates a new store.
func OpenForCleanup(path string) (*Store, error) {
	return openExisting(path, false)
}

func openExisting(path string, readOnly bool) (*Store, error) {
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNoDatabase
		}
		return nil, fmt.Errorf("store: stat: %w", err)
	}
	uri := dsn(path, readOnly)
	if !readOnly {
		uri += "&mode=rw"
	}
	db, err := sql.Open("sqlite", uri)
	if err != nil {
		return nil, fmt.Errorf("store: open existing database: %w", err)
	}
	db.SetMaxOpenConns(2)
	db.SetMaxIdleConns(2)
	return &Store{db: db, path: path, readOnly: readOnly}, nil
}

func dsn(path string, readOnly bool) string {
	// modernc's driver accepts SQLite URI parameters, including repeated
	// _pragma values. WAL and NORMAL sync are the right trade for a probe log:
	// losing the last second on power loss is acceptable, stalling is not.
	q := "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)" +
		"&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)"
	if readOnly {
		q += "&mode=ro"
	}
	return "file:" + filepath.ToSlash(path) + q
}

// Close flushes pending rows and closes the database.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	if !s.readOnly {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = s.Flush(ctx)
		cancel()
	}
	return s.db.Close()
}

// Path returns the database file path.
func (s *Store) Path() string { return s.path }

// --- migrations --------------------------------------------------------------

type migration struct {
	version int
	stmts   []string
}

var migrations = []migration{{
	version: 1,
	stmts: []string{
		`CREATE TABLE samples (
			id         INTEGER PRIMARY KEY AUTOINCREMENT,
			at         INTEGER NOT NULL,
			layer      TEXT    NOT NULL,
			role       TEXT    NOT NULL,
			proto      TEXT    NOT NULL,
			target     TEXT    NOT NULL DEFAULT '',
			ok         INTEGER NOT NULL,
			latency_ms REAL    NOT NULL DEFAULT 0,
			class      TEXT    NOT NULL DEFAULT '',
			error      TEXT    NOT NULL DEFAULT '',
			iface      TEXT    NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX samples_at ON samples(at)`,
		`CREATE INDEX samples_layer_at ON samples(layer, at)`,

		`CREATE TABLE events (
			id    INTEGER PRIMARY KEY AUTOINCREMENT,
			at    INTEGER NOT NULL,
			layer TEXT    NOT NULL,
			kind  TEXT    NOT NULL,
			iface TEXT    NOT NULL DEFAULT '',
			data  TEXT    NOT NULL DEFAULT '{}'
		)`,
		`CREATE INDEX events_at ON events(at)`,
		`CREATE INDEX events_kind_at ON events(kind, at)`,

		`CREATE TABLE rollups (
			bucket_start   INTEGER NOT NULL,
			layer          TEXT    NOT NULL,
			role           TEXT    NOT NULL,
			target         TEXT    NOT NULL DEFAULT '',
			probes         INTEGER NOT NULL,
			ok             INTEGER NOT NULL,
			latency_sum_ms REAL    NOT NULL,
			latency_max_ms REAL    NOT NULL,
			PRIMARY KEY (bucket_start, layer, role, target)
		)`,

		`CREATE TABLE networks (
			id          INTEGER PRIMARY KEY AUTOINCREMENT,
			identity    TEXT    NOT NULL UNIQUE,
			iface       TEXT    NOT NULL,
			gateway_ip  TEXT    NOT NULL DEFAULT '',
			gateway_mac TEXT    NOT NULL DEFAULT '',
			ssid        TEXT    NOT NULL DEFAULT '',
			first_seen  INTEGER NOT NULL,
			last_seen   INTEGER NOT NULL
		)`,

		`CREATE TABLE coverage (
			id         INTEGER PRIMARY KEY AUTOINCREMENT,
			started_at INTEGER NOT NULL,
			ended_at   INTEGER,
			watching   INTEGER NOT NULL,
			reason     TEXT    NOT NULL DEFAULT '',
			note       TEXT    NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX coverage_started ON coverage(started_at)`,
	},
}, {
	// Phase 3: detected incidents and their stored verdicts. The verdict is
	// JSON so it keeps the exact contract shape; window_from/window_to bound
	// the evidence rows the verdict can be recomputed from.
	version: 2,
	stmts: []string{
		`CREATE TABLE incidents (
			id              TEXT PRIMARY KEY,
			kind            TEXT    NOT NULL DEFAULT 'outage',
			layer           TEXT    NOT NULL,
			phase           TEXT    NOT NULL,
			started_at      INTEGER NOT NULL,
			drop_started_at INTEGER NOT NULL,
			last_failure_at INTEGER NOT NULL,
			ended_at        INTEGER,
			closed_at       INTEGER,
			drops           INTEGER NOT NULL DEFAULT 1,
			close_reason    TEXT    NOT NULL DEFAULT '',
			coverage_gap    INTEGER NOT NULL DEFAULT 0,
			window_from     INTEGER NOT NULL,
			window_to       INTEGER NOT NULL,
			network         TEXT    NOT NULL DEFAULT '',
			verdict         TEXT    NOT NULL DEFAULT '{}',
			updated_at      INTEGER NOT NULL
		)`,
		`CREATE INDEX incidents_started ON incidents(started_at)`,
		`CREATE INDEX incidents_phase ON incidents(phase)`,
	},
}, {
	// Phase 4: the evidence files (the packets) of an incident. The row keeps
	// the path, the size and the hash of the file so a report can prove what
	// it is showing.
	version: 3,
	stmts: []string{
		`CREATE TABLE evidence (
			id          INTEGER PRIMARY KEY AUTOINCREMENT,
			incident_id TEXT    NOT NULL DEFAULT '',
			kind        TEXT    NOT NULL,
			path        TEXT    NOT NULL,
			sha256      TEXT    NOT NULL DEFAULT '',
			bytes       INTEGER NOT NULL DEFAULT 0,
			from_at     INTEGER NOT NULL,
			to_at       INTEGER NOT NULL,
			packets     INTEGER NOT NULL DEFAULT 0,
			truncated   INTEGER NOT NULL DEFAULT 0,
			cut_note    TEXT    NOT NULL DEFAULT '',
			created_at  INTEGER NOT NULL
		)`,
		`CREATE UNIQUE INDEX evidence_incident_kind ON evidence(incident_id, kind)`,
	},
}, {
	// Phase 5: a global publish sequence for evidence rows, and the sequence
	// each incident verdict was judged through. Millisecond timestamps tie,
	// so a timestamp-only evidence window can include events that arrived
	// after the detector computed the verdict; the sequence makes the live
	// and replayed evidence sets identical by construction.
	version: 4,
	stmts: []string{
		`ALTER TABLE samples ADD COLUMN seq INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE events ADD COLUMN seq INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE incidents ADD COLUMN evidence_seq INTEGER NOT NULL DEFAULT 0`,
	},
}}

func migrate(db *sql.DB) error {
	var version int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return fmt.Errorf("store: read schema version: %w", err)
	}
	if version > SchemaVersion {
		return fmt.Errorf("store: database schema v%d is newer than this binary (v%d)", version, SchemaVersion)
	}
	for _, m := range migrations {
		if m.version <= version {
			continue
		}
		tx, err := db.Begin()
		if err != nil {
			return fmt.Errorf("store: begin migration %d: %w", m.version, err)
		}
		for _, stmt := range m.stmts {
			if _, err := tx.Exec(stmt); err != nil {
				tx.Rollback()
				return fmt.Errorf("store: migration %d: %w", m.version, err)
			}
		}
		if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, m.version)); err != nil {
			tx.Rollback()
			return fmt.Errorf("store: set schema version %d: %w", m.version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("store: commit migration %d: %w", m.version, err)
		}
	}
	return nil
}

// SchemaVersionOf reports the database's schema version.
func (s *Store) SchemaVersionOf(ctx context.Context) (int, error) {
	var v int
	if err := s.db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&v); err != nil {
		return 0, err
	}
	return v, nil
}

// --- the write queue ---------------------------------------------------------

// Append queues an event. Probe results become samples; everything else becomes
// a timeline event. Append never blocks on the disk.
func (s *Store) Append(ev event.Event) {
	if s == nil || s.readOnly {
		return
	}
	ms := ev.At.UnixMilli()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.samples)+len(s.events)+s.inFlight >= maxPending {
		s.dropped++
		return
	}
	if ev.IsProbe() {
		s.samples = append(s.samples, sampleRow{
			at:        ms,
			seq:       int64(ev.Seq),
			layer:     ev.Layer.String(),
			role:      ev.Str("role"),
			proto:     ev.Str("proto"),
			target:    ev.Str("target"),
			ok:        ev.Bool("ok"),
			latencyMs: ev.Float("latency_ms"),
			class:     ev.Str("class"),
			errText:   ev.Str("error"),
			iface:     ev.Iface,
		})
		return
	}
	data := []byte("{}")
	if len(ev.Data) > 0 {
		if b, err := json.Marshal(ev.Data); err == nil {
			data = b
		}
	}
	s.events = append(s.events, eventRow{
		at:    ms,
		seq:   int64(ev.Seq),
		layer: ev.Layer.String(),
		kind:  ev.Kind,
		iface: ev.Iface,
		data:  string(data),
	})
}

// Pending reports how many rows are waiting to be written.
func (s *Store) Pending() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.samples) + len(s.events)
}

// FlushResult describes one flush.
type FlushResult struct {
	Samples int `json:"samples"`
	Events  int `json:"events"`
}

// Flush writes queued rows in one transaction, including the minute rollups.
// On failure the rows are put back at the front of the queue and the error is
// counted, so a transient lock does not lose evidence.
func (s *Store) Flush(ctx context.Context) (FlushResult, error) {
	if s == nil || s.readOnly {
		return FlushResult{}, nil
	}
	s.flushMu.Lock()
	defer s.flushMu.Unlock()
	if s.policy != nil {
		if err := s.checkSpace(ctx); err != nil {
			return FlushResult{}, err
		}
	}
	s.mu.Lock()
	samples, events := s.samples, s.events
	s.samples, s.events = nil, nil
	s.inFlight = len(samples) + len(events)
	s.mu.Unlock()

	res := FlushResult{Samples: len(samples), Events: len(events)}
	if res.Samples == 0 && res.Events == 0 {
		return res, nil
	}

	start := time.Now()
	err := s.write(ctx, samples, events)
	if err != nil {
		s.mu.Lock()
		s.inFlight = 0
		s.samples = append(samples, s.samples...)
		s.events = append(events, s.events...)
		s.errors++
		s.mu.Unlock()
		return FlushResult{}, err
	}

	s.mu.Lock()
	s.inFlight = 0
	s.flushes++
	s.writtenS += int64(res.Samples)
	s.writtenE += int64(res.Events)
	s.lastAt = time.Now()
	s.lastDur = time.Since(start)
	s.lastRows = res.Samples + res.Events
	s.mu.Unlock()
	return res, nil
}

func (s *Store) write(ctx context.Context, samples []sampleRow, events []eventRow) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin flush: %w", err)
	}
	defer tx.Rollback()

	if len(samples) > 0 {
		ins, err := tx.PrepareContext(ctx, `INSERT INTO samples
			(at, seq, layer, role, proto, target, ok, latency_ms, class, error, iface)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return fmt.Errorf("store: prepare sample insert: %w", err)
		}
		roll, err := tx.PrepareContext(ctx, `INSERT INTO rollups
			(bucket_start, layer, role, target, probes, ok, latency_sum_ms, latency_max_ms)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(bucket_start, layer, role, target) DO UPDATE SET
				probes         = probes + excluded.probes,
				ok             = ok + excluded.ok,
				latency_sum_ms = latency_sum_ms + excluded.latency_sum_ms,
				latency_max_ms = MAX(latency_max_ms, excluded.latency_max_ms)`)
		if err != nil {
			return fmt.Errorf("store: prepare rollup: %w", err)
		}
		for _, r := range samples {
			ok := 0
			if r.ok {
				ok = 1
			}
			if _, err := ins.ExecContext(ctx, r.at, r.seq, r.layer, r.role, r.proto, r.target, ok,
				r.latencyMs, r.class, r.errText, r.iface); err != nil {
				return fmt.Errorf("store: insert sample: %w", err)
			}
			bucket := r.at - r.at%60_000
			if _, err := roll.ExecContext(ctx, bucket, r.layer, r.role, r.target, 1, ok,
				r.latencyMs, r.latencyMs); err != nil {
				return fmt.Errorf("store: upsert rollup: %w", err)
			}
		}
		ins.Close()
		roll.Close()
	}

	if len(events) > 0 {
		ins, err := tx.PrepareContext(ctx, `INSERT INTO events (at, seq, layer, kind, iface, data)
			VALUES (?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return fmt.Errorf("store: prepare event insert: %w", err)
		}
		for _, r := range events {
			if _, err := ins.ExecContext(ctx, r.at, r.seq, r.layer, r.kind, r.iface, r.data); err != nil {
				return fmt.Errorf("store: insert event: %w", err)
			}
		}
		ins.Close()
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit flush: %w", err)
	}
	return nil
}

// FlushLoop flushes every interval until ctx is done. The caller normally runs
// it in its own goroutine.
func (s *Store) FlushLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_, _ = s.Flush(ctx)
		}
	}
}

// Stats is a snapshot of the writer's health.
type Stats struct {
	Storage        *StorageStatus `json:"storage,omitempty"`
	PendingSamples int64          `json:"pending_samples"`
	PendingEvents  int64          `json:"pending_events"`
	SamplesWritten int64          `json:"samples_written"`
	EventsWritten  int64          `json:"events_written"`
	Flushes        int64          `json:"flushes"`
	Errors         int64          `json:"flush_errors"`
	Dropped        int64          `json:"rows_dropped"`
	LastFlushAt    time.Time      `json:"last_flush_at,omitempty"`
	LastFlushMS    float64        `json:"last_flush_ms"`
	LastFlushRows  int            `json:"last_flush_rows"`
}

// Stats returns writer counters without touching the disk.
func (s *Store) Stats() Stats {
	if s == nil {
		return Stats{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Stats{
		PendingSamples: int64(len(s.samples)),
		PendingEvents:  int64(len(s.events)),
		SamplesWritten: s.writtenS,
		EventsWritten:  s.writtenE,
		Flushes:        s.flushes,
		Errors:         s.errors,
		Dropped:        s.dropped,
		LastFlushAt:    s.lastAt,
		LastFlushMS:    float64(s.lastDur.Microseconds()) / 1000,
		LastFlushRows:  s.lastRows,
	}
	if s.policy != nil {
		snapshot := s.storage
		st.Storage = &snapshot
	}
	return st
}
