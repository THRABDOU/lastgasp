package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/lanpus/lastgasp/internal/event"
)

// ErrNoIncident means the requested incident id is not in the database.
var ErrNoIncident = errors.New("store: no such incident")

// Incident phases. An open incident is still being observed; recovered means
// the layer stayed healthy long enough to close it; unknown means the observer
// lost sight of it (suspend, clock step, restart or coverage gap) so the
// outcome can never be proven; covered means a lower layer broke and this
// incident was only a symptom of that fault.
const (
	IncidentOpen      = "open"
	IncidentRecovered = "recovered"
	IncidentUnknown   = "unknown"
	IncidentCovered   = "covered"
)

// Incident kinds.
const (
	KindOutage      = "outage"
	KindDegradation = "degradation"
)

// Incident is one detected outage or degradation episode. Verdict is the
// stored diagnose.Verdict as JSON so its contract shape stays exact.
type Incident struct {
	ID            string          `json:"id"`
	Kind          string          `json:"kind"`
	Layer         string          `json:"layer"`
	Phase         string          `json:"phase"`
	StartedAt     time.Time       `json:"started_at"`
	DropStartedAt time.Time       `json:"drop_started_at"` // start of the latest drop used as evidence lower bound
	LastFailureAt time.Time       `json:"last_failure_at"`
	EndedAt       time.Time       `json:"ended_at,omitzero"`
	ClosedAt      time.Time       `json:"closed_at,omitzero"`
	Drops         int             `json:"drops"`
	CloseReason   string          `json:"close_reason,omitempty"`
	CoverageGap   bool            `json:"coverage_gap"`
	WindowFrom    time.Time       `json:"window_from"`
	WindowTo      time.Time       `json:"window_to"`
	Network       string          `json:"network,omitempty"`
	Verdict       json.RawMessage `json:"verdict"`
	UpdatedAt     time.Time       `json:"updated_at,omitzero"`
	// EvidenceSeq is the daemon publish sequence the stored verdict was
	// judged through; replay ignores later rows even when they share its
	// millisecond timestamp. Hidden from JSON so the API and bundle contract
	// stay unchanged; a zero value means "legacy rows, timestamp window only".
	EvidenceSeq uint64 `json:"-"`
}

// schemaHasIncidents reports whether this database has the v2 incidents
// table. A Phase 2 database opened read-only by a newer binary simply has no
// incidents rather than an error.
func (s *Store) schemaHasIncidents(ctx context.Context) (bool, error) {
	v, err := s.SchemaVersionOf(ctx)
	if err != nil {
		return false, err
	}
	return v >= 2, nil
}

// UpsertIncident writes one incident immediately (not through the batched
// sample queue): incidents are rare and must survive a crash.
func (s *Store) UpsertIncident(ctx context.Context, inc Incident) error {
	if s.readOnly {
		return fmt.Errorf("store: read-only")
	}
	if inc.ID == "" {
		return fmt.Errorf("store: incident id is empty")
	}
	if inc.Kind == "" {
		inc.Kind = KindOutage
	}
	if inc.Drops <= 0 {
		inc.Drops = 1
	}
	verdict := inc.Verdict
	if len(verdict) == 0 {
		verdict = json.RawMessage(`{}`)
	}
	updated := inc.UpdatedAt
	if updated.IsZero() {
		updated = time.Now()
	}
	ms := func(t time.Time) any {
		if t.IsZero() {
			return nil
		}
		return t.UnixMilli()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO incidents
		(id, kind, layer, phase, started_at, drop_started_at, last_failure_at, ended_at, closed_at, drops,
		 close_reason, coverage_gap, window_from, window_to, network, verdict, updated_at, evidence_seq)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			kind             = excluded.kind,
			layer            = excluded.layer,
			phase            = excluded.phase,
			started_at       = excluded.started_at,
			drop_started_at  = excluded.drop_started_at,
			last_failure_at  = excluded.last_failure_at,
			ended_at         = excluded.ended_at,
			closed_at        = excluded.closed_at,
			drops            = excluded.drops,
			close_reason     = excluded.close_reason,
			coverage_gap     = excluded.coverage_gap,
			window_from      = excluded.window_from,
			window_to        = excluded.window_to,
			network          = excluded.network,
			verdict          = excluded.verdict,
			updated_at       = excluded.updated_at,
			evidence_seq     = excluded.evidence_seq`,
		inc.ID, inc.Kind, inc.Layer, inc.Phase, inc.StartedAt.UnixMilli(), inc.DropStartedAt.UnixMilli(),
		inc.LastFailureAt.UnixMilli(), ms(inc.EndedAt), ms(inc.ClosedAt), inc.Drops, inc.CloseReason,
		boolInt(inc.CoverageGap), inc.WindowFrom.UnixMilli(), inc.WindowTo.UnixMilli(), inc.Network,
		string(verdict), updated.UnixMilli(), int64(inc.EvidenceSeq))
	if err != nil {
		return fmt.Errorf("store: upsert incident %s: %w", inc.ID, err)
	}
	return nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

const incidentColumns = `id, kind, layer, phase, started_at, drop_started_at, last_failure_at, ended_at, closed_at,
	drops, close_reason, coverage_gap, window_from, window_to, network, verdict, updated_at`

const incidentColumnsV4 = incidentColumns + `, evidence_seq`

func scanIncident(scan func(dest ...any) error, withSeq bool) (Incident, error) {
	var (
		inc                            Incident
		started, dropStarted, lastFail int64
		ended, closed                  sql.NullInt64
		windowFrom, windowTo           int64
		updated                        int64
		drops, gap                     int
		verdict                        string
		evidenceSeq                    int64
	)
	dest := []any{&inc.ID, &inc.Kind, &inc.Layer, &inc.Phase, &started, &dropStarted, &lastFail,
		&ended, &closed, &drops, &inc.CloseReason, &gap, &windowFrom, &windowTo,
		&inc.Network, &verdict, &updated}
	if withSeq {
		dest = append(dest, &evidenceSeq)
	}
	if err := scan(dest...); err != nil {
		return Incident{}, err
	}
	if evidenceSeq > 0 {
		inc.EvidenceSeq = uint64(evidenceSeq)
	}
	inc.StartedAt = time.UnixMilli(started).UTC()
	inc.DropStartedAt = time.UnixMilli(dropStarted).UTC()
	inc.LastFailureAt = time.UnixMilli(lastFail).UTC()
	if ended.Valid {
		inc.EndedAt = time.UnixMilli(ended.Int64).UTC()
	}
	if closed.Valid {
		inc.ClosedAt = time.UnixMilli(closed.Int64).UTC()
	}
	inc.WindowFrom = time.UnixMilli(windowFrom).UTC()
	inc.WindowTo = time.UnixMilli(windowTo).UTC()
	inc.Drops = drops
	inc.CoverageGap = gap != 0
	inc.UpdatedAt = time.UnixMilli(updated).UTC()
	if verdict == "" {
		verdict = "{}"
	}
	inc.Verdict = json.RawMessage(verdict)
	return inc, nil
}

func (s *Store) incidentQuery(ctx context.Context, where string, args ...any) ([]Incident, error) {
	v, err := s.SchemaVersionOf(ctx)
	if err != nil || v < 2 {
		return nil, err
	}
	cols, withSeq := incidentColumns, false
	if v >= 4 {
		cols, withSeq = incidentColumnsV4, true
	}
	query := `SELECT ` + cols + ` FROM incidents ` + where
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: query incidents: %w", err)
	}
	defer rows.Close()
	var out []Incident
	for rows.Next() {
		inc, err := scanIncident(rows.Scan, withSeq)
		if err != nil {
			return nil, fmt.Errorf("store: scan incident: %w", err)
		}
		out = append(out, inc)
	}
	return out, rows.Err()
}

// Incidents lists incidents newest first.
func (s *Store) Incidents(ctx context.Context, limit int) ([]Incident, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	return s.incidentQuery(ctx, `ORDER BY started_at DESC, id DESC LIMIT ?`, limit)
}

// IncidentByID returns one incident, if it exists.
func (s *Store) IncidentByID(ctx context.Context, id string) (Incident, bool, error) {
	rows, err := s.incidentQuery(ctx, `WHERE id = ? LIMIT 1`, id)
	if err != nil {
		return Incident{}, false, err
	}
	if len(rows) == 0 {
		return Incident{}, false, nil
	}
	return rows[0], true, nil
}

// OpenIncidents returns incidents whose outcome is still being observed. The
// daemon calls this at startup: anything left open from a previous run (crash,
// reboot or stop) is closed as unknown, never as recovered.
func (s *Store) OpenIncidents(ctx context.Context) ([]Incident, error) {
	return s.incidentQuery(ctx, `WHERE phase = ? ORDER BY started_at, id`, IncidentOpen)
}

// IncidentEvidence reconstructs, from the database alone, exactly the event
// stream the detector used to compute an incident's verdict: state events in
// [WindowFrom, EndedAt] and probe samples in [DropStartedAt, EndedAt], both
// up to the incident's EvidenceSeq, in the canonical order (event.Less); an
// incident with no EndedAt uses WindowTo. The sequence cutoff matters because
// millisecond timestamps tie: events sharing EndedAt's millisecond that were
// published after the verdict was computed are not evidence it used. A
// verdict recomputed from this stream must equal the verdict the detector
// stored when it closed the incident.
func (s *Store) IncidentEvidence(ctx context.Context, inc Incident) ([]event.Event, error) {
	evLo, evHi := inc.WindowFrom.UnixMilli(), inc.WindowTo.UnixMilli()
	if !inc.EndedAt.IsZero() {
		evHi = inc.EndedAt.UnixMilli()
	}
	smLo := inc.DropStartedAt.UnixMilli()
	smHi := evHi
	if inc.DropStartedAt.IsZero() {
		smLo = inc.StartedAt.UnixMilli()
	}
	version, err := s.SchemaVersionOf(ctx)
	if err != nil {
		return nil, err
	}
	var out []event.Event

	evQuery := `SELECT at, layer, kind, iface, data FROM events
		WHERE at >= ? AND at <= ? ORDER BY at, id`
	evArgs := []any{evLo, evHi}
	smQuery := `SELECT at, layer, role, proto, target, ok, latency_ms, class, error, iface
		FROM samples WHERE at >= ? AND at <= ? ORDER BY at, id`
	smArgs := []any{smLo, smHi}
	if version >= 4 {
		// Old rows migrated from v3 and rows written straight to the store
		// (the restart coverage gap) carry seq 0 and are always included in
		// their timestamp window.
		evQuery = `SELECT at, layer, kind, iface, data FROM events
			WHERE at >= ? AND at <= ? AND seq <= ? ORDER BY at, id`
		evArgs = []any{evLo, evHi, int64(inc.EvidenceSeq)}
		smQuery = `SELECT at, layer, role, proto, target, ok, latency_ms, class, error, iface
			FROM samples WHERE at >= ? AND at <= ? AND seq <= ? ORDER BY at, id`
		smArgs = []any{smLo, smHi, int64(inc.EvidenceSeq)}
	}

	evRows, err := s.db.QueryContext(ctx, evQuery, evArgs...)
	if err != nil {
		return nil, fmt.Errorf("store: evidence events: %w", err)
	}
	for evRows.Next() {
		var (
			at                       int64
			layer, kind, iface, data string
		)
		if err := evRows.Scan(&at, &layer, &kind, &iface, &data); err != nil {
			evRows.Close()
			return nil, fmt.Errorf("store: scan evidence event: %w", err)
		}
		ev := event.Event{At: time.UnixMilli(at).UTC(), Iface: iface, Kind: kind}
		if l, ok := event.ParseLayer(layer); ok {
			ev.Layer = l
		}
		if data != "" {
			var d map[string]any
			if err := json.Unmarshal([]byte(data), &d); err == nil {
				ev.Data = d
			}
		}
		out = append(out, ev)
	}
	if err := evRows.Close(); err != nil {
		return nil, err
	}
	if err := evRows.Err(); err != nil {
		return nil, err
	}

	sRows, err := s.db.QueryContext(ctx, smQuery, smArgs...)
	if err != nil {
		return nil, fmt.Errorf("store: evidence samples: %w", err)
	}
	for sRows.Next() {
		var (
			at                   int64
			layer, role, proto   string
			target, class, errTx string
			iface                string
			latency              float64
			okInt                int
		)
		if err := sRows.Scan(&at, &layer, &role, &proto, &target, &okInt, &latency, &class, &errTx, &iface); err != nil {
			sRows.Close()
			return nil, fmt.Errorf("store: scan evidence sample: %w", err)
		}
		l, ok := event.ParseLayer(layer)
		if !ok {
			continue
		}
		kind := event.KindProbeFail
		if okInt != 0 {
			kind = event.KindProbeOK
		}
		// The events table records the layer both as the row column and in
		// the probe data; samples carry a numeric ok and latency only.
		data := map[string]any{
			"layer":  l.String(),
			"role":   role,
			"proto":  proto,
			"target": target,
			"ok":     okInt != 0,
		}
		if okInt != 0 {
			data["latency_ms"] = latency
		}
		if class != "" {
			data["class"] = class
		}
		if errTx != "" {
			data["error"] = errTx
		}
		out = append(out, event.Event{At: time.UnixMilli(at).UTC(), Iface: iface, Layer: l, Kind: kind, Data: data})
	}
	if err := sRows.Close(); err != nil {
		return nil, err
	}
	if err := sRows.Err(); err != nil {
		return nil, err
	}

	sort.SliceStable(out, func(i, j int) bool {
		return event.Less(out[i], out[j])
	})
	return out, nil
}

// MaxSeq returns the highest publish sequence already stored, so a restarted
// daemon continues the sequence instead of reusing numbers that older
// incidents refer to.
func (s *Store) MaxSeq(ctx context.Context) (uint64, error) {
	version, err := s.SchemaVersionOf(ctx)
	if err != nil || version < 4 {
		return 0, err
	}
	var sampleMax, eventMax int64
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM samples`).Scan(&sampleMax); err != nil {
		return 0, fmt.Errorf("store: max sample seq: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM events`).Scan(&eventMax); err != nil {
		return 0, fmt.Errorf("store: max event seq: %w", err)
	}
	if eventMax > sampleMax {
		sampleMax = eventMax
	}
	if sampleMax < 0 {
		return 0, nil
	}
	return uint64(sampleMax), nil
}
