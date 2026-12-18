package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// Sample is one stored probe result.
type Sample struct {
	At        time.Time `json:"at"`
	Layer     string    `json:"layer"`
	Role      string    `json:"role"`
	Proto     string    `json:"proto"`
	Target    string    `json:"target,omitempty"`
	OK        bool      `json:"ok"`
	LatencyMs float64   `json:"latency_ms,omitempty"`
	Class     string    `json:"class,omitempty"`
	Error     string    `json:"error,omitempty"`
	Iface     string    `json:"iface,omitempty"`
}

// Network is a network identity LastGasp has seen: interface + gateway + SSID.
type Network struct {
	Identity   string    `json:"identity"`
	Iface      string    `json:"iface"`
	GatewayIP  string    `json:"gateway_ip,omitempty"`
	GatewayMAC string    `json:"gateway_mac,omitempty"`
	SSID       string    `json:"ssid,omitempty"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
}

// RecentSamples returns the newest samples first.
func (s *Store) RecentSamples(ctx context.Context, limit int) ([]Sample, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT at, layer, role, proto, target, ok,
		latency_ms, class, error, iface FROM samples ORDER BY at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Sample
	for rows.Next() {
		var (
			r  Sample
			at int64
			ok int
		)
		if err := rows.Scan(&at, &r.Layer, &r.Role, &r.Proto, &r.Target, &ok,
			&r.LatencyMs, &r.Class, &r.Error, &r.Iface); err != nil {
			return nil, err
		}
		r.At = time.UnixMilli(at).UTC()
		r.OK = ok != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

// SamplesBetween returns samples whose timestamp is in [since, until],
// ascending by time. A zero until is clamped to now. It works on a read-only
// store because it never writes.
func (s *Store) SamplesBetween(ctx context.Context, since, until time.Time) ([]Sample, error) {
	if until.IsZero() {
		until = time.Now()
	}
	rows, err := s.db.QueryContext(ctx, `SELECT at, layer, role, proto, target, ok,
		latency_ms, class, error, iface FROM samples
		WHERE at >= ? AND at <= ? ORDER BY at, id LIMIT ?`,
		since.UnixMilli(), until.UnixMilli(), maxBetweenRows)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Sample
	for rows.Next() {
		var (
			r  Sample
			at int64
			ok int
		)
		if err := rows.Scan(&at, &r.Layer, &r.Role, &r.Proto, &r.Target, &ok,
			&r.LatencyMs, &r.Class, &r.Error, &r.Iface); err != nil {
			return nil, err
		}
		r.At = time.UnixMilli(at).UTC()
		r.OK = ok != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

// maxBetweenRows caps a range query so a huge database cannot turn one API
// call into an unbounded scan.
const maxBetweenRows = 200000

// EventsBetween returns timeline events whose timestamp is in [since, until],
// ascending by time. A zero until is clamped to now.
func (s *Store) EventsBetween(ctx context.Context, since, until time.Time) ([]TimelineEvent, error) {
	if until.IsZero() {
		until = time.Now()
	}
	rows, err := s.db.QueryContext(ctx, `SELECT at, layer, kind, iface, data FROM events
		WHERE at >= ? AND at <= ? ORDER BY at, id LIMIT ?`,
		since.UnixMilli(), until.UnixMilli(), maxBetweenRows)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TimelineEvent
	for rows.Next() {
		var (
			r  TimelineEvent
			at int64
			d  string
		)
		if err := rows.Scan(&at, &r.Layer, &r.Kind, &r.Iface, &d); err != nil {
			return nil, err
		}
		r.At = time.UnixMilli(at).UTC()
		if d != "" {
			r.Data = json.RawMessage(d)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CountSamples counts samples at or after since.
func (s *Store) CountSamples(ctx context.Context, since time.Time) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM samples WHERE at >= ?`, since.UnixMilli()).Scan(&n)
	return n, err
}

// TimelineEvent is one stored state change (everything that is not a probe).
type TimelineEvent struct {
	At    time.Time       `json:"at"`
	Layer string          `json:"layer"`
	Kind  string          `json:"kind"`
	Iface string          `json:"iface,omitempty"`
	Data  json.RawMessage `json:"data,omitempty"`
}

// RecentEvents returns the newest timeline events first.
func (s *Store) RecentEvents(ctx context.Context, limit int) ([]TimelineEvent, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT at, layer, kind, iface, data FROM events
		ORDER BY at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TimelineEvent
	for rows.Next() {
		var (
			r  TimelineEvent
			at int64
			d  string
		)
		if err := rows.Scan(&at, &r.Layer, &r.Kind, &r.Iface, &d); err != nil {
			return nil, err
		}
		r.At = time.UnixMilli(at).UTC()
		if d != "" {
			r.Data = json.RawMessage(d)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CountEvents counts timeline events at or after since.
func (s *Store) CountEvents(ctx context.Context, since time.Time) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM events WHERE at >= ?`, since.UnixMilli()).Scan(&n)
	return n, err
}

// LayerCount summarizes one layer's samples in a window.
type LayerCount struct {
	Layer string `json:"layer"`
	Total int64  `json:"total"`
	OK    int64  `json:"ok"`
}

// LayerCounts groups samples by layer since a point in time.
func (s *Store) LayerCounts(ctx context.Context, since time.Time) ([]LayerCount, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT layer, COUNT(*), SUM(ok) FROM samples
		WHERE at >= ? GROUP BY layer ORDER BY layer`, since.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LayerCount
	for rows.Next() {
		var lc LayerCount
		if err := rows.Scan(&lc.Layer, &lc.Total, &lc.OK); err != nil {
			return nil, err
		}
		out = append(out, lc)
	}
	return out, rows.Err()
}

// LastSampleAt reports the timestamp of the newest sample.
func (s *Store) LastSampleAt(ctx context.Context) (time.Time, bool, error) {
	var at sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT MAX(at) FROM samples`).Scan(&at); err != nil {
		return time.Time{}, false, err
	}
	if !at.Valid {
		return time.Time{}, false, nil
	}
	return time.UnixMilli(at.Int64).UTC(), true, nil
}

// ObserveNetwork records that this network identity was in use at at. The
// identity is deliberately stable across DHCP renewals: interface + gateway
// MAC + SSID, falling back to the gateway IP when no MAC is known.
func (s *Store) ObserveNetwork(ctx context.Context, at time.Time, iface, gatewayIP, gatewayMAC, ssid string) (string, error) {
	if s.readOnly {
		return "", fmt.Errorf("store: read-only")
	}
	identity := networkIdentity(iface, gatewayIP, gatewayMAC, ssid)
	ms := at.UnixMilli()
	_, err := s.db.ExecContext(ctx, `INSERT INTO networks
		(identity, iface, gateway_ip, gateway_mac, ssid, first_seen, last_seen)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(identity) DO UPDATE SET
			iface = excluded.iface,
			gateway_ip = excluded.gateway_ip,
			gateway_mac = excluded.gateway_mac,
			ssid = excluded.ssid,
			last_seen = excluded.last_seen`,
		identity, iface, gatewayIP, gatewayMAC, ssid, ms, ms)
	if err != nil {
		return "", fmt.Errorf("store: observe network: %w", err)
	}
	return identity, nil
}

func networkIdentity(iface, gatewayIP, gatewayMAC, ssid string) string {
	id := iface
	switch {
	case gatewayMAC != "":
		id += "|" + gatewayMAC
	case gatewayIP != "":
		id += "|" + gatewayIP
	}
	if ssid != "" {
		id += "|" + ssid
	}
	return id
}

// Networks lists known network identities, newest activity first.
func (s *Store) Networks(ctx context.Context, limit int) ([]Network, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT identity, iface, gateway_ip, gateway_mac, ssid,
		first_seen, last_seen FROM networks ORDER BY last_seen DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Network
	for rows.Next() {
		var (
			n     Network
			first int64
			last  int64
		)
		if err := rows.Scan(&n.Identity, &n.Iface, &n.GatewayIP, &n.GatewayMAC, &n.SSID, &first, &last); err != nil {
			return nil, err
		}
		n.FirstSeen = time.UnixMilli(first).UTC()
		n.LastSeen = time.UnixMilli(last).UTC()
		out = append(out, n)
	}
	return out, rows.Err()
}
