// Package api is LastGasp's localhost read-only JSON API: a small, stable
// surface for `lastgasp status`, scripts and the eventual UI. It has no write
// endpoints and no HTML. In Phase 2 it is a skeleton over the daemon's status
// and stored history.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lanpus/lastgasp/internal/daemon"
	"github.com/lanpus/lastgasp/internal/store"
)

// Source is the read access the API needs. *daemon.Daemon implements it.
type Source interface {
	Status(ctx context.Context) daemon.Status
	RecentSamples(ctx context.Context, limit int) ([]store.Sample, error)
	RecentEvents(ctx context.Context, limit int) ([]store.TimelineEvent, error)
	Networks(ctx context.Context, limit int) ([]store.Network, error)
	CoverageSince(ctx context.Context, since time.Time) ([]store.Coverage, error)
	Incidents(ctx context.Context, limit int) ([]store.Incident, error)
	IncidentByID(ctx context.Context, id string) (store.Incident, bool, error)
}

const (
	defaultLimit = 50
	maxLimit     = 500
)

// Handler returns the JSON-only HTTP handler for the API.
func Handler(src Source) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")

		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeError(w, http.StatusMethodNotAllowed, "the API is read-only; use GET")
			return
		}

		ctx := r.Context()
		switch r.URL.Path {
		case "/healthz":
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "schema": "lastgasp.health.v1"})

		case "/v1/status":
			writeJSON(w, http.StatusOK, src.Status(ctx))

		case "/v1/samples":
			limit, err := limitParam(r)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			rows, err := src.RecentSamples(ctx, limit)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"schema": "lastgasp.samples.v1", "count": len(rows), "samples": rows,
			})

		case "/v1/events":
			limit, err := limitParam(r)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			rows, err := src.RecentEvents(ctx, limit)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"schema": "lastgasp.events.v1", "count": len(rows), "events": rows,
			})

		case "/v1/networks":
			limit, err := limitParam(r)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			rows, err := src.Networks(ctx, limit)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"schema": "lastgasp.networks.v1", "count": len(rows), "networks": rows,
			})

		case "/v1/incidents":
			limit, err := limitParam(r)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			rows, err := src.Incidents(ctx, limit)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"schema": "lastgasp.incidents.v1", "count": len(rows), "incidents": rows,
			})

		case "/v1/coverage":
			since := time.Now().Add(-24 * time.Hour)
			if v := r.URL.Query().Get("since"); v != "" {
				t, err := time.Parse(time.RFC3339, v)
				if err != nil {
					writeError(w, http.StatusBadRequest, "since must be RFC3339, for example 2026-12-17T00:00:00Z")
					return
				}
				since = t
			}
			rows, err := src.CoverageSince(ctx, since)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"schema": "lastgasp.coverage.v1", "since": since.UTC(), "count": len(rows), "coverage": rows,
			})

		default:
			if id, ok := incidentID(r.URL.Path); ok {
				inc, found, err := src.IncidentByID(ctx, id)
				if err != nil {
					writeError(w, http.StatusInternalServerError, err.Error())
					return
				}
				if !found {
					writeError(w, http.StatusNotFound, fmt.Sprintf("no such incident %q", id))
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{
					"schema": "lastgasp.incident.v1", "incident": inc,
				})
				return
			}
			writeError(w, http.StatusNotFound, fmt.Sprintf("no such endpoint %q", r.URL.Path))
		}
	})
}

// incidentID extracts the id from /v1/incidents/<id>.
func incidentID(path string) (string, bool) {
	const prefix = "/v1/incidents/"
	if !strings.HasPrefix(path, prefix) {
		return "", false
	}
	id := strings.TrimPrefix(path, prefix)
	if id == "" || strings.Contains(id, "/") {
		return "", false
	}
	return id, true
}

func limitParam(r *http.Request) (int, error) {
	v := r.URL.Query().Get("limit")
	if v == "" {
		return defaultLimit, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return 0, errors.New("limit must be a positive integer")
	}
	if n > maxLimit {
		n = maxLimit
	}
	return n, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		http.Error(w, `{"error":"encode failed"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}
