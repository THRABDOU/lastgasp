// Package api is LastGasp's localhost read-only API: a small, stable surface
// for `lastgasp status`, scripts and the web UI. It has no write endpoints.
//
// In its default form (Handler) it is the JSON-only surface of Phase 2. With
// Options it also serves the embedded UI, the timeline, per-incident replay
// and bundle export, and an SSE stream — always behind a token, a loopback
// Host check and an Origin check so a web page cannot reach it.
package api

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lanpus/lastgasp/internal/bundle"
	"github.com/lanpus/lastgasp/internal/capture"
	"github.com/lanpus/lastgasp/internal/daemon"
	"github.com/lanpus/lastgasp/internal/event"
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
	SamplesBetween(ctx context.Context, since, until time.Time) ([]store.Sample, error)
	EventsBetween(ctx context.Context, since, until time.Time) ([]store.TimelineEvent, error)
	IncidentEvidence(ctx context.Context, inc store.Incident) ([]event.Event, error)
	EvidenceForIncident(ctx context.Context, id string) ([]store.Evidence, error)
}

// Options turns the JSON-only handler into the full UI handler.
//
// The zero Options is the Phase 2 handler: no Host/Origin/token checks, no
// UI, no SSE. That keeps `Handler(src)` (and every existing test and CLI
// caller) behaving exactly as before.
type Options struct {
	// Token is the UI/API token. When UI or Token is set the handler runs in
	// UI mode: loopback Host and Origin checks apply to every request, and
	// the UI, SSE, timeline, replay and bundle routes require the token.
	Token string
	// UI is the embedded web app (index.html plus assets/, at its root).
	UI fs.FS
	// Export builds a .gasp bundle for one incident. redact removes
	// identifying information. A nil Export answers 501 on /bundle.
	Export func(ctx context.Context, id string, redact bool) ([]byte, error)
	// StreamInterval is the SSE heartbeat period. Default 2s.
	StreamInterval time.Duration

	now func() time.Time // test hook; nil means time.Now
}

const (
	defaultLimit = 50
	maxLimit     = 500

	// replayPacketCap bounds the packet list of a replay response.
	replayPacketCap = 2000
	// timelineBuckets is the most points one series may have.
	timelineBuckets = 720
	// maxTimelineSpan is the longest range the timeline endpoint serves.
	maxTimelineSpan = 31 * 24 * time.Hour
	// defaultTimelineSpan is the default window when since is omitted.
	defaultTimelineSpan = 24 * time.Hour
	// defaultStreamInterval is the SSE heartbeat when Options leaves it zero.
	defaultStreamInterval = 2 * time.Second
	// defaultReplayWindow is the packet context around a scrubbed moment.
	defaultReplayWindow = 30 * time.Second
)

// indexCSP is the Content-Security-Policy of the embedded UI: same-origin
// only, no inline script, no framing, no external fetches.
const indexCSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"

// Handler returns the JSON-only HTTP handler for the API (Phase 2 behaviour).
func Handler(src Source) http.Handler {
	return NewHandler(src, Options{})
}

// NewHandler returns the API handler configured by opts.
func NewHandler(src Source, opts Options) http.Handler {
	if opts.StreamInterval <= 0 {
		opts.StreamInterval = defaultStreamInterval
	}
	if opts.now == nil {
		opts.now = time.Now
	}
	h := &handler{
		src:    src,
		opts:   opts,
		uiMode: opts.UI != nil || opts.Token != "",
	}
	return http.HandlerFunc(h.serveHTTP)
}

type handler struct {
	src    Source
	opts   Options
	uiMode bool
}

func (h *handler) now() time.Time { return h.opts.now() }

func (h *handler) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if h.uiMode {
		// DNS-rebinding and CSRF defence: only loopback names are served, and
		// a present Origin must be a plain-http loopback origin.
		if !loopbackHost(r.Host) {
			writeError(w, http.StatusForbidden, fmt.Sprintf("refusing request for Host %q: only loopback hosts are served", r.Host))
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && !loopbackOrigin(origin) {
			writeError(w, http.StatusForbidden, fmt.Sprintf("refusing cross-origin request from %q", origin))
			return
		}
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "the API is read-only; use GET")
		return
	}

	path := r.URL.Path
	if h.uiMode && h.needsToken(path) && !h.tokenOK(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		if strings.HasPrefix(path, "/v1/") {
			writeError(w, http.StatusUnauthorized, "unauthorized: a token is required (pass ?token=, X-LastGasp-Token or Authorization: Bearer)")
		} else {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("unauthorized: a token is required (open the URL printed by `lastgasp serve`, which carries ?token=)\n"))
		}
		return
	}

	ctx := r.Context()
	switch {
	case path == "/healthz":
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "schema": "lastgasp.health.v1"})

	case path == "/":
		h.serveIndex(w, r)
		return

	case strings.HasPrefix(path, "/assets/"):
		h.serveAsset(w, r, strings.TrimPrefix(path, "/assets/"))
		return

	case path == "/v1/status":
		writeJSON(w, http.StatusOK, h.src.Status(ctx))

	case path == "/v1/samples":
		limit, err := limitParam(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		rows, err := h.src.RecentSamples(ctx, limit)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"schema": "lastgasp.samples.v1", "count": len(rows), "samples": rows,
		})

	case path == "/v1/events":
		limit, err := limitParam(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		rows, err := h.src.RecentEvents(ctx, limit)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"schema": "lastgasp.events.v1", "count": len(rows), "events": rows,
		})

	case path == "/v1/networks":
		limit, err := limitParam(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		rows, err := h.src.Networks(ctx, limit)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"schema": "lastgasp.networks.v1", "count": len(rows), "networks": rows,
		})

	case path == "/v1/incidents":
		limit, err := limitParam(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		rows, err := h.src.Incidents(ctx, limit)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"schema": "lastgasp.incidents.v1", "count": len(rows), "incidents": rows,
		})

	case path == "/v1/coverage":
		since := h.now().Add(-24 * time.Hour)
		if v := r.URL.Query().Get("since"); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				writeError(w, http.StatusBadRequest, "since must be RFC3339, for example 2026-12-17T00:00:00Z")
				return
			}
			since = t
		}
		rows, err := h.src.CoverageSince(ctx, since)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"schema": "lastgasp.coverage.v1", "since": since.UTC(), "count": len(rows), "coverage": rows,
		})

	case path == "/v1/timeline":
		h.serveTimeline(w, r)

	case path == "/v1/stream":
		h.serveStream(w, r)

	default:
		if id, action, ok := incidentSubroute(path); ok {
			switch action {
			case "replay":
				h.serveReplay(w, r, id)
			case "bundle":
				h.serveBundle(w, r, id)
			}
			return
		}
		if id, ok := incidentID(path); ok {
			inc, found, err := h.src.IncidentByID(ctx, id)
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
		if strings.HasPrefix(path, "/v1/") {
			writeError(w, http.StatusNotFound, fmt.Sprintf("no such endpoint %q", path))
			return
		}
		// Any other path is a UI route: hash routing means the browser only
		// ever asks for "/", but this also serves a deep link with the token.
		h.serveIndex(w, r)
	}
}

// --- UI mode: host, origin and token -----------------------------------------

// loopbackHost reports whether a Host header names a loopback host. The port
// is ignored: 127.0.0.1:8787, localhost, [::1]:8787 and any 127.x.y.z pass.
func loopbackHost(hostHeader string) bool {
	host := strings.TrimSpace(hostHeader)
	if host == "" {
		return false
	}
	if h, _, err := splitHostPortLoose(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// splitHostPortLoose splits "host:port" without requiring a numeric port.
func splitHostPortLoose(hostport string) (host, port string, err error) {
	if strings.HasPrefix(hostport, "[") {
		end := strings.Index(hostport, "]")
		if end < 0 {
			return "", "", errors.New("missing ]")
		}
		host = hostport[1:end]
		rest := hostport[end+1:]
		if strings.HasPrefix(rest, ":") {
			port = rest[1:]
		} else if rest != "" {
			return "", "", errors.New("unexpected text after ]")
		}
		return host, port, nil
	}
	if i := strings.LastIndex(hostport, ":"); i >= 0 {
		if strings.Count(hostport, ":") == 1 {
			return hostport[:i], hostport[i+1:], nil
		}
		// More than one colon and no brackets: a bare IPv6 literal.
		return hostport, "", nil
	}
	return hostport, "", nil
}

// loopbackOrigin reports whether an Origin header is http:// + loopback host.
func loopbackOrigin(origin string) bool {
	u, err := url.Parse(strings.TrimSpace(origin))
	if err != nil || u.Scheme != "http" || u.Host == "" || u.User != nil {
		return false
	}
	// Origin has no path/query; refuse anything that tries to smuggle one.
	if u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	return loopbackHost(u.Host)
}

// needsToken reports whether a request path requires the token in UI mode.
// The legacy JSON endpoints, /healthz and the built assets stay token-free so
// the CLI and the browser's first page load keep working.
func (h *handler) needsToken(path string) bool {
	switch {
	case path == "/healthz":
		return false
	case strings.HasPrefix(path, "/assets/"):
		return false
	case path == "/v1/stream", path == "/v1/timeline":
		return true
	case path == "/v1/status", path == "/v1/samples", path == "/v1/events",
		path == "/v1/networks", path == "/v1/coverage", path == "/v1/incidents":
		return false
	}
	if _, _, ok := incidentSubroute(path); ok {
		return true
	}
	if _, ok := incidentID(path); ok {
		return false
	}
	if strings.HasPrefix(path, "/v1/") {
		// Unknown API paths keep their 404 JSON, as before.
		return false
	}
	// "/" and every UI route require the token.
	return true
}

// tokenOK checks the request token against the configured one in constant
// time. It accepts Authorization: Bearer, X-LastGasp-Token and ?token=.
func (h *handler) tokenOK(r *http.Request) bool {
	if h.opts.Token == "" {
		return false
	}
	var got string
	if auth := r.Header.Get("Authorization"); auth != "" {
		const prefix = "bearer "
		if len(auth) > len(prefix) && strings.EqualFold(auth[:len(prefix)], prefix) {
			got = strings.TrimSpace(auth[len(prefix):])
		}
	}
	if got == "" {
		got = r.Header.Get("X-LastGasp-Token")
	}
	if got == "" {
		got = r.URL.Query().Get("token")
	}
	if got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(h.opts.Token)) == 1
}

// --- UI files -----------------------------------------------------------------

// serveIndex serves the embedded index.html with the security headers.
func (h *handler) serveIndex(w http.ResponseWriter, r *http.Request) {
	if h.opts.UI == nil {
		writeError(w, http.StatusNotFound, fmt.Sprintf("no such endpoint %q", r.URL.Path))
		return
	}
	data, err := fs.ReadFile(h.opts.UI, "index.html")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the UI is not embedded in this build")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", indexCSP)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

// serveAsset serves one embedded asset. Asset names come straight from the
// URL, so they are validated strictly: no separators, no dot-dot.
func (h *handler) serveAsset(w http.ResponseWriter, r *http.Request, name string) {
	if h.opts.UI == nil {
		writeError(w, http.StatusNotFound, fmt.Sprintf("no such endpoint %q", r.URL.Path))
		return
	}
	if !safeAssetName(name) {
		writeError(w, http.StatusBadRequest, "invalid asset name")
		return
	}
	data, err := fs.ReadFile(h.opts.UI, "assets/"+name)
	if err != nil {
		writeError(w, http.StatusNotFound, fmt.Sprintf("no such asset %q", name))
		return
	}
	w.Header().Set("Content-Type", assetContentType(name))
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

// safeAssetName accepts one flat file name with a conservative alphabet.
func safeAssetName(name string) bool {
	if name == "" || len(name) > 200 || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return false
	}
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.' || c == '-' || c == '_':
		default:
			return false
		}
	}
	return true
}

func assetContentType(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.HasSuffix(lower, ".js"), strings.HasSuffix(lower, ".mjs"):
		return "text/javascript; charset=utf-8"
	case strings.HasSuffix(lower, ".css"):
		return "text/css; charset=utf-8"
	case strings.HasSuffix(lower, ".svg"):
		return "image/svg+xml"
	case strings.HasSuffix(lower, ".woff2"):
		return "font/woff2"
	case strings.HasSuffix(lower, ".woff"):
		return "font/woff"
	case strings.HasSuffix(lower, ".png"):
		return "image/png"
	case strings.HasSuffix(lower, ".ico"):
		return "image/x-icon"
	case strings.HasSuffix(lower, ".json"), strings.HasSuffix(lower, ".map"):
		return "application/json; charset=utf-8"
	case strings.HasSuffix(lower, ".txt"):
		return "text/plain; charset=utf-8"
	default:
		return "application/octet-stream"
	}
}

// --- Timeline ------------------------------------------------------------------

// TimelinePoint is one time bucket of one probe series.
type TimelinePoint struct {
	At       time.Time `json:"at"`
	OK       int       `json:"ok"`
	Total    int       `json:"total"`
	Loss     float64   `json:"loss"`
	MedianMs float64   `json:"median_ms"`
	P95Ms    float64   `json:"p95_ms"`
	MaxMs    float64   `json:"max_ms"`
}

// TimelineSeries is one (layer, role, target, proto) series.
type TimelineSeries struct {
	Role    string          `json:"role"`
	Target  string          `json:"target"`
	Proto   string          `json:"proto"`
	BucketS int64           `json:"bucket_s"`
	Points  []TimelinePoint `json:"points"`
}

// TimelineLayer groups the series of one layer.
type TimelineLayer struct {
	Layer  string           `json:"layer"`
	Series []TimelineSeries `json:"series"`
}

// Timeline is the response of GET /v1/timeline.
type Timeline struct {
	Schema      string           `json:"schema"`
	Since       time.Time        `json:"since"`
	Until       time.Time        `json:"until"`
	GeneratedAt time.Time        `json:"generated_at"`
	Layers      []TimelineLayer  `json:"layers"`
	Coverage    []store.Coverage `json:"coverage"`
	Incidents   []store.Incident `json:"incidents"`
	CoverageGap []string         `json:"coverage_gap"`
}

// TimelineSchema tags the timeline document.
const TimelineSchema = "lastgasp.timeline.v1"

// parseTimelineWindow reads since/until (RFC3339) and applies the defaults:
// until = now, since = until - 24h.
func (h *handler) parseTimelineWindow(r *http.Request) (since, until time.Time, err error) {
	q := r.URL.Query()
	now := h.now().UTC()
	until = now
	if v := q.Get("until"); v != "" {
		until, err = time.Parse(time.RFC3339, v)
		if err != nil {
			return time.Time{}, time.Time{}, errors.New("until must be RFC3339, for example 2026-12-17T00:00:00Z")
		}
	}
	until = until.UTC()
	if v := q.Get("since"); v != "" {
		since, err = time.Parse(time.RFC3339, v)
		if err != nil {
			return time.Time{}, time.Time{}, errors.New("since must be RFC3339, for example 2026-12-17T00:00:00Z")
		}
		since = since.UTC()
	} else {
		since = until.Add(-defaultTimelineSpan)
	}
	if !since.Before(until) {
		return time.Time{}, time.Time{}, errors.New("since must be before until")
	}
	if until.Sub(since) > maxTimelineSpan {
		return time.Time{}, time.Time{}, fmt.Errorf("the range is longer than %d days; choose a shorter one", int(maxTimelineSpan/(24*time.Hour)))
	}
	return since, until, nil
}

// timelineBucket picks the bucket size so a range yields at most
// timelineBuckets points per series: ceil(span/720), at least one second.
func timelineBucket(span time.Duration) time.Duration {
	secs := int64(math.Ceil(span.Seconds() / float64(timelineBuckets)))
	if secs < 1 {
		secs = 1
	}
	return time.Duration(secs) * time.Second
}

func (h *handler) serveTimeline(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	since, until, err := h.parseTimelineWindow(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	samples, err := h.src.SamplesBetween(ctx, since, until)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cov, err := h.src.CoverageSince(ctx, since)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if cov == nil {
		cov = []store.Coverage{}
	}
	allInc, err := h.src.Incidents(ctx, maxLimit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	incidents := []store.Incident{}
	for _, inc := range allInc {
		if incidentOverlaps(inc, since, until) {
			incidents = append(incidents, inc)
		}
	}
	bucket := timelineBucket(until.Sub(since))
	bucketS := int64(bucket / time.Second)

	type seriesKey struct{ layer, role, target, proto string }
	type bucketAgg struct {
		ok    int
		total int
		okMs  []float64
		maxMs float64
		anyOK bool
	}
	aggs := map[seriesKey]map[int64]*bucketAgg{}
	order := map[string]bool{}
	for _, s := range samples {
		k := seriesKey{s.Layer, s.Role, s.Target, s.Proto}
		order[s.Layer] = true
		buckets := aggs[k]
		if buckets == nil {
			buckets = map[int64]*bucketAgg{}
			aggs[k] = buckets
		}
		bt := bucketStart(s.At, bucket)
		a := buckets[bt]
		if a == nil {
			a = &bucketAgg{}
			buckets[bt] = a
		}
		a.total++
		if s.OK {
			a.ok++
			if s.LatencyMs >= 0 {
				a.okMs = append(a.okMs, s.LatencyMs)
				if !a.anyOK || s.LatencyMs > a.maxMs {
					a.maxMs = s.LatencyMs
				}
				a.anyOK = true
			}
		}
	}

	// Order: layers in ladder order, then alphabetical; series by role,
	// target, proto. Deterministic output keeps the UI and tests stable.
	layerRank := func(l string) int {
		for i, name := range []string{"link", "address", "gateway", "internet", "dns", "app"} {
			if name == l {
				return i
			}
		}
		return 100
	}
	layerNames := make([]string, 0, len(order))
	for l := range order {
		layerNames = append(layerNames, l)
	}
	sort.Slice(layerNames, func(i, j int) bool {
		ri, rj := layerRank(layerNames[i]), layerRank(layerNames[j])
		if ri != rj {
			return ri < rj
		}
		return layerNames[i] < layerNames[j]
	})
	keys := make([]seriesKey, 0, len(aggs))
	for k := range aggs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.layer != b.layer {
			return layerRank(a.layer) < layerRank(b.layer) || (layerRank(a.layer) == layerRank(b.layer) && a.layer < b.layer)
		}
		if a.role != b.role {
			return a.role < b.role
		}
		if a.target != b.target {
			return a.target < b.target
		}
		return a.proto < b.proto
	})

	layers := make([]TimelineLayer, 0, len(layerNames))
	for _, l := range layerNames {
		tl := TimelineLayer{Layer: l, Series: []TimelineSeries{}}
		for _, k := range keys {
			if k.layer != l {
				continue
			}
			buckets := aggs[k]
			starts := make([]int64, 0, len(buckets))
			for bt := range buckets {
				starts = append(starts, bt)
			}
			sort.Slice(starts, func(i, j int) bool { return starts[i] < starts[j] })
			pts := make([]TimelinePoint, 0, len(starts))
			for _, bt := range starts {
				a := buckets[bt]
				p := TimelinePoint{At: time.Unix(bt, 0).UTC(), OK: a.ok, Total: a.total}
				if a.total > 0 {
					p.Loss = float64(a.total-a.ok) / float64(a.total)
				}
				if len(a.okMs) > 0 {
					sorted := append([]float64(nil), a.okMs...)
					sort.Float64s(sorted)
					p.MedianMs = median(sorted)
					p.P95Ms = nearestRank(sorted, 0.95)
					p.MaxMs = a.maxMs
				}
				pts = append(pts, p)
			}
			tl.Series = append(tl.Series, TimelineSeries{
				Role: k.role, Target: k.target, Proto: k.proto, BucketS: bucketS, Points: pts,
			})
		}
		layers = append(layers, tl)
	}

	writeJSON(w, http.StatusOK, Timeline{
		Schema:      TimelineSchema,
		Since:       since,
		Until:       until,
		GeneratedAt: h.now().UTC(),
		Layers:      layers,
		Coverage:    cov,
		Incidents:   incidents,
		CoverageGap: coverageGaps(cov, since, until),
	})
}

// bucketStart floors t to the start of its bucket.
func bucketStart(t time.Time, bucket time.Duration) int64 {
	secs := int64(bucket / time.Second)
	u := t.Unix()
	rem := u % secs
	if rem < 0 {
		rem += secs
	}
	return u - rem
}

// median returns the middle value (mean of the two middle values for an even
// count) of an ascending slice.
func median(sorted []float64) float64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	if n%2 == 1 {
		return sorted[n/2]
	}
	return (sorted[n/2-1] + sorted[n/2]) / 2
}

// nearestRank returns the p-quantile (0 < p <= 1) of an ascending slice.
func nearestRank(sorted []float64, p float64) float64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	rank := int(math.Ceil(p * float64(n)))
	if rank < 1 {
		rank = 1
	}
	if rank > n {
		rank = n
	}
	return sorted[rank-1]
}

// incidentOverlaps reports whether an incident touches the [since, until]
// window. An incident with no end is still open and counts as reaching until.
func incidentOverlaps(inc store.Incident, since, until time.Time) bool {
	if inc.StartedAt.After(until) {
		return false
	}
	end := inc.EndedAt
	if end.IsZero() {
		end = inc.ClosedAt
	}
	if end.IsZero() {
		return true
	}
	return !end.Before(since)
}

// coverageGaps lists the stretches of [since, until] that were provably not
// watched: explicit not-watching rows and uncovered time between rows.
func coverageGaps(cov []store.Coverage, since, until time.Time) []string {
	out := []string{}
	rows := append([]store.Coverage(nil), cov...)
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].StartedAt.Before(rows[j].StartedAt) })
	cursor := since
	add := func(from, to time.Time, reason string) {
		if !to.After(from) {
			return
		}
		if reason == "" {
			reason = "not watching"
		}
		out = append(out, fmt.Sprintf("%s to %s: %s", from.UTC().Format(time.RFC3339), to.UTC().Format(time.RFC3339), reason))
	}
	for _, c := range rows {
		start, end := c.StartedAt, c.EndedAt
		if end.IsZero() || end.After(until) {
			end = until
		}
		if start.Before(since) {
			start = since
		}
		if !end.After(start) {
			continue
		}
		if start.After(cursor) {
			add(cursor, start, "no coverage recorded")
		}
		if !c.Watching {
			add(start, end, c.Reason)
		}
		if end.After(cursor) {
			cursor = end
		}
	}
	if cursor.Before(until) {
		add(cursor, until, "no coverage recorded")
	}
	return out
}

// --- Replay --------------------------------------------------------------------

// Replay is the response of GET /v1/incidents/<id>/replay.
type Replay struct {
	Schema           string                  `json:"schema"`
	IncidentID       string                  `json:"incident_id"`
	StatesAt         time.Time               `json:"states_at"`
	Steps            []bundle.Step           `json:"steps"`
	States           []bundle.LayerState     `json:"states"`
	Packets          []capture.PacketSummary `json:"packets"`
	HasCapture       bool                    `json:"has_capture"`
	PacketsTruncated bool                    `json:"packets_truncated"`
	Notes            []string                `json:"notes"`
}

// ReplaySchema tags the replay document.
const ReplaySchema = "lastgasp.replay.v1"

func (h *handler) serveReplay(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	q := r.URL.Query()
	inc, found, err := h.src.IncidentByID(ctx, id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, fmt.Sprintf("no such incident %q", id))
		return
	}

	var statesAt time.Time
	if v := q.Get("at"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "at must be RFC3339, for example 2026-12-17T12:00:00Z")
			return
		}
		statesAt = t.UTC()
	}
	window := defaultReplayWindow
	if v := q.Get("window"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			writeError(w, http.StatusBadRequest, "window must be a positive duration, for example 30s")
			return
		}
		window = d
	}

	events, err := h.src.IncidentEvidence(ctx, inc)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	notes := []string{}
	var pkts []capture.Packet
	hasCapture := false
	evidenceRows, err := h.src.EvidenceForIncident(ctx, id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sawCaptureRow := false
	for _, ev := range evidenceRows {
		if ev.Kind != store.EvidenceCapture {
			continue
		}
		sawCaptureRow = true
		data, err := os.ReadFile(ev.Path)
		if err != nil {
			notes = append(notes, fmt.Sprintf("the capture file %s could not be read: %v", ev.Path, err))
			continue
		}
		parsed, err := capture.ReadPcapng(bytes.NewReader(data))
		if err != nil {
			notes = append(notes, fmt.Sprintf("the capture file %s could not be read: %v", ev.Path, err))
			continue
		}
		pkts = parsed
		hasCapture = true
		if ev.Truncated {
			notes = append(notes, "the capture was cut: "+ev.CutNote)
		}
		break
	}
	if !sawCaptureRow {
		notes = append(notes, "no packets were captured for this incident")
	}

	b := &bundle.Bundle{Incident: inc, Events: events, Packets: pkts, HasCapture: hasCapture}
	rep := bundle.NewReplay(b)

	if statesAt.IsZero() {
		// Default: the incident's end (or close, or start if still open);
		// fall back to the latest evidence moment when the row has no times.
		switch {
		case !inc.EndedAt.IsZero():
			statesAt = inc.EndedAt
		case !inc.ClosedAt.IsZero():
			statesAt = inc.ClosedAt
		case !inc.StartedAt.IsZero():
			statesAt = inc.StartedAt
		case !rep.To.IsZero():
			statesAt = rep.To
		default:
			statesAt = h.now().UTC()
		}
	}

	selected := pkts
	truncated := false
	if q.Get("packets") == "all" {
		// Every captured packet, oldest first.
	} else {
		selected = rep.PacketsAround(statesAt, window)
	}
	if len(selected) > replayPacketCap {
		selected = selected[:replayPacketCap]
		truncated = true
	}
	summaries := make([]capture.PacketSummary, 0, len(selected))
	for _, p := range selected {
		summaries = append(summaries, capture.Summarize(p))
	}

	steps := rep.Steps()
	if steps == nil {
		steps = []bundle.Step{}
	}
	writeJSON(w, http.StatusOK, Replay{
		Schema:           ReplaySchema,
		IncidentID:       id,
		StatesAt:         statesAt.UTC(),
		Steps:            steps,
		States:           rep.StatesAt(statesAt),
		Packets:          summaries,
		HasCapture:       hasCapture,
		PacketsTruncated: truncated,
		Notes:            notes,
	})
}

// --- Bundle export -------------------------------------------------------------

func (h *handler) serveBundle(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	if h.opts.Export == nil {
		writeError(w, http.StatusNotImplemented, "bundle export is not available on this server")
		return
	}
	redact := false
	if v := r.URL.Query().Get("redact"); v != "" {
		switch strings.ToLower(v) {
		case "1", "true", "yes":
			redact = true
		case "0", "false", "no":
			redact = false
		default:
			writeError(w, http.StatusBadRequest, "redact must be 1 or 0")
			return
		}
	}
	data, err := h.opts.Export(ctx, id, redact)
	if err != nil {
		if errors.Is(err, store.ErrNoIncident) {
			writeError(w, http.StatusNotFound, fmt.Sprintf("no such incident %q", id))
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	name := "lastgasp-" + bundleFilenamePart(id)
	if redact {
		name += "-redacted"
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name+".gasp"))
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

// bundleFilenamePart keeps an incident id safe inside a quoted filename.
func bundleFilenamePart(id string) string {
	var b strings.Builder
	for _, c := range id {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
			b.WriteRune(c)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "incident"
	}
	return b.String()
}

// --- SSE stream ----------------------------------------------------------------

// StreamEvent is the data of one SSE `event: status` message.
type StreamEvent struct {
	Schema           string        `json:"schema"`
	ServerTime       time.Time     `json:"server_time"`
	Status           daemon.Status `json:"status"`
	IncidentCount    int           `json:"incident_count"`
	LatestIncidentID string        `json:"latest_incident_id,omitempty"`
	LatestIncidentAt time.Time     `json:"latest_incident_at,omitzero"`
}

// StreamSchema tags the SSE status payload.
const StreamSchema = "lastgasp.stream.v1"

func (h *handler) serveStream(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// The server's WriteTimeout (15s in serve) must not kill a long-lived
	// stream: clear the write deadline for this response.
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	w.WriteHeader(http.StatusOK)
	flush := func() {
		if err := rc.Flush(); err != nil {
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		}
	}
	flush()

	send := func() bool {
		ctx := r.Context()
		st := h.src.Status(ctx)
		ev := StreamEvent{
			Schema:     StreamSchema,
			ServerTime: h.now().UTC(),
			Status:     st,
		}
		if st.Incidents != nil {
			ev.IncidentCount = st.Incidents.Total
		}
		if rows, err := h.src.Incidents(ctx, 1); err == nil && len(rows) > 0 {
			ev.LatestIncidentID = rows[0].ID
			ev.LatestIncidentAt = rows[0].StartedAt
			if st.Incidents == nil {
				ev.IncidentCount = len(rows)
			}
		}
		data, err := json.Marshal(ev)
		if err != nil {
			return false
		}
		if _, err := fmt.Fprintf(w, "event: status\ndata: %s\n\n", data); err != nil {
			return false
		}
		flush()
		return ctx.Err() == nil
	}

	if !send() {
		return
	}
	ticker := time.NewTicker(h.opts.StreamInterval)
	defer ticker.Stop()
	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !send() {
				return
			}
		}
	}
}

// --- helpers ---------------------------------------------------------------------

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

// incidentSubroute parses /v1/incidents/<id>/replay and /v1/incidents/<id>/bundle.
func incidentSubroute(path string) (id, action string, ok bool) {
	const prefix = "/v1/incidents/"
	if !strings.HasPrefix(path, prefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(path, prefix)
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[0] == "" {
		return "", "", false
	}
	if parts[1] != "replay" && parts[1] != "bundle" {
		return "", "", false
	}
	return parts[0], parts[1], true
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
