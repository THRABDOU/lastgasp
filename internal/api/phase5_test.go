package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/lanpus/lastgasp/internal/capture"
	"github.com/lanpus/lastgasp/internal/daemon"
	"github.com/lanpus/lastgasp/internal/event"
	"github.com/lanpus/lastgasp/internal/store"
)

const testToken = "phase5-test-token-0123456789"

// testUI is a tiny stand-in for the built web app.
func testUI() fsT {
	return fstest.MapFS{
		"index.html":         &fstest.MapFile{Data: []byte("<!doctype html><html><body><div id=\"root\"></div></body></html>")},
		"assets/app-abc.js":  &fstest.MapFile{Data: []byte("console.log('lastgasp')")},
		"assets/app-abc.css": &fstest.MapFile{Data: []byte("body{margin:0}")},
		"assets/logo.svg":    &fstest.MapFile{Data: []byte("<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>")},
		"assets/font.woff2":  &fstest.MapFile{Data: []byte("wOF2")},
		"assets/shot.png":    &fstest.MapFile{Data: []byte("\x89PNG")},
	}
}

type fsT = fstest.MapFS

// uiOpts returns UI-mode options around src with a fixed clock.
func uiOpts(now time.Time) Options {
	return Options{
		Token:          testToken,
		UI:             testUI(),
		StreamInterval: 10 * time.Millisecond,
		now:            func() time.Time { return now },
	}
}

// uiReq builds a request the way a loopback browser would.
func uiReq(method, target string) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	req.Host = "127.0.0.1:8787"
	return req
}

func uiDo(t *testing.T, h http.Handler, req *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func withToken(req *http.Request) *http.Request {
	req.Header.Set("Authorization", "Bearer "+testToken)
	return req
}

// pcapngBytes builds a small pcapng file with one DNS frame per timestamp.
func pcapngBytes(t *testing.T, times ...time.Time) []byte {
	t.Helper()
	var pkts []capture.Packet
	for _, at := range times {
		frame := phase5DNSFrame("example.com", at)
		pkts = append(pkts, capture.Packet{At: at, Data: frame, OrigLen: len(frame), Iface: "eth0", Note: "dns"})
	}
	var buf bytes.Buffer
	if err := capture.WritePcapng(&buf, pkts, capture.PcapngOptions{Interface: "eth0"}); err != nil {
		t.Fatalf("WritePcapng: %v", err)
	}
	return buf.Bytes()
}

// phase5DNSFrame is an Ethernet/IPv4/UDP DNS query frame.
func phase5DNSFrame(name string, _ time.Time) []byte {
	q := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	for _, label := range strings.Split(name, ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0x00, 0x00, 0x01, 0x00, 0x01)
	udp := []byte{0xd4, 0x30, 0x00, 0x35, 0x00, byte(8 + len(q)), 0, 0}
	ip := make([]byte, 20)
	ip[0] = 0x45
	ip[2], ip[3] = byte((20+len(udp)+len(q))>>8), byte(20+len(udp)+len(q))
	ip[8] = 64
	ip[9] = 17
	copy(ip[12:16], []byte{192, 168, 1, 42})
	copy(ip[16:20], []byte{192, 168, 1, 1})
	payload := append(append(ip, udp...), q...)
	frame := make([]byte, 14+len(payload))
	copy(frame[0:6], []byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55})
	copy(frame[6:12], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	frame[12], frame[13] = 0x08, 0x00
	copy(frame[14:], payload)
	return frame
}

// --- 1. loopback Host and Origin checks -------------------------------------------

func TestPhase5LoopbackHostAndOrigin(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	h := NewHandler(newFake(), uiOpts(now))

	for _, host := range []string{"127.0.0.1:8787", "127.0.0.1", "localhost:8787", "localhost", "LOCALHOST", "[::1]:8787", "[::1]", "127.0.0.2:9000", "127.255.0.1"} {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.Host = host
		rec := uiDo(t, h, req)
		if rec.Code != http.StatusOK {
			t.Errorf("Host %q = %d, want 200: %s", host, rec.Code, rec.Body.String())
		}
	}
	for _, host := range []string{"evil.example", "evil.example:8787", "192.168.1.10:8787", "10.0.0.1", "127.0.0.1.evil.example", "localhost.evil.example", "evil-localhost", "[::2]:8787", "0.0.0.0:8787"} {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.Host = host
		rec := uiDo(t, h, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("Host %q = %d, want 403", host, rec.Code)
			continue
		}
		if m := decode(t, rec); m["error"] == nil {
			t.Errorf("Host %q 403 body has no error: %v", host, m)
		}
	}

	// The Host check applies to every path, even before the method check and
	// even on token-free endpoints.
	req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	req.Host = "evil.example"
	if rec := uiDo(t, h, req); rec.Code != http.StatusForbidden {
		t.Errorf("EVIL /v1/status = %d, want 403", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/?token="+testToken, nil)
	req.Host = "evil.example"
	if rec := uiDo(t, h, req); rec.Code != http.StatusForbidden {
		t.Errorf("evil Host on / with a valid token = %d, want 403", rec.Code)
	}

	// Origin: present and non-empty must be http:// + loopback.
	for _, origin := range []string{"http://127.0.0.1:8787", "http://localhost:5173", "http://[::1]:5173", "http://127.0.0.1"} {
		req := uiReq(http.MethodGet, "/healthz")
		req.Header.Set("Origin", origin)
		if rec := uiDo(t, h, req); rec.Code != http.StatusOK {
			t.Errorf("Origin %q = %d, want 200: %s", origin, rec.Code, rec.Body.String())
		}
	}
	for _, origin := range []string{"http://evil.example", "https://127.0.0.1:8787", "http://127.0.0.1.evil.example", "http://192.168.1.10", "null", "file://", "http://user@127.0.0.1:8787", "http://127.0.0.1:8787/path", "ftp://localhost"} {
		req := uiReq(http.MethodGet, "/healthz")
		req.Header.Set("Origin", origin)
		if rec := uiDo(t, h, req); rec.Code != http.StatusForbidden {
			t.Errorf("Origin %q = %d, want 403", origin, rec.Code)
		}
	}
	// No Origin header at all (curl, CLI, same-origin navigation) is fine.
	if rec := uiDo(t, h, uiReq(http.MethodGet, "/healthz")); rec.Code != http.StatusOK {
		t.Errorf("no Origin = %d, want 200", rec.Code)
	}

	// Legacy Handler(src): no host, origin or token checks at all.
	legacy := Handler(newFake())
	req = httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	req.Host = "example.com" // what httptest sets, and what the old tests send
	req.Header.Set("Origin", "http://evil.example")
	if rec := uiDo(t, legacy, req); rec.Code != http.StatusOK {
		t.Errorf("legacy handler with foreign Host/Origin = %d, want 200", rec.Code)
	}
}

// --- 2. token ---------------------------------------------------------------------

func TestPhase5TokenRequired(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	h := NewHandler(newFake(), uiOpts(now))

	// Missing token on "/" is a 401 plain-text page.
	rec := uiDo(t, h, uiReq(http.MethodGet, "/"))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET / without token = %d, want 401", rec.Code)
	}
	if got := rec.Header().Get("WWW-Authenticate"); got != "Bearer" {
		t.Errorf("WWW-Authenticate = %q, want Bearer", got)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("401 content type = %q, want text/plain", ct)
	}
	if !strings.Contains(rec.Body.String(), "unauthorized") {
		t.Errorf("401 body = %q", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "<div") {
		t.Error("the UI was served without a token")
	}

	// A wrong token is refused on both the UI and the token-protected API.
	for name, set := range map[string]func(*http.Request){
		"bearer wrong": func(r *http.Request) { r.Header.Set("Authorization", "Bearer nope") },
		"header wrong": func(r *http.Request) { r.Header.Set("X-LastGasp-Token", "nope") },
		"query wrong":  func(r *http.Request) { r.URL.RawQuery = "token=nope" },
		"bearer empty": func(r *http.Request) { r.Header.Set("Authorization", "Bearer ") },
		"basic":        func(r *http.Request) { r.Header.Set("Authorization", "Basic "+testToken) },
	} {
		req := uiReq(http.MethodGet, "/v1/timeline")
		set(req)
		rec := uiDo(t, h, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: /v1/timeline = %d, want 401", name, rec.Code)
			continue
		}
		if rec.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Errorf("%s: missing WWW-Authenticate", name)
		}
		if m := decode(t, rec); !strings.Contains(fmt.Sprint(m["error"]), "unauthorized") {
			t.Errorf("%s: error body = %v", name, m)
		}
	}

	// Every accepted transport works: Authorization, X-LastGasp-Token, query.
	for name, set := range map[string]func(*http.Request){
		"bearer": func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+testToken) },
		"lower":  func(r *http.Request) { r.Header.Set("Authorization", "bearer "+testToken) },
		"header": func(r *http.Request) { r.Header.Set("X-LastGasp-Token", testToken) },
		"query":  func(r *http.Request) { r.URL.RawQuery = "token=" + testToken },
	} {
		req := uiReq(http.MethodGet, "/")
		set(req)
		rec := uiDo(t, h, req)
		if rec.Code != http.StatusOK {
			t.Errorf("%s: GET / = %d, want 200", name, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), `id="root"`) {
			t.Errorf("%s: body is not index.html", name)
		}
		req = uiReq(http.MethodGet, "/v1/timeline")
		set(req)
		if rec := uiDo(t, h, req); rec.Code != http.StatusOK {
			t.Errorf("%s: /v1/timeline = %d, want 200: %s", name, rec.Code, rec.Body.String())
		}
	}

	// Token-protected routes: UI routes and the new v1 routes.
	protected := []string{"/", "/index.html", "/timeline", "/incident/inc-1", "/v1/timeline", "/v1/incidents/inc-1766000000000-internet/replay", "/v1/incidents/inc-1766000000000-internet/bundle", "/v1/stream"}
	for _, path := range protected {
		rec := uiDo(t, h, uiReq(http.MethodGet, path))
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("GET %s without token = %d, want 401", path, rec.Code)
		}
		if rec.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Errorf("GET %s: missing WWW-Authenticate", path)
		}
	}

	// Token-free: health, assets, the legacy JSON endpoints and their 404s.
	free := []string{"/healthz", "/assets/app-abc.js", "/v1/status", "/v1/samples", "/v1/events", "/v1/networks", "/v1/coverage", "/v1/incidents", "/v1/incidents/inc-1766000000000-internet"}
	for _, path := range free {
		rec := uiDo(t, h, uiReq(http.MethodGet, path))
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s without token = %d, want 200: %s", path, rec.Code, rec.Body.String())
		}
	}
	if rec := uiDo(t, h, uiReq(http.MethodGet, "/v1/unknown")); rec.Code != http.StatusNotFound {
		t.Errorf("unknown /v1 path without token = %d, want 404", rec.Code)
	}

	// Read-only policy still holds in UI mode (after the host check).
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		rec := uiDo(t, h, withToken(uiReq(method, "/v1/status")))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s /v1/status in UI mode = %d, want 405", method, rec.Code)
		}
		if allow := rec.Header().Get("Allow"); !strings.Contains(allow, "GET") {
			t.Errorf("%s Allow = %q", method, allow)
		}
		rec = uiDo(t, h, withToken(uiReq(method, "/v1/timeline")))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s /v1/timeline = %d, want 405", method, rec.Code)
		}
		rec = uiDo(t, h, withToken(uiReq(method, "/")))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s / = %d, want 405", method, rec.Code)
		}
	}
}

// --- 3. static UI files -----------------------------------------------------------

func TestPhase5IndexHTMLAndCSP(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	h := NewHandler(newFake(), uiOpts(now))

	for _, path := range []string{"/", "/index.html", "/timeline", "/incident/anything"} {
		rec := uiDo(t, h, withToken(uiReq(http.MethodGet, path)))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", path, rec.Code, rec.Body.String())
		}
		if ct := rec.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
			t.Errorf("%s Content-Type = %q", path, ct)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("%s Cache-Control = %q, want no-store", path, cc)
		}
		csp := rec.Header().Get("Content-Security-Policy")
		for _, want := range []string{"default-src 'self'", "script-src 'self'", "style-src 'self'", "img-src 'self' data:", "connect-src 'self'", "base-uri 'none'", "frame-ancestors 'none'"} {
			if !strings.Contains(csp, want) {
				t.Errorf("%s CSP %q missing %q", path, csp, want)
			}
		}
		if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") || strings.Contains(csp, "http") {
			t.Errorf("%s CSP is weaker than same-origin: %q", path, csp)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("%s X-Content-Type-Options = %q", path, got)
		}
		if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
			t.Errorf("%s Referrer-Policy = %q", path, got)
		}
		if !strings.Contains(rec.Body.String(), `id="root"`) {
			t.Errorf("%s did not serve index.html", path)
		}
	}

	// HEAD returns headers without a body.
	rec := uiDo(t, h, withToken(uiReq(http.MethodHead, "/")))
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Errorf("HEAD / = %d with %d body bytes, want 200 and empty", rec.Code, rec.Body.Len())
	}
	if rec.Header().Get("Content-Security-Policy") == "" {
		t.Error("HEAD / is missing the CSP header")
	}

	// UI mode without an embedded UI: the token is checked, then 404 JSON.
	opts := uiOpts(now)
	opts.UI = nil
	h2 := NewHandler(newFake(), opts)
	if rec := uiDo(t, h2, uiReq(http.MethodGet, "/")); rec.Code != http.StatusUnauthorized {
		t.Errorf("no UI, no token: / = %d, want 401", rec.Code)
	}
	rec = uiDo(t, h2, withToken(uiReq(http.MethodGet, "/")))
	if rec.Code != http.StatusNotFound {
		t.Errorf("no UI with token: / = %d, want 404", rec.Code)
	}
	_ = decode(t, rec)
}

func TestPhase5Assets(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	h := NewHandler(newFake(), uiOpts(now))

	cases := []struct{ name, ctype, body string }{
		{"app-abc.js", "text/javascript; charset=utf-8", "console.log('lastgasp')"},
		{"app-abc.css", "text/css; charset=utf-8", "body{margin:0}"},
		{"logo.svg", "image/svg+xml", `<svg xmlns="http://www.w3.org/2000/svg"></svg>`},
		{"font.woff2", "font/woff2", "wOF2"},
		{"shot.png", "image/png", "\x89PNG"},
	}
	for _, tc := range cases {
		// Assets are served without a token: the browser loads them by URL.
		rec := uiDo(t, h, uiReq(http.MethodGet, "/assets/"+tc.name))
		if rec.Code != http.StatusOK {
			t.Errorf("GET /assets/%s = %d: %s", tc.name, rec.Code, rec.Body.String())
			continue
		}
		if got := rec.Header().Get("Content-Type"); got != tc.ctype {
			t.Errorf("%s Content-Type = %q, want %q", tc.name, got, tc.ctype)
		}
		if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "immutable") || !strings.Contains(cc, "max-age=") {
			t.Errorf("%s Cache-Control = %q, want immutable long cache", tc.name, cc)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("%s X-Content-Type-Options = %q", tc.name, got)
		}
		if rec.Body.String() != tc.body {
			t.Errorf("%s body = %q, want %q", tc.name, rec.Body.String(), tc.body)
		}
	}

	// Missing asset: 404 JSON, not index.html.
	rec := uiDo(t, h, uiReq(http.MethodGet, "/assets/missing.js"))
	if rec.Code != http.StatusNotFound {
		t.Errorf("missing asset = %d, want 404", rec.Code)
	}
	if m := decode(t, rec); m["error"] == nil {
		t.Errorf("missing asset body = %v", m)
	}

	// Traversal and odd names never reach the filesystem layer.
	for _, path := range []string{
		"/assets/../index.html",
		"/assets/%2e%2e/index.html",
		"/assets/..%2Findex.html",
		"/assets/..%5Cindex.html",
		"/assets/sub/app.js",
		"/assets/",
		"/assets/a%00b.js",
		"/assets/..",
	} {
		rec := uiDo(t, h, uiReq(http.MethodGet, path))
		if rec.Code == http.StatusOK {
			t.Errorf("GET %s = 200, want rejection", path)
		}
		if strings.Contains(rec.Body.String(), `id="root"`) || strings.Contains(rec.Body.String(), "console.log") {
			t.Errorf("GET %s leaked a file: %q", path, rec.Body.String())
		}
	}

	// Legacy Handler(src) has no assets at all.
	legacy := Handler(newFake())
	if rec := uiDo(t, legacy, uiReq(http.MethodGet, "/assets/app-abc.js")); rec.Code != http.StatusNotFound {
		t.Errorf("legacy /assets = %d, want 404", rec.Code)
	}
}

// --- 4. timeline ------------------------------------------------------------------

func TestTimelineBucket(t *testing.T) {
	cases := []struct {
		span time.Duration
		want time.Duration
	}{
		{time.Second, time.Second},
		{10 * time.Minute, time.Second},
		{time.Hour, 5 * time.Second},
		{6 * time.Hour, 30 * time.Second},
		{24 * time.Hour, 120 * time.Second},
		{7 * 24 * time.Hour, 840 * time.Second},
		{31 * 24 * time.Hour, 3720 * time.Second},
	}
	for _, tc := range cases {
		if got := timelineBucket(tc.span); got != tc.want {
			t.Errorf("timelineBucket(%v) = %v, want %v", tc.span, got, tc.want)
		}
	}
	for _, span := range []time.Duration{time.Second, 5 * time.Second, time.Hour, 6 * time.Hour, 24 * time.Hour, 7 * 24 * time.Hour, 31 * 24 * time.Hour} {
		got := timelineBucket(span)
		if n := int64((span + got - 1) / got); n > timelineBuckets+1 {
			t.Errorf("span %v with bucket %v gives %d buckets, want <= %d", span, got, n, timelineBuckets+1)
		}
	}
}

func newTimelineFake(now time.Time) *fakeSource {
	src := newFake()
	src.status.At = now
	src.incidents = []store.Incident{
		{ // overlaps the window
			ID: "inc-mid", Kind: store.KindOutage, Layer: "internet", Phase: store.IncidentRecovered,
			StartedAt: now.Add(-20 * time.Minute), EndedAt: now.Add(-15 * time.Minute),
			Verdict: json.RawMessage(`{"broken_layer":"internet","status":"broken"}`),
		},
		{ // older than the window
			ID: "inc-old", Kind: store.KindOutage, Layer: "link", Phase: store.IncidentRecovered,
			StartedAt: now.Add(-5 * time.Hour), EndedAt: now.Add(-4 * time.Hour),
		},
		{ // in the future relative to the window
			ID: "inc-future", Kind: store.KindOutage, Layer: "dns", Phase: store.IncidentRecovered,
			StartedAt: now.Add(time.Hour), EndedAt: now.Add(2 * time.Hour),
		},
		{ // open incident has no end and therefore overlaps until
			ID: "inc-open", Kind: store.KindDegradation, Layer: "dns", Phase: store.IncidentOpen,
			StartedAt: now.Add(-5 * time.Minute),
		},
		{ // ends exactly at since: boundary overlaps
			ID: "inc-edge", Kind: store.KindOutage, Layer: "gateway", Phase: store.IncidentRecovered,
			StartedAt: now.Add(-70 * time.Minute), EndedAt: now.Add(-1 * time.Hour),
		},
	}
	src.coverage = []store.Coverage{
		{ID: 1, StartedAt: now.Add(-2 * time.Hour), EndedAt: now.Add(-30 * time.Minute), Watching: true, Reason: "daemon start"},
		{ID: 2, StartedAt: now.Add(-30 * time.Minute), EndedAt: now.Add(-10 * time.Minute), Watching: false, Reason: "machine was suspended"},
		{ID: 3, StartedAt: now.Add(-10 * time.Minute), Watching: true, Reason: "resumed"},
	}
	bA := now.Add(-50 * time.Minute) // 11:10:00, a 5s bucket start
	bB := now.Add(-49 * time.Minute) // 11:11:00
	samples := []store.Sample{
		// internet series, bucket A: ok 10, 20, 30 and one failure.
		{At: bA.Add(1 * time.Second), Layer: "internet", Role: "internet", Proto: "tcp", Target: "1.1.1.1:443", OK: true, LatencyMs: 10},
		{At: bA.Add(2 * time.Second), Layer: "internet", Role: "internet", Proto: "tcp", Target: "1.1.1.1:443", OK: true, LatencyMs: 20},
		{At: bA.Add(3 * time.Second), Layer: "internet", Role: "internet", Proto: "tcp", Target: "1.1.1.1:443", OK: true, LatencyMs: 30},
		{At: bA.Add(4 * time.Second), Layer: "internet", Role: "internet", Proto: "tcp", Target: "1.1.1.1:443", OK: false, Class: "timeout"},
		// internet series, bucket B: ok 40 and 60.
		{At: bB.Add(1 * time.Second), Layer: "internet", Role: "internet", Proto: "tcp", Target: "1.1.1.1:443", OK: true, LatencyMs: 40},
		{At: bB.Add(2 * time.Second), Layer: "internet", Role: "internet", Proto: "tcp", Target: "1.1.1.1:443", OK: true, LatencyMs: 60},
		// gateway series, only in bucket A: ok 1.2, 1.4; an even count.
		{At: bA.Add(1 * time.Second), Layer: "gateway", Role: "gateway", Proto: "icmp", Target: "192.168.1.1", OK: true, LatencyMs: 1.2},
		{At: bA.Add(2 * time.Second), Layer: "gateway", Role: "gateway", Proto: "icmp", Target: "192.168.1.1", OK: true, LatencyMs: 1.4},
		// a second internet series (different target) with one failed-only bucket
		{At: bA.Add(5 * time.Second), Layer: "internet", Role: "internet", Proto: "tcp", Target: "8.8.8.8:443", OK: false, Class: "timeout"},
		// dns series, failed only, in bucket B
		{At: bB.Add(10 * time.Second), Layer: "dns", Role: "dns-configured", Proto: "dns-udp", Target: "192.168.1.1:53", OK: false, Class: "timeout"},
	}
	src.betweenSamples = samples
	return src
}

func TestPhase5Timeline(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	src := newTimelineFake(now)
	h := NewHandler(src, uiOpts(now))

	// Default window: until = now, since = until - 24h.
	rec := uiDo(t, h, withToken(uiReq(http.MethodGet, "/v1/timeline")))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/timeline = %d: %s", rec.Code, rec.Body.String())
	}
	if !src.lastSince.Equal(now.Add(-24*time.Hour)) || !src.lastBetweenUntil.Equal(now) {
		t.Errorf("default window = [%v, %v], want [now-24h, now]", src.lastSince, src.lastBetweenUntil)
	}

	// Explicit 1h window.
	since := now.Add(-time.Hour)
	target := fmt.Sprintf("/v1/timeline?since=%s&until=%s&token=%s", since.Format(time.RFC3339), now.Format(time.RFC3339), testToken)
	rec = uiDo(t, h, uiReq(http.MethodGet, target))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d: %s", target, rec.Code, rec.Body.String())
	}
	if !src.lastSince.Equal(since) || !src.lastBetweenUntil.Equal(now) {
		t.Errorf("window passed = [%v, %v], want [%v, %v]", src.lastSince, src.lastBetweenUntil, since, now)
	}
	var tl Timeline
	if err := json.Unmarshal(rec.Body.Bytes(), &tl); err != nil {
		t.Fatalf("decode timeline: %v", err)
	}
	if tl.Schema != "lastgasp.timeline.v1" {
		t.Errorf("schema = %q", tl.Schema)
	}
	if !tl.Since.Equal(since) || !tl.Until.Equal(now) || !tl.GeneratedAt.Equal(now) {
		t.Errorf("since/until/generated_at = %v / %v / %v", tl.Since, tl.Until, tl.GeneratedAt)
	}
	// Layers in ladder order: gateway before internet before dns. No link
	// layer because it has no samples.
	if len(tl.Layers) != 3 || tl.Layers[0].Layer != "gateway" || tl.Layers[1].Layer != "internet" || tl.Layers[2].Layer != "dns" {
		names := []string{}
		for _, l := range tl.Layers {
			names = append(names, l.Layer)
		}
		t.Fatalf("layer order = %v, want [gateway internet dns]", names)
	}

	gw := tl.Layers[0].Series
	if len(gw) != 1 || gw[0].Role != "gateway" || gw[0].Target != "192.168.1.1" || gw[0].Proto != "icmp" {
		t.Fatalf("gateway series = %+v", gw)
	}
	if gw[0].BucketS != 5 {
		t.Errorf("gateway bucket_s = %d, want 5 for a 1h window", gw[0].BucketS)
	}
	if len(gw[0].Points) != 1 {
		t.Fatalf("gateway points = %+v", gw[0].Points)
	}
	gp := gw[0].Points[0]
	if !gp.At.Equal(now.Add(-50*time.Minute)) || gp.OK != 2 || gp.Total != 2 || gp.Loss != 0 {
		t.Errorf("gateway point = %+v", gp)
	}
	if math.Abs(gp.MedianMs-1.3) > 1e-9 || gp.P95Ms != 1.4 || gp.MaxMs != 1.4 {
		t.Errorf("gateway latencies = median %v p95 %v max %v, want 1.3 1.4 1.4", gp.MedianMs, gp.P95Ms, gp.MaxMs)
	}

	in := tl.Layers[1].Series
	if len(in) != 2 {
		t.Fatalf("internet series = %d, want 2 (one per target)", len(in))
	}
	s1 := in[0]
	if s1.Target != "1.1.1.1:443" || len(s1.Points) != 2 {
		t.Fatalf("first internet series = %+v", s1)
	}
	pA, pB := s1.Points[0], s1.Points[1]
	if !pA.At.Equal(now.Add(-50*time.Minute)) || !pB.At.Equal(now.Add(-49*time.Minute)) {
		t.Errorf("bucket starts = %v, %v", pA.At, pB.At)
	}
	if pA.OK != 3 || pA.Total != 4 || pA.Loss != 0.25 {
		t.Errorf("bucket A counts = %+v, want ok 3 total 4 loss 0.25", pA)
	}
	if pA.MedianMs != 20 || pA.P95Ms != 30 || pA.MaxMs != 30 {
		t.Errorf("bucket A latencies = median %v p95 %v max %v, want 20 30 30", pA.MedianMs, pA.P95Ms, pA.MaxMs)
	}
	if pB.OK != 2 || pB.Total != 2 || pB.Loss != 0 {
		t.Errorf("bucket B counts = %+v", pB)
	}
	if pB.MedianMs != 50 || pB.P95Ms != 60 || pB.MaxMs != 60 {
		t.Errorf("bucket B latencies = median %v p95 %v max %v, want 50 60 60", pB.MedianMs, pB.P95Ms, pB.MaxMs)
	}
	// Failed-only bucket: loss 1, no latency, empty series are not invented.
	s2 := in[1]
	if s2.Target != "8.8.8.8:443" || len(s2.Points) != 1 {
		t.Fatalf("second internet series = %+v", s2)
	}
	if p := s2.Points[0]; p.OK != 0 || p.Total != 1 || p.Loss != 1 || p.MedianMs != 0 || p.P95Ms != 0 || p.MaxMs != 0 {
		t.Errorf("failed-only bucket = %+v, want loss 1 and zero latencies", p)
	}
	// dns: failed only.
	dns := tl.Layers[2].Series
	if len(dns) != 1 || dns[0].Role != "dns-configured" || len(dns[0].Points) != 1 || dns[0].Points[0].Loss != 1 {
		t.Errorf("dns series = %+v", dns)
	}

	// Coverage: passed through, a zero EndedAt stays zero (omitted), and the
	// not-watching interval shows up in coverage_gap.
	if len(tl.Coverage) != 3 {
		t.Fatalf("coverage rows = %d, want 3", len(tl.Coverage))
	}
	if tl.Coverage[0].EndedAt.IsZero() || tl.Coverage[1].Watching || !tl.Coverage[2].EndedAt.IsZero() || !tl.Coverage[2].Watching {
		t.Errorf("coverage = %+v", tl.Coverage)
	}
	var raw map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	covRaw := raw["coverage"].([]any)
	last := covRaw[2].(map[string]any)
	if _, has := last["ended_at"]; has {
		t.Errorf("open coverage row has an ended_at in JSON: %v", last)
	}
	if len(tl.CoverageGap) != 1 || !strings.Contains(tl.CoverageGap[0], "machine was suspended") {
		t.Errorf("coverage_gap = %v, want the suspend gap only", tl.CoverageGap)
	}
	if !strings.Contains(tl.CoverageGap[0], now.Add(-30*time.Minute).Format(time.RFC3339)) {
		t.Errorf("gap does not carry its bounds: %q", tl.CoverageGap[0])
	}

	// Incidents overlapping the window only: inc-mid, inc-open and the
	// boundary incident inc-edge. inc-old and inc-future are filtered out.
	gotInc := map[string]bool{}
	for _, inc := range tl.Incidents {
		gotInc[inc.ID] = true
	}
	if len(tl.Incidents) != 3 || !gotInc["inc-mid"] || !gotInc["inc-open"] || !gotInc["inc-edge"] {
		t.Errorf("incidents = %v, want inc-mid, inc-open, inc-edge", gotInc)
	}
	// The one overlapping incident row keeps its verdict.
	for _, inc := range tl.Incidents {
		if inc.ID == "inc-mid" && !strings.Contains(string(inc.Verdict), "broken_layer") {
			t.Errorf("incident verdict lost: %s", inc.Verdict)
		}
	}

	// Bad parameters are 400 with a readable error, never a 500.
	for _, q := range []string{
		"?since=yesterday",
		"?until=not-a-time",
		"?since=2026-12-17T12:00:00Z&until=2026-12-17T11:00:00Z",
		"?since=2026-12-17T12:00:00Z&until=2026-12-17T12:00:00Z",
		"?since=2026-11-01T00:00:00Z&until=2026-12-17T12:00:00Z", // > 31 days
	} {
		rec := uiDo(t, h, withToken(uiReq(http.MethodGet, "/v1/timeline"+q)))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("GET /v1/timeline%s = %d, want 400", q, rec.Code)
			continue
		}
		if m := decode(t, rec); m["error"] == nil {
			t.Errorf("GET /v1/timeline%s has no error message", q)
		}
	}

	// An empty result is still well-formed: [] not null.
	empty := &fakeSource{status: daemon.Status{Schema: daemon.StatusSchema}}
	he := NewHandler(empty, uiOpts(now))
	rec = uiDo(t, he, withToken(uiReq(http.MethodGet, "/v1/timeline")))
	if rec.Code != http.StatusOK {
		t.Fatalf("empty timeline = %d: %s", rec.Code, rec.Body.String())
	}
	var emptyRaw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &emptyRaw); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"layers", "coverage", "incidents", "coverage_gap"} {
		if strings.TrimSpace(string(emptyRaw[key])) == "null" {
			t.Errorf("empty timeline %s is null, want []", key)
		}
	}

	// A source error is a 500 with the error text.
	boom := newTimelineFake(now)
	boom.err = errors.New("disk on fire")
	hb := NewHandler(boom, uiOpts(now))
	rec = uiDo(t, hb, withToken(uiReq(http.MethodGet, "/v1/timeline")))
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("timeline with store error = %d, want 500", rec.Code)
	}
	if m := decode(t, rec); !strings.Contains(fmt.Sprint(m["error"]), "disk on fire") {
		t.Errorf("timeline error body = %v", m)
	}
}

// --- 5. replay --------------------------------------------------------------------

func newReplayFake(t *testing.T, now time.Time) (*fakeSource, string) {
	t.Helper()
	src := newFake()
	src.status.At = now
	inc := store.Incident{
		ID: "inc-replay", Kind: store.KindOutage, Layer: "link", Phase: store.IncidentRecovered,
		StartedAt: now.Add(-10 * time.Minute), EndedAt: now.Add(-5 * time.Minute),
		Verdict: json.RawMessage(`{"broken_layer":"link","status":"broken"}`),
	}
	src.incidents = []store.Incident{inc}
	src.evidenceEvents = []event.Event{
		{At: now.Add(-20 * time.Minute), Iface: "eth0", Layer: event.LayerLink, Kind: event.KindLinkState, Data: map[string]any{"up": true, "carrier": true}},
		{At: now.Add(-20 * time.Minute), Iface: "eth0", Layer: event.LayerAddress, Kind: event.KindAddressState, Data: map[string]any{"usable": []any{"192.168.1.42/24"}}},
		{At: now.Add(-10 * time.Minute), Iface: "eth0", Layer: event.LayerLink, Kind: event.KindLinkState, Data: map[string]any{"up": true, "carrier": false}},
		{At: now.Add(-9 * time.Minute), Iface: "eth0", Layer: event.LayerInternet, Kind: event.KindProbeFail, Data: map[string]any{"role": "internet", "proto": "tcp", "target": "1.1.1.1:443", "ok": false, "class": "timeout"}},
	}
	capPath := filepath.Join(t.TempDir(), "capture.pcapng")
	data := pcapngBytes(t,
		now.Add(-5*time.Minute-10*time.Second), // inside default window
		now.Add(-5*time.Minute-40*time.Second), // outside default window
		now.Add(-5*time.Minute+5*time.Second),  // inside default window
	)
	if err := os.WriteFile(capPath, data, 0o600); err != nil {
		t.Fatalf("write capture: %v", err)
	}
	src.evidence = []store.Evidence{{IncidentID: "inc-replay", Kind: store.EvidenceCapture, Path: capPath, Packets: 3}}
	return src, capPath
}

func TestPhase5Replay(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	src, capPath := newReplayFake(t, now)
	h := NewHandler(src, uiOpts(now))
	base := "/v1/incidents/inc-replay/replay"

	// Without ?at: states at the latest evidence, which is the incident end.
	rec := uiDo(t, h, withToken(uiReq(http.MethodGet, base)))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET replay = %d: %s", rec.Code, rec.Body.String())
	}
	var rep Replay
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatalf("decode replay: %v", err)
	}
	if rep.Schema != "lastgasp.replay.v1" || rep.IncidentID != "inc-replay" {
		t.Errorf("schema/incident = %q / %q", rep.Schema, rep.IncidentID)
	}
	if !rep.StatesAt.Equal(now.Add(-5 * time.Minute)) {
		t.Errorf("states_at = %v, want the incident end %v", rep.StatesAt, now.Add(-5*time.Minute))
	}
	if !rep.HasCapture || rep.PacketsTruncated {
		t.Errorf("has_capture/truncated = %v/%v, want true/false", rep.HasCapture, rep.PacketsTruncated)
	}
	if len(rep.Steps) != 4 {
		t.Errorf("steps = %d, want 4", len(rep.Steps))
	}
	if len(rep.States) != 6 {
		t.Errorf("states = %d, want the six ladder layers", len(rep.States))
	}
	// At the incident end: link down, address up, internet down, the rest
	// never seen before that moment.
	states := map[string]string{}
	for _, st := range rep.States {
		states[st.Layer] = st.State
	}
	for layer, want := range map[string]string{"link": "down", "address": "up", "gateway": "unknown", "internet": "down", "dns": "unknown", "app": "unknown"} {
		if states[layer] != want {
			t.Errorf("state[%s] = %q, want %q", layer, states[layer], want)
		}
	}
	// Default window is 30s around the incident end: two of three packets.
	if len(rep.Packets) != 2 {
		t.Fatalf("packets in default window = %d, want 2", len(rep.Packets))
	}
	for _, p := range rep.Packets {
		if p.Length == 0 || p.Kept == 0 || p.Frame.DNSNames == nil || len(p.Frame.DNSNames) != 1 || p.Frame.DNSNames[0] != "example.com" {
			t.Errorf("packet summary = %+v", p)
		}
	}
	if rep.Notes == nil {
		t.Error("notes is nil, want [] in JSON")
	}
	if got := rec.Body.String(); !strings.Contains(got, `"notes": []`) {
		t.Errorf("empty notes should serialize as []: %s", got)
	}

	// Scrub with ?at and a wider window.
	at := now.Add(-9 * time.Minute)
	rec = uiDo(t, h, withToken(uiReq(http.MethodGet, base+"?at="+at.Format(time.RFC3339)+"&window=60s")))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET replay?at = %d: %s", rec.Code, rec.Body.String())
	}
	rep = Replay{}
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if !rep.StatesAt.Equal(at) {
		t.Errorf("states_at = %v, want echoed %v", rep.StatesAt, at)
	}
	states = map[string]string{}
	for _, st := range rep.States {
		states[st.Layer] = st.State
	}
	if states["link"] != "down" || states["address"] != "up" || states["internet"] != "down" || states["gateway"] != "unknown" {
		t.Errorf("states at %v = %v", at, states)
	}
	// 60s window around now-9m reaches now-10m..now-8m: none of the packets
	// (which sit around now-5m).
	if len(rep.Packets) != 0 {
		t.Errorf("packets around %v = %d, want 0", at, len(rep.Packets))
	}

	// ?at at a moment inside the packet cluster with the default window.
	rec = uiDo(t, h, withToken(uiReq(http.MethodGet, base+"?at="+now.Add(-5*time.Minute).Format(time.RFC3339))))
	rep = Replay{}
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Packets) != 2 {
		t.Errorf("packets around incident end with default window = %d, want 2", len(rep.Packets))
	}

	// ?packets=all returns every captured packet.
	rec = uiDo(t, h, withToken(uiReq(http.MethodGet, base+"?packets=all")))
	rep = Replay{}
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Packets) != 3 || rep.PacketsTruncated {
		t.Errorf("packets=all = %d, truncated %v; want 3, false", len(rep.Packets), rep.PacketsTruncated)
	}

	// Unknown incident: 404. Bad ?at or ?window: 400.
	if rec := uiDo(t, h, withToken(uiReq(http.MethodGet, "/v1/incidents/nope/replay"))); rec.Code != http.StatusNotFound {
		t.Errorf("unknown incident replay = %d, want 404", rec.Code)
	}
	for _, q := range []string{"?at=yesterday", "?window=zero", "?window=-5s", "?window=5"} {
		if rec := uiDo(t, h, withToken(uiReq(http.MethodGet, base+q))); rec.Code != http.StatusBadRequest {
			t.Errorf("replay%s = %d, want 400", q, rec.Code)
		}
	}

	// A capture file that has gone missing is a note, not a 500.
	if err := os.Remove(capPath); err != nil {
		t.Fatal(err)
	}
	rec = uiDo(t, h, withToken(uiReq(http.MethodGet, base)))
	if rec.Code != http.StatusOK {
		t.Fatalf("replay with missing capture file = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	rep = Replay{}
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.HasCapture || len(rep.Packets) != 0 || len(rep.Notes) == 0 {
		t.Errorf("missing capture: has_capture %v, packets %d, notes %v", rep.HasCapture, len(rep.Packets), rep.Notes)
	}
	if !strings.Contains(strings.Join(rep.Notes, " "), "could not be read") {
		t.Errorf("missing-capture note = %v", rep.Notes)
	}

	// No evidence row at all: same tolerance, a note that nothing was captured.
	src2, _ := newReplayFake(t, now)
	src2.evidence = nil
	h2 := NewHandler(src2, uiOpts(now))
	rec = uiDo(t, h2, withToken(uiReq(http.MethodGet, base)))
	if rec.Code != http.StatusOK {
		t.Fatalf("replay with no evidence = %d, want 200", rec.Code)
	}
	rep = Replay{}
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.HasCapture || len(rep.Notes) == 0 || !strings.Contains(strings.Join(rep.Notes, " "), "no packets were captured") {
		t.Errorf("no-evidence replay: has_capture %v, notes %v", rep.HasCapture, rep.Notes)
	}
}

func TestPhase5ReplayTruncatesPackets(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	src, _ := newReplayFake(t, now)
	// 2005 packets in one pcapng file: the API caps the list at 2000.
	times := make([]time.Time, replayPacketCap+5)
	for i := range times {
		times[i] = now.Add(-5*time.Minute + time.Duration(i)*time.Millisecond)
	}
	capPath := filepath.Join(t.TempDir(), "big.pcapng")
	if err := os.WriteFile(capPath, pcapngBytes(t, times...), 0o600); err != nil {
		t.Fatal(err)
	}
	src.evidence = []store.Evidence{{IncidentID: "inc-replay", Kind: store.EvidenceCapture, Path: capPath, Packets: len(times)}}
	h := NewHandler(src, uiOpts(now))
	rec := uiDo(t, h, withToken(uiReq(http.MethodGet, "/v1/incidents/inc-replay/replay?packets=all")))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET replay packets=all = %d: %s", rec.Code, rec.Body.String())
	}
	var rep Replay
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Packets) != replayPacketCap || !rep.PacketsTruncated {
		t.Errorf("packets = %d truncated = %v, want %d and true", len(rep.Packets), rep.PacketsTruncated, replayPacketCap)
	}
}

// --- 6. bundle export -------------------------------------------------------------

func TestPhase5BundleExport(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	zipBytes := []byte("PK\x03\x04fake-zip-body")

	var calls []struct {
		id     string
		redact bool
	}
	var exportErr error
	opts := uiOpts(now)
	opts.Export = func(_ context.Context, id string, redact bool) ([]byte, error) {
		calls = append(calls, struct {
			id     string
			redact bool
		}{id, redact})
		if exportErr != nil {
			return nil, exportErr
		}
		return zipBytes, nil
	}
	h := NewHandler(newFake(), opts)
	base := "/v1/incidents/inc-1766000000000-internet/bundle"

	// No redact parameter: not redacted.
	rec := uiDo(t, h, withToken(uiReq(http.MethodGet, base)))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET bundle = %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/zip" {
		t.Errorf("Content-Type = %q, want application/zip", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); cd != `attachment; filename="lastgasp-inc-1766000000000-internet.gasp"` {
		t.Errorf("Content-Disposition = %q", cd)
	}
	if cl := rec.Header().Get("Content-Length"); cl != fmt.Sprint(len(zipBytes)) {
		t.Errorf("Content-Length = %q, want %d", cl, len(zipBytes))
	}
	if !bytes.Equal(rec.Body.Bytes(), zipBytes) {
		t.Errorf("bundle body = %q", rec.Body.Bytes())
	}

	// redact=1 forwards true and changes the filename.
	rec = uiDo(t, h, withToken(uiReq(http.MethodGet, base+"?redact=1")))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET bundle?redact=1 = %d: %s", rec.Code, rec.Body.String())
	}
	if cd := rec.Header().Get("Content-Disposition"); cd != `attachment; filename="lastgasp-inc-1766000000000-internet-redacted.gasp"` {
		t.Errorf("redacted Content-Disposition = %q", cd)
	}
	// redact=0 and redact=true behave as expected.
	uiDo(t, h, withToken(uiReq(http.MethodGet, base+"?redact=0")))
	uiDo(t, h, withToken(uiReq(http.MethodGet, base+"?redact=true")))
	if len(calls) != 4 {
		t.Fatalf("Export calls = %d, want 4", len(calls))
	}
	wantRedact := []bool{false, true, false, true}
	for i, c := range calls {
		if c.id != "inc-1766000000000-internet" || c.redact != wantRedact[i] {
			t.Errorf("Export call %d = %+v, want id inc-1766000000000-internet redact %v", i, c, wantRedact[i])
		}
	}
	// Bad redact value: 400, and Export is not called.
	if rec := uiDo(t, h, withToken(uiReq(http.MethodGet, base+"?redact=maybe"))); rec.Code != http.StatusBadRequest {
		t.Errorf("bundle?redact=maybe = %d, want 400", rec.Code)
	}
	if len(calls) != 4 {
		t.Errorf("Export was called for an invalid redact value")
	}

	// Missing incident maps to 404, any other error to 500.
	exportErr = fmt.Errorf("wrapped: %w", store.ErrNoIncident)
	rec = uiDo(t, h, withToken(uiReq(http.MethodGet, base)))
	if rec.Code != http.StatusNotFound {
		t.Errorf("bundle of unknown incident = %d, want 404", rec.Code)
	}
	exportErr = errors.New("disk on fire")
	rec = uiDo(t, h, withToken(uiReq(http.MethodGet, base)))
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("bundle with export error = %d, want 500", rec.Code)
	}
	if m := decode(t, rec); !strings.Contains(fmt.Sprint(m["error"]), "disk on fire") {
		t.Errorf("export error body = %v", m)
	}

	// HEAD returns headers only.
	exportErr = nil
	rec = uiDo(t, h, withToken(uiReq(http.MethodHead, base)))
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Errorf("HEAD bundle = %d with %d body bytes", rec.Code, rec.Body.Len())
	}
	if rec.Header().Get("Content-Length") != fmt.Sprint(len(zipBytes)) {
		t.Errorf("HEAD bundle Content-Length = %q", rec.Header().Get("Content-Length"))
	}

	// nil Export: 501.
	opts2 := uiOpts(now)
	h2 := NewHandler(newFake(), opts2)
	rec = uiDo(t, h2, withToken(uiReq(http.MethodGet, base)))
	if rec.Code != http.StatusNotImplemented {
		t.Errorf("bundle without Export = %d, want 501", rec.Code)
	}

	// Without the token: 401, Export is not called.
	before := len(calls)
	if rec := uiDo(t, h, uiReq(http.MethodGet, base)); rec.Code != http.StatusUnauthorized {
		t.Errorf("bundle without token = %d, want 401", rec.Code)
	}
	if len(calls) != before {
		t.Error("Export was called for an unauthenticated request")
	}
}

func TestBundleFilenamePart(t *testing.T) {
	if got := bundleFilenamePart("inc-1"); got != "inc-1" {
		t.Errorf("bundleFilenamePart(inc-1) = %q", got)
	}
	if got := bundleFilenamePart(`a"b\c/d`); strings.ContainsAny(got, `"\/`) {
		t.Errorf("bundleFilenamePart did not sanitize: %q", got)
	}
	if got := bundleFilenamePart(""); got != "incident" {
		t.Errorf("bundleFilenamePart(empty) = %q", got)
	}
}

// --- 7. SSE -----------------------------------------------------------------------

// readSSEEvent reads one "event: ...\ndata: ...\n\n" block from r.
func readSSEEvent(t *testing.T, r *bufio.Reader) (eventName, data string) {
	t.Helper()
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("reading SSE stream: %v", err)
		}
		line = strings.TrimRight(line, "\r\n")
		switch {
		case line == "":
			if eventName != "" || data != "" {
				return eventName, data
			}
		case strings.HasPrefix(line, "event:"):
			eventName = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		case strings.HasPrefix(line, "data:"):
			data = strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		}
	}
}

func TestPhase5Stream(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	src := newTimelineFake(now)
	src.status.Incidents = &daemon.IncidentStatus{Total: 5, Latest: "inc-replay", Open: 1}
	opts := uiOpts(now)
	opts.StreamInterval = 15 * time.Millisecond
	srv := httptest.NewServer(NewHandler(src, opts))
	defer srv.Close()

	// Without a token the stream is a plain 401 JSON with WWW-Authenticate.
	resp, err := http.Get(srv.URL + "/v1/stream")
	if err != nil {
		t.Fatalf("GET /v1/stream without token: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") != "Bearer" {
		t.Errorf("unauthenticated stream = %d, WWW-Authenticate %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
	if !strings.Contains(string(body), "unauthorized") {
		t.Errorf("unauthenticated stream body = %q", body)
	}

	// A real HTTP server so http.NewResponseController can flush and clear
	// the write deadline, as serve does.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/v1/stream?token="+testToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "text/event-stream")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /v1/stream: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stream status = %d, want 200", resp.StatusCode)
	}
	for k, want := range map[string]string{
		"Content-Type":      "text/event-stream",
		"Cache-Control":     "no-store",
		"Connection":        "keep-alive",
		"X-Accel-Buffering": "no",
	} {
		if got := resp.Header.Get(k); got != want {
			t.Errorf("stream header %s = %q, want %q", k, got, want)
		}
	}

	// Two status events, then cancel: the first is sent immediately on
	// connect, the second by the ticker.
	r := bufio.NewReader(resp.Body)
	for i := 0; i < 2; i++ {
		name, data := readSSEEvent(t, r)
		if name != "status" {
			t.Errorf("event %d name = %q, want status", i, name)
		}
		var ev StreamEvent
		if err := json.Unmarshal([]byte(data), &ev); err != nil {
			t.Fatalf("event %d data is not JSON (%v): %s", i, err, data)
		}
		if ev.Schema != "lastgasp.stream.v1" {
			t.Errorf("event %d schema = %q", i, ev.Schema)
		}
		if !ev.ServerTime.Equal(now) {
			t.Errorf("event %d server_time = %v, want %v", i, ev.ServerTime, now)
		}
		if ev.Status.Schema != daemon.StatusSchema || !ev.Status.DaemonRunning {
			t.Errorf("event %d status = %+v", i, ev.Status)
		}
		if ev.IncidentCount != 5 {
			t.Errorf("event %d incident_count = %d, want 5", i, ev.IncidentCount)
		}
		if ev.LatestIncidentID == "" || ev.LatestIncidentAt.IsZero() {
			t.Errorf("event %d latest incident = %q at %v, want the newest incident", i, ev.LatestIncidentID, ev.LatestIncidentAt)
		}
	}
	if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "text/event-stream") {
		t.Errorf("stream Content-Type = %q", got)
	}
	cancel()
	resp.Body.Close()

	// HEAD on the stream returns headers without blocking forever.
	headCtx, headCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer headCancel()
	headReq, _ := http.NewRequestWithContext(headCtx, http.MethodHead, srv.URL+"/v1/stream?token="+testToken, nil)
	headResp, err := http.DefaultClient.Do(headReq)
	if err != nil {
		t.Fatalf("HEAD /v1/stream: %v", err)
	}
	headResp.Body.Close()
	if headResp.StatusCode != http.StatusOK {
		t.Errorf("HEAD /v1/stream = %d, want 200", headResp.StatusCode)
	}
}
