package control

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestControlHandshake(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "control.sock")
	if runtime.GOOS == "windows" {
		path = `\\.\pipe\lastgasp-test-` + filepath.Base(t.TempDir()) + time.Now().Format("150405.000000")
	} else if runtime.GOOS != "linux" {
		t.Skip("no supported control transport")
	}
	ln, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: Handler("127.0.0.1:8787", "fixture-token")}
	defer srv.Close()
	go srv.Serve(ln)
	info, err := Connect(context.Background(), path)
	if err != nil || info.Address != "127.0.0.1:8787" || info.Token != "fixture-token" {
		t.Fatalf("local handshake failed: %v", err)
	}
}

func TestControlDeniesBrowserAndMutations(t *testing.T) {
	h := Handler("127.0.0.1:8787", "fixture-token")
	for _, tc := range []struct{ method, path, origin, version string }{
		{"POST", "/v1/dashboard", "", protocol},
		{"GET", "/v1/settings", "", protocol},
		{"GET", "/v1/dashboard", "http://localhost", protocol},
		{"GET", "/v1/dashboard", "", ""},
	} {
		req := httptest.NewRequest(tc.method, "http://lastgasp"+tc.path, nil)
		req.Header.Set("X-LastGasp-Control", tc.version)
		req.Header.Set("Origin", tc.origin)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "fixture-token") {
			t.Fatalf("allowed invalid request: %+v", tc)
		}
	}
}
