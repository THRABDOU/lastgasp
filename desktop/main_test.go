package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/lanpus/lastgasp/internal/control"
)

func TestDesktopReconnect(t *testing.T) {
	endpoint := filepath.Join(t.TempDir(), "private", "control.sock")
	if runtime.GOOS == "windows" {
		endpoint = `\\.\pipe\lastgasp-test-` + filepath.Base(t.TempDir())
	}
	h := dashboard{endpoint: endpoint}
	fetch := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/v1/status?token=override", nil))
		return w
	}
	for _, token := range []string{"first", "second"} {
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+token || r.URL.RawQuery != "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Set-Cookie", "secret="+token)
			w.Write([]byte("ready"))
		}))
		defer api.Close()
		ln, err := control.Listen(endpoint)
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: control.Handler(api.Listener.Addr().String(), token)}
		go srv.Serve(ln)
		resp := fetch()
		srv.Close()
		if resp.Code != 200 || resp.Body.String() != "ready" || resp.Header().Get("Set-Cookie") != "" {
			t.Fatalf("unexpected dashboard response: %d", resp.Code)
		}
	}
	if fetch().Code != http.StatusServiceUnavailable {
		t.Fatal("expected offline response")
	}
}

func TestDesktopRejectsMutations(t *testing.T) {
	for _, req := range []*http.Request{
		httptest.NewRequest("POST", "/v1/status", nil),
		httptest.NewRequest("GET", "/v1/../", nil),
		httptest.NewRequest("GET", "/other", nil),
	} {
		w := httptest.NewRecorder()
		dashboard{}.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatal("unexpected access")
		}
	}
}
