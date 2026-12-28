package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/lanpus/lastgasp/internal/control"
	"github.com/lanpus/lastgasp/web"
	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
)

func main() {
	if err := wails.Run(&options.App{
		Bind:  []any{&Settings{}},
		Title: "LastGasp", Width: 1280, Height: 860, MinWidth: 720, MinHeight: 540,
		AssetServer: &assetserver.Options{
			Assets:  web.DistFS(),
			Handler: dashboard{alerts: &alerts{}},
			Middleware: func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
					next.ServeHTTP(w, r)
				})
			},
		},
	}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

type dashboard struct {
	endpoint string
	alerts   *alerts
}

var client = &http.Client{
	Transport:     &http.Transport{DisableKeepAlives: true},
	Timeout:       30 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// Discover the recorder for each request so a restart can change both its
// address and credentials. The WebView only receives the response body.
func (d dashboard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet || !strings.HasPrefix(r.URL.Path, "/v1/") ||
		strings.Contains(r.URL.Path, "..") || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		http.Error(w, "Denied", http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	endpoint := d.endpoint
	if endpoint == "" {
		endpoint = control.DesktopEndpoint()
	}
	info, err := control.Connect(ctx, endpoint)
	if err != nil {
		http.Error(w, "Recorder unavailable", http.StatusServiceUnavailable)
		return
	}
	query := r.URL.Query()
	query.Del("token")
	target := url.URL{Scheme: "http", Host: info.Address, Path: r.URL.Path, RawQuery: query.Encode()}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}
	req.Header.Set("Authorization", "Bearer "+info.Token)
	resp, err := client.Do(req)
	if err != nil {
		http.Error(w, "Recorder unavailable", http.StatusServiceUnavailable)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden ||
		resp.StatusCode >= 300 && resp.StatusCode < 400 {
		http.Error(w, "Recorder access denied", http.StatusServiceUnavailable)
		return
	}
	for _, key := range []string{"Content-Type", "Content-Disposition"} {
		if value := resp.Header.Get(key); value != "" {
			w.Header().Set(key, value)
		}
	}
	w.WriteHeader(resp.StatusCode)
	if d.alerts != nil && r.URL.Path == "/v1/status" && resp.StatusCode == http.StatusOK {
		d.alerts.observe(w, resp.Body)
		return
	}
	_, _ = io.Copy(w, resp.Body)
}
