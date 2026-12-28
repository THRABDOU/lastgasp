// Package control is the local desktop-to-recorder protocol. The browser
// never receives a handle to the OS transport.
package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

const protocol = "lastgasp.control.v1"

type Dashboard struct {
	Schema  string `json:"schema"`
	Address string `json:"address"`
	Token   string `json:"token"`
}

// Handler is only served on a peer-restricted socket or named pipe.
func Handler(address, token string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet || r.URL.Path != "/v1/dashboard" || r.Host != "lastgasp" ||
			r.Header.Get("Origin") != "" || r.Header.Get("X-LastGasp-Control") != protocol {
			http.Error(w, "operation denied", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Dashboard{Schema: protocol, Address: address, Token: token})
	})
}

func Connect(ctx context.Context, endpoint string) (Dashboard, error) {
	var info Dashboard
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dial(ctx, endpoint)
		},
	}
	client := &http.Client{
		Transport: transport, Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://lastgasp/v1/dashboard", nil)
	if err != nil {
		return info, err
	}
	req.Header.Set("X-LastGasp-Control", protocol)
	resp, err := client.Do(req)
	if err != nil {
		return info, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return info, fmt.Errorf("control: dashboard request returned %d", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&info); err != nil {
		return Dashboard{}, err
	}
	host, port, err := net.SplitHostPort(info.Address)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() || port == "" ||
		info.Schema != protocol || info.Token == "" {
		return Dashboard{}, errors.New("control: invalid dashboard credentials")
	}
	return info, nil
}
