package main

import (
	"encoding/json"
	"io"
	"sync"
)

type alerts struct {
	mu          sync.Mutex
	initialized bool
	incident    string
	open        bool
}

func (a *alerts) observe(w io.Writer, body io.Reader) {
	var status struct {
		Incidents *struct {
			Latest string `json:"latest_id"`
			Open   int    `json:"open"`
		} `json:"incidents"`
	}
	if err := json.NewDecoder(io.TeeReader(body, w)).Decode(&status); err != nil {
		return
	}
	_, _ = io.Copy(w, body)
	if status.Incidents == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	id, open := status.Incidents.Latest, status.Incidents.Open > 0
	if a.initialized && open && (!a.open || id != a.incident) {
		notify("Network incident detected")
	} else if a.initialized && a.open && !open {
		notify("Network incident ended")
	}
	a.incident, a.open, a.initialized = id, open, true
}
