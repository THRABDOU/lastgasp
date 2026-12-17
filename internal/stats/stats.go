// Package stats reports the daemon's own health: CPU, memory, goroutines and
// GC. The soak gate is about the process staying cheap for a week, so these
// numbers are part of the product's evidence, not a debugging afterthought.
package stats

import (
	"runtime"
	"runtime/metrics"
	"time"
)

// Snapshot is one reading of the process.
type Snapshot struct {
	At          time.Time `json:"at"`
	UptimeS     float64   `json:"uptime_s"`
	Goroutines  int       `json:"goroutines"`
	CPUSeconds  float64   `json:"cpu_seconds"`
	RSSBytes    uint64    `json:"rss_bytes"`
	HeapBytes   uint64    `json:"heap_bytes"`
	SysBytes    uint64    `json:"sys_bytes"`
	NumGC       uint32    `json:"num_gc"`
	LastGCPause float64   `json:"last_gc_pause_ms"`
}

// Reader samples the process. It is safe to reuse; CPU is cumulative.
type Reader struct {
	start time.Time
	now   func() time.Time
}

// New returns a reader whose uptime starts now.
func New(now func() time.Time) *Reader {
	if now == nil {
		now = time.Now
	}
	return &Reader{start: now(), now: now}
}

// Read takes a snapshot. Fields the platform cannot supply stay zero.
func (r *Reader) Read() Snapshot {
	now := r.now()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	s := Snapshot{
		At:          now.UTC(),
		UptimeS:     now.Sub(r.start).Seconds(),
		Goroutines:  runtime.NumGoroutine(),
		CPUSeconds:  cpuSeconds(),
		RSSBytes:    rssBytes(),
		HeapBytes:   m.HeapAlloc,
		SysBytes:    m.Sys,
		NumGC:       m.NumGC,
		LastGCPause: float64(m.PauseNs[(m.NumGC+255)%256]) / 1e6,
	}
	if s.UptimeS < 0 {
		s.UptimeS = 0
	}
	return s
}

// cpuSeconds reads Go's own cumulative CPU counter. runtime/metrics exposes it
// on every platform, which avoids parsing /proc.
func cpuSeconds() float64 {
	samples := []metrics.Sample{{Name: "/cpu/classes/total:cpu-seconds"}}
	metrics.Read(samples)
	if samples[0].Value.Kind() == metrics.KindFloat64 {
		return samples[0].Value.Float64()
	}
	return 0
}
