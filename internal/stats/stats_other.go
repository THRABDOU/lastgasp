//go:build !linux

package stats

import (
	"runtime"
	"runtime/metrics"
)

// rssBytes is unavailable off Linux. SysBytes (from runtime.MemStats) is the
// closest portable number and is reported alongside it.
func rssBytes() uint64 {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.Sys
}

// cpuSeconds reads Go's own cumulative CPU counter. It is only used off Linux
// (the soak gate runs on Linux, which reads getrusage directly).
func cpuSeconds() float64 {
	samples := []metrics.Sample{{Name: "/cpu/classes/total:cpu-seconds"}}
	metrics.Read(samples)
	if samples[0].Value.Kind() == metrics.KindFloat64 {
		return samples[0].Value.Float64()
	}
	return 0
}
