//go:build !linux

package stats

import "runtime"

// rssBytes is unavailable off Linux. SysBytes (from runtime.MemStats) is the
// closest portable number and is reported alongside it.
func rssBytes() uint64 {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.Sys
}
