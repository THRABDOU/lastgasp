//go:build linux

package stats

import (
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// rssBytes reads the resident set size from /proc/self/statm (field 2 is
// resident pages). It is the number that matters for the "RSS < 50 MB" gate.
func rssBytes() uint64 {
	b, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(b))
	if len(fields) < 2 {
		return 0
	}
	pages, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return 0
	}
	return pages * uint64(os.Getpagesize())
}

// cpuSeconds is the process's cumulative user+system CPU time across all its
// threads, straight from getrusage(2). Go's /cpu/classes metric is an estimate
// maintained by the runtime and is not dependable for the soak CPU gate.
func cpuSeconds() float64 {
	var ru unix.Rusage
	if err := unix.Getrusage(unix.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	return float64(ru.Utime.Sec) + float64(ru.Utime.Usec)/1e6 +
		float64(ru.Stime.Sec) + float64(ru.Stime.Usec)/1e6
}
