//go:build linux

package stats

import (
	"os"
	"strconv"
	"strings"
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
