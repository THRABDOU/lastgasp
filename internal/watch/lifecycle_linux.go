//go:build linux

package watch

import (
	"time"

	"golang.org/x/sys/unix"
)

func awakeDuration(mono time.Duration) time.Duration { return mono }

// bootDuration reads CLOCK_BOOTTIME: monotonic time that keeps counting while
// the machine is suspended. Its divergence from CLOCK_MONOTONIC is the exact
// amount of time the machine spent asleep.
func bootDuration() (time.Duration, bool) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0, false
	}
	return time.Duration(ts.Sec)*time.Second + time.Duration(ts.Nsec), true
}
