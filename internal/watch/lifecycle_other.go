//go:build !linux && !windows

package watch

import "time"

func awakeDuration(mono time.Duration) time.Duration { return mono }

// bootDuration is unavailable off Linux. Lifecycle detection then falls back
// to comparing wall and monotonic time.
func bootDuration() (time.Duration, bool) { return 0, false }
