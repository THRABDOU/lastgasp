//go:build !linux && !windows

package watch

import "time"

// bootDuration is unavailable off Linux. Lifecycle detection then falls back
// to comparing wall and monotonic time.
func bootDuration() (time.Duration, bool) { return 0, false }
