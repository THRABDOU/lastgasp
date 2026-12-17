//go:build !linux

package watch

// DefaultWatcher returns nil off Linux. The monitor still polls snapshots, so
// the daemon works (with coarser change detection) on other platforms.
func DefaultWatcher() Watcher { return nil }
