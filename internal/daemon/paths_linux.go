//go:build linux

package daemon

import "os"

// DefaultDBPath returns the database path the service uses, unless
// LASTGASP_DB overrides it.
func DefaultDBPath() string {
	if p := os.Getenv("LASTGASP_DB"); p != "" {
		return p
	}
	return LinuxDBPath
}
