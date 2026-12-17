//go:build !linux

package daemon

import (
	"os"
	"path/filepath"
)

// DefaultDBPath returns the per-user database path used for development on
// non-Linux systems, unless LASTGASP_DB overrides it.
func DefaultDBPath() string {
	if p := os.Getenv("LASTGASP_DB"); p != "" {
		return p
	}
	if dir, err := os.UserCacheDir(); err == nil && dir != "" {
		return filepath.Join(dir, "lastgasp", "lastgasp.db")
	}
	return filepath.Join(".", "lastgasp.db")
}
