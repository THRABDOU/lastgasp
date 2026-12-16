// Package version carries build metadata injected by GoReleaser / -ldflags.
package version

var (
	// Version is the release version, e.g. "v0.1.0". Overridden at build time.
	Version = "v0.1.0-dev"
	// Commit is the short git SHA. Overridden at build time.
	Commit = "none"
	// Date is the build date. Overridden at build time.
	Date = "unknown"
)
