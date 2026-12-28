package daemon

import "github.com/lanpus/lastgasp/internal/platform"

// DefaultAddr is the localhost address the serve command and status command
// agree on by default. The API is read-only JSON and binds loopback only.
const DefaultAddr = "127.0.0.1:8787"

// LinuxDBPath is where the installed systemd service keeps its evidence. It
// sits under systemd's StateDirectory=lastgasp (/var/lib/lastgasp).
const LinuxDBPath = platform.LinuxDBPath

// DefaultUnitDir is where systemd reads unit files.
const DefaultUnitDir = platform.LinuxUnitDir

func DefaultDBPath() string { return platform.DatabasePath() }
