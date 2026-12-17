package daemon

// DefaultAddr is the localhost address the serve command and status command
// agree on by default. The API is read-only JSON and binds loopback only.
const DefaultAddr = "127.0.0.1:8787"

// LinuxDBPath is where the installed systemd service keeps its evidence. It
// sits under systemd's StateDirectory=lastgasp (/var/lib/lastgasp).
const LinuxDBPath = "/var/lib/lastgasp/lastgasp.db"

// DefaultUnitDir is where systemd reads unit files.
const DefaultUnitDir = "/etc/systemd/system"
