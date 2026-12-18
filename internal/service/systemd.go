// Package service renders and installs the systemd unit for `lastgasp serve`.
//
// The unit is deliberately rendered as a pure string function so the exact
// shipped file is unit-tested on every platform, while writing it and talking
// to systemctl remain explicit steps done by `lastgasp install`.
package service

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// UnitName is the systemd unit installed by `lastgasp install`.
const UnitName = "lastgasp.service"

// SystemdSpec is everything the unit file needs.
type SystemdSpec struct {
	Binary  string // absolute path to the lastgasp binary
	DBPath  string // SQLite file the daemon writes
	Addr    string // loopback address the JSON API binds
	Capture bool   // pass --capture so the daemon records packets (AF_PACKET)
}

// StateDirectoryName is the systemd StateDirectory the unit asks for; systemd
// creates /var/lib/lastgasp with the right ownership.
const StateDirectoryName = "lastgasp"

// RenderSystemdUnit returns the unit file text. It fails when a required path
// or address is missing rather than writing a broken unit.
func RenderSystemdUnit(spec SystemdSpec) (string, error) {
	if strings.TrimSpace(spec.Binary) == "" {
		return "", errors.New("service: binary path is required")
	}
	if !strings.HasPrefix(spec.Binary, "/") {
		return "", fmt.Errorf("service: binary path %q must be absolute", spec.Binary)
	}
	if strings.ContainsAny(spec.Binary, "\n\r") {
		return "", errors.New("service: binary path must not contain newlines")
	}
	if strings.TrimSpace(spec.DBPath) == "" {
		return "", errors.New("service: database path is required")
	}
	if !strings.HasPrefix(spec.DBPath, "/") {
		return "", fmt.Errorf("service: database path %q must be absolute", spec.DBPath)
	}
	if strings.ContainsAny(spec.DBPath, "\n\r") {
		return "", errors.New("service: database path must not contain newlines")
	}
	if strings.TrimSpace(spec.Addr) == "" {
		return "", errors.New("service: API address is required")
	}
	if strings.ContainsAny(spec.Addr, " \t\n\r\"'\\") {
		return "", fmt.Errorf("service: API address %q contains invalid characters", spec.Addr)
	}

	dbDir := path.Dir(spec.DBPath)
	var extraPaths string
	if dbDir != "/var/lib/"+StateDirectoryName {
		extraPaths = fmt.Sprintf("ReadWritePaths=%s\n", unitQuote(dbDir))
	}

	captureFlag := ""
	if spec.Capture {
		captureFlag = " --capture"
	}

	var b strings.Builder
	fmt.Fprintf(&b, `[Unit]
Description=LastGasp network flight recorder
Documentation=https://github.com/lanpus/lastgasp
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s serve --db %s --addr %s%s
Restart=always
RestartSec=5
TimeoutStopSec=10
KillSignal=SIGTERM
StateDirectory=%s
StateDirectoryMode=0750
DynamicUser=yes

# Hardening: the daemon only needs the network, netlink, packet capture
# (AF_PACKET), loopback TCP and its own state directory. It does not write
# anywhere else and never needs root beyond CAP_NET_RAW for ICMP echo and
# capturing packets.
%sNoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX AF_PACKET
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
CapabilityBoundingSet=CAP_NET_RAW
AmbientCapabilities=CAP_NET_RAW

[Install]
WantedBy=multi-user.target
`,
		unitQuote(spec.Binary), unitQuote(spec.DBPath), unitQuote(spec.Addr), captureFlag,
		StateDirectoryName, extraPaths)
	return b.String(), nil
}

// unitQuote quotes one ExecStart argument when it contains anything systemd
// would otherwise split or interpret.
func unitQuote(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\n\r\"'\\") {
		return s
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + r.Replace(s) + `"`
}

// UnitPath returns the unit file path inside unitDir.
func UnitPath(unitDir string) string {
	return filepath.Join(unitDir, UnitName)
}

// WriteUnit writes the unit file atomically (temp file + rename) so systemd
// never sees a half-written unit.
func WriteUnit(path, content string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("service: create unit directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".lastgasp-unit-*")
	if err != nil {
		return fmt.Errorf("service: create temp unit: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.WriteString(content); err != nil {
		tmp.Close()
		return fmt.Errorf("service: write unit: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("service: close unit: %w", err)
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		return fmt.Errorf("service: chmod unit: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("service: install unit: %w", err)
	}
	return nil
}

// RemoveUnit deletes the unit file. A missing file is not an error.
func RemoveUnit(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("service: remove unit: %w", err)
	}
	return nil
}
