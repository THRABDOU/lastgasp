package service

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func validSpec() SystemdSpec {
	return SystemdSpec{
		Binary: "/usr/local/bin/lastgasp",
		DBPath: "/var/lib/lastgasp/lastgasp.db",
		Addr:   "127.0.0.1:8787",
	}
}

func TestRenderSystemdUnit(t *testing.T) {
	unit, err := RenderSystemdUnit(validSpec())
	if err != nil {
		t.Fatalf("RenderSystemdUnit: %v", err)
	}
	want := []string{
		"ExecStart=/usr/local/bin/lastgasp serve --db /var/lib/lastgasp/lastgasp.db --addr 127.0.0.1:8787",
		"StateDirectory=lastgasp",
		"NoNewPrivileges=true",
		"PrivateTmp=true",
		"PrivateDevices=true",
		"ProtectSystem=strict",
		"ProtectHome=true",
		"ProtectKernelTunables=true",
		"ProtectKernelModules=true",
		"ProtectClock=true",
		"RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX AF_PACKET",
		"CapabilityBoundingSet=CAP_NET_RAW",
		"AmbientCapabilities=CAP_NET_RAW",
		"SystemCallFilter=@system-service",
		"SystemCallErrorNumber=EPERM",
		"Restart=always",
		"KillSignal=SIGTERM",
		"TimeoutStopSec=10",
		"[Install]",
		"WantedBy=multi-user.target",
	}
	for _, line := range want {
		if !strings.Contains(unit, line+"\n") {
			t.Errorf("unit missing %q:\n%s", line, unit)
		}
	}
	// The default database lives in StateDirectory, so no extra writable path
	// is needed.
	if strings.Contains(unit, "ReadWritePaths=") {
		t.Errorf("default unit should not need ReadWritePaths:\n%s", unit)
	}
	// No un-hardened escapes.
	for _, bad := range []string{"ProtectSystem=no", "NoNewPrivileges=false", "CapabilityBoundingSet=CAP_NET_RAW CAP_SYS_ADMIN"} {
		if strings.Contains(unit, bad) {
			t.Errorf("unit contains weakened setting %q", bad)
		}
	}
}

func TestRenderSystemdUnitDoesNotRunAsRoot(t *testing.T) {
	unit, err := RenderSystemdUnit(validSpec())
	if err != nil {
		t.Fatal(err)
	}
	// systemd defaults to User=root when no user is set. DynamicUser gives the
	// daemon a transient unprivileged identity while StateDirectory stays
	// owned by it, and CAP_NET_RAW is granted through ambient capabilities.
	if !strings.Contains(unit, "DynamicUser=yes\n") {
		t.Errorf("unit must not run as root; missing DynamicUser=yes:\n%s", unit)
	}
	if strings.Contains(unit, "\nUser=") {
		t.Errorf("unit should rely on DynamicUser, not a fixed User= line:\n%s", unit)
	}
}

func TestRenderSystemdUnitCaptureFlag(t *testing.T) {
	off, err := RenderSystemdUnit(validSpec())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(off, "--capture") {
		t.Errorf("unit without Capture must not pass --capture:\n%s", off)
	}
	spec := validSpec()
	spec.Capture = true
	on, err := RenderSystemdUnit(spec)
	if err != nil {
		t.Fatal(err)
	}
	want := "ExecStart=/usr/local/bin/lastgasp serve --db /var/lib/lastgasp/lastgasp.db --addr 127.0.0.1:8787 --capture\n"
	if !strings.Contains(on, want) {
		t.Errorf("unit with Capture missing %q:\n%s", want, on)
	}
}

func TestRenderSystemdUnitHardeningContract(t *testing.T) {
	unit, err := RenderSystemdUnit(validSpec())
	if err != nil {
		t.Fatal(err)
	}
	// Exactly these lines, so a future edit cannot quietly widen a capability
	// or address family.
	for _, exact := range []string{
		"ProtectSystem=strict",
		"NoNewPrivileges=true",
		"DynamicUser=yes",
		"StateDirectory=lastgasp",
		"CapabilityBoundingSet=CAP_NET_RAW",
		"AmbientCapabilities=CAP_NET_RAW",
		"RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX AF_PACKET",
	} {
		if !strings.Contains(unit, exact+"\n") {
			t.Errorf("unit missing exact setting %q:\n%s", exact, unit)
		}
	}
	// CAP_NET_RAW is the only capability anywhere in the unit.
	for _, line := range strings.Split(unit, "\n") {
		if strings.HasPrefix(line, "CapabilityBoundingSet=") || strings.HasPrefix(line, "AmbientCapabilities=") {
			if line != "CapabilityBoundingSet=CAP_NET_RAW" && line != "AmbientCapabilities=CAP_NET_RAW" {
				t.Errorf("unexpected capability line %q", line)
			}
		}
	}
}

func TestRenderSystemdUnitCustomStateDir(t *testing.T) {
	spec := validSpec()
	spec.DBPath = "/srv/lastgasp/data/lastgasp.db"
	unit, err := RenderSystemdUnit(spec)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(unit, "ReadWritePaths=/srv/lastgasp/data\n") {
		t.Errorf("custom db dir needs ReadWritePaths:\n%s", unit)
	}
	if strings.Contains(unit, "ReadWritePaths=/srv/lastgasp/data/lastgasp.db") {
		t.Errorf("ReadWritePaths must be the directory, not the file:\n%s", unit)
	}
}

func TestRenderSystemdUnitValidation(t *testing.T) {
	cases := map[string]func(*SystemdSpec){
		"empty binary":    func(s *SystemdSpec) { s.Binary = "" },
		"relative binary": func(s *SystemdSpec) { s.Binary = "lastgasp" },
		"newline binary":  func(s *SystemdSpec) { s.Binary = "/usr/bin/lastgasp\nExecStartPre=/bin/sh" },
		"empty db":        func(s *SystemdSpec) { s.DBPath = "" },
		"relative db":     func(s *SystemdSpec) { s.DBPath = "lastgasp.db" },
		"newline db":      func(s *SystemdSpec) { s.DBPath = "/var/lib/x\nevil" },
		"empty addr":      func(s *SystemdSpec) { s.Addr = "" },
		"addr with space": func(s *SystemdSpec) { s.Addr = "127.0.0.1:8787 --evil" },
		"addr with quote": func(s *SystemdSpec) { s.Addr = `127.0.0.1:8787"` },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			spec := validSpec()
			mutate(&spec)
			if _, err := RenderSystemdUnit(spec); err == nil {
				t.Fatalf("RenderSystemdUnit accepted %s", name)
			}
		})
	}
}

func TestRenderSystemdUnitQuotesSpacesInBinary(t *testing.T) {
	spec := validSpec()
	spec.Binary = "/opt/Last Gasp/bin/lastgasp"
	unit, err := RenderSystemdUnit(spec)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(unit, `ExecStart="/opt/Last Gasp/bin/lastgasp" serve --db /var/lib/lastgasp/lastgasp.db --addr 127.0.0.1:8787`) {
		t.Errorf("binary with spaces not quoted:\n%s", unit)
	}
}

func TestWriteAndRemoveUnit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "systemd")
	path := UnitPath(dir)
	if path != filepath.Join(dir, UnitName) {
		t.Fatalf("UnitPath = %q", path)
	}
	unit, _ := RenderSystemdUnit(validSpec())

	if err := WriteUnit(path, unit); err != nil {
		t.Fatalf("WriteUnit: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != unit {
		t.Errorf("written unit differs from rendered unit")
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(path); err == nil && fi.Mode().Perm() != 0o644 {
			t.Errorf("unit mode = %v, want 0644", fi.Mode().Perm())
		}
	}
	// Rewrite replaces atomically and leaves no temp files behind.
	if err := WriteUnit(path, unit+"# v2\n"); err != nil {
		t.Fatalf("second WriteUnit: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 || entries[0].Name() != UnitName {
		names := []string{}
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("unit dir after rewrite = %v, want only %s", names, UnitName)
	}
	if err := RemoveUnit(path); err != nil {
		t.Fatalf("RemoveUnit: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("unit file still exists after RemoveUnit")
	}
	if err := RemoveUnit(path); err != nil {
		t.Errorf("RemoveUnit on missing file = %v, want nil", err)
	}
}
