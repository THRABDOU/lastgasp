package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/spf13/cobra"

	"github.com/lanpus/lastgasp/internal/config"
	"github.com/lanpus/lastgasp/internal/daemon"
	"github.com/lanpus/lastgasp/internal/service"
)

func newInstallCmd() *cobra.Command {
	var (
		unitDir string
		dbPath  string
		addr    string
		binary  string
		dryRun  bool
		noStart bool
		capture bool
	)

	cmd := &cobra.Command{
		Use:   "install",
		Short: "Install and start the hardened systemd service (Linux)",
		Long: "Install writes " + "/etc/systemd/system/lastgasp.service with the binary and\n" +
			"database path given, reloads systemd, and enables + starts the service.\n" +
			"It needs root. Recorded data lives in the database file and is never\n" +
			"deleted by uninstall.\n\n" +
			"--capture adds --capture to the unit so the daemon records packets for\n" +
			"incident replay (it keeps the same CAP_NET_RAW and gains AF_PACKET).\n" +
			"--dry-run prints the exact unit file without touching the system.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := cmd.OutOrStdout()
			if runtime.GOOS != "linux" && !dryRun {
				return &exitError{code: ExitUsage, err: errors.New("install is supported on Linux with systemd only (use --dry-run to print the unit file)")}
			}
			if err := config.CheckLoopbackAddr(addr); err != nil {
				return &exitError{code: ExitUsage, err: err}
			}
			if binary == "" {
				exe, err := os.Executable()
				if err != nil {
					return &exitError{code: ExitUsage, err: fmt.Errorf("install: locate this binary: %w", err)}
				}
				if resolved, err := filepath.EvalSymlinks(exe); err == nil {
					exe = resolved
				}
				abs, err := filepath.Abs(exe)
				if err != nil {
					return &exitError{code: ExitUsage, err: fmt.Errorf("install: resolve binary path: %w", err)}
				}
				binary = abs
			}
			unit, err := service.RenderSystemdUnit(service.SystemdSpec{
				Binary:  binary,
				DBPath:  dbPath,
				Addr:    addr,
				Capture: capture,
			})
			if err != nil {
				return &exitError{code: ExitUsage, err: err}
			}
			path := service.UnitPath(unitDir)
			if dryRun {
				fmt.Fprintf(out, "# %s\n%s", path, unit)
				return nil
			}
			if err := service.WriteUnit(path, unit); err != nil {
				return &exitError{code: ExitUsage, err: fmt.Errorf("%w (run as root: sudo lastgasp install)", err)}
			}
			fmt.Fprintf(out, "wrote %s\n", path)
			if noStart {
				fmt.Fprintf(out, "next: systemctl daemon-reload && systemctl enable --now %s\n", service.UnitName)
				return nil
			}
			if err := runSystemctl(cmd.Context(), cmd.ErrOrStderr(), "daemon-reload"); err != nil {
				return &exitError{code: ExitUsage, err: err}
			}
			if err := runSystemctl(cmd.Context(), cmd.ErrOrStderr(), "enable", "--now", service.UnitName); err != nil {
				return &exitError{code: ExitUsage, err: err}
			}
			fmt.Fprintf(out, "enabled and started %s — check it with: lastgasp status\n", service.UnitName)
			return nil
		},
	}

	f := cmd.Flags()
	f.StringVar(&unitDir, "unit-dir", daemon.DefaultUnitDir, "directory for the systemd unit file")
	f.StringVar(&dbPath, "db", daemon.LinuxDBPath, "SQLite database path the service will write")
	f.StringVar(&addr, "addr", daemon.DefaultAddr, "loopback address the service API will bind")
	f.StringVar(&binary, "binary", "", "absolute path to the lastgasp binary (default: this executable)")
	f.BoolVar(&dryRun, "dry-run", false, "print the unit file without writing or starting anything")
	f.BoolVar(&noStart, "no-start", false, "write the unit file but do not run systemctl")
	f.BoolVar(&capture, "capture", false, "record packets for incident replay (adds --capture to the unit)")
	return cmd
}

func newUninstallCmd() *cobra.Command {
	var (
		unitDir string
		dryRun  bool
	)
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Stop and remove the systemd service (keeps recorded data)",
		Long: "Uninstall stops and disables lastgasp.service, removes its unit file, and\n" +
			"reloads systemd. The database and its recorded evidence are left in place.\n" +
			"It needs root (or --dry-run).",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := cmd.OutOrStdout()
			path := service.UnitPath(unitDir)
			if runtime.GOOS != "linux" && !dryRun {
				return &exitError{code: ExitUsage, err: errors.New("uninstall is supported on Linux with systemd only (use --dry-run to see what would be removed)")}
			}
			if dryRun {
				fmt.Fprintf(out, "would stop, disable and remove %s (dry run; data left in place)\n", path)
				return nil
			}
			// Best effort: the unit may already be stopped or never loaded.
			if err := runSystemctl(cmd.Context(), cmd.ErrOrStderr(), "disable", "--now", service.UnitName); err != nil {
				fmt.Fprintf(cmd.ErrOrStderr(), "lastgasp: warning: %v\n", err)
			}
			if err := service.RemoveUnit(path); err != nil {
				return &exitError{code: ExitUsage, err: fmt.Errorf("%w (run as root: sudo lastgasp uninstall)", err)}
			}
			if err := runSystemctl(cmd.Context(), cmd.ErrOrStderr(), "daemon-reload"); err != nil {
				fmt.Fprintf(cmd.ErrOrStderr(), "lastgasp: warning: %v\n", err)
			}
			fmt.Fprintf(out, "removed %s (recorded data was left in place)\n", path)
			return nil
		},
	}
	cmd.Flags().StringVar(&unitDir, "unit-dir", daemon.DefaultUnitDir, "directory containing the systemd unit file")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "show what would be removed without changing anything")
	return cmd
}

// runSystemctl runs systemctl with its output sent to the CLI's error stream
// so the command's stdout stays machine-readable.
func runSystemctl(ctx context.Context, stderr io.Writer, args ...string) error {
	bin, err := exec.LookPath("systemctl")
	if err != nil {
		return errors.New("systemctl not found: this machine does not appear to run systemd")
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdout = stderr
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("systemctl %s: %w", strings.Join(args, " "), err)
	}
	return nil
}
