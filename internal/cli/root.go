// Package cli defines the lastgasp command tree.
package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
)

// Exit codes from the README contract:
// 0 healthy · 1 degraded or unknown · 2 broken · 3 usage or environment error.
const (
	ExitHealthy  = 0
	ExitDegraded = 1
	ExitBroken   = 2
	ExitUsage    = 3
)

// exitError carries a process exit code up to Execute without printing twice.
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string {
	if e.err == nil {
		return fmt.Sprintf("exit status %d", e.code)
	}
	return e.err.Error()
}

func (e *exitError) Unwrap() error { return e.err }

// NewRoot builds the command tree. It is separate from Execute so tests can
// drive commands with captured output.
func NewRoot() *cobra.Command {
	root := &cobra.Command{
		Use:   "lastgasp",
		Short: "Network Flight Recorder: what broke, where, and when, with the packets to prove it",
		Long: "LastGasp watches the network path from one machine and, when it breaks,\n" +
			"says what broke, where, and when — with the evidence to prove it.",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(newDoctorCmd())
	root.AddCommand(newServeCmd())
	root.AddCommand(newConfigCmd())
	root.AddCommand(newSetupCmd())
	root.AddCommand(newStorageCmd())
	root.AddCommand(newStatusCmd())
	root.AddCommand(newIncidentsCmd())
	root.AddCommand(newShowCmd())
	root.AddCommand(newExportCmd())
	root.AddCommand(newOpenCmd())
	root.AddCommand(newLabCmd())
	root.AddCommand(newInstallCmd())
	root.AddCommand(newUninstallCmd())
	root.AddCommand(newVersionCmd())
	root.AddCommand(newUpdateCmd())
	addPlatformCommands(root)
	return root
}

// Execute runs the CLI with a signal-aware context and returns the exit code.
func Execute() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	root := NewRoot()
	err := root.ExecuteContext(ctx)
	if err == nil {
		return ExitHealthy
	}
	// Context cancellation from Ctrl+C is a usage-level interruption, not a
	// network verdict.
	if errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "lastgasp: interrupted")
		return ExitUsage
	}
	var ee *exitError
	if errors.As(err, &ee) {
		if ee.err != nil {
			fmt.Fprintln(os.Stderr, "lastgasp:", ee.err)
		}
		return ee.code
	}
	fmt.Fprintln(os.Stderr, "lastgasp:", err)
	return ExitUsage
}
