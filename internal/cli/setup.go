package cli

import (
	"fmt"

	"github.com/lanpus/lastgasp/internal/config"
	"github.com/spf13/cobra"
)

func newSetupCmd() *cobra.Command {
	var apply, consent bool
	var mode, targets, apps string
	cmd := &cobra.Command{
		Use: "setup", Short: "Review the initial recorder configuration",
		Args: argsExit(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			path, _ := cmd.Flags().GetString("config")
			p, err := config.Setup(path)
			if err != nil {
				return &exitError{code: ExitUsage, err: err}
			}
			d := p.Draft
			d.Mode, d.Consent = mode, consent
			if cmd.Flags().Changed("targets") {
				d.Targets = targets
			}
			if cmd.Flags().Changed("apps") {
				d.Apps = apps
			}
			if err := p.Review(d); err != nil {
				return &exitError{code: ExitUsage, err: err}
			}
			if apply {
				if err := p.Save(); err != nil {
					return &exitError{code: ExitUsage, err: err}
				}
			}
			_, err = fmt.Fprint(cmd.OutOrStdout(), p.TOML)
			return err
		},
	}
	f := cmd.Flags()
	addConfigPathFlag(f)
	f.StringVar(&mode, "mode", "health", "health, minimal or full")
	f.BoolVar(&consent, "consent", false, "authorize recording DNS and packet data on this network")
	f.StringVar(&targets, "targets", "", "comma-separated TCP endpoints")
	f.StringVar(&apps, "apps", "", "comma-separated application endpoints")
	f.BoolVar(&apply, "apply", false, "save the reviewed settings for the next start")
	return cmd
}

func newPresetCmd() *cobra.Command {
	var apply bool
	cmd := &cobra.Command{
		Use: "preset NAME", Short: "Preview or apply a packet RAM preset",
		Args: argsExit(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			path, _ := cmd.Flags().GetString("config")
			text, err := config.Preset(path, args[0], apply)
			if err != nil {
				return &exitError{code: ExitUsage, err: err}
			}
			_, err = fmt.Fprint(cmd.OutOrStdout(), text)
			return err
		},
	}
	cmd.Flags().BoolVar(&apply, "apply", false, "save the preset for the next start")
	return cmd
}

func newEstimateCmd() *cobra.Command {
	var rate float64
	cmd := &cobra.Command{
		Use: "estimate", Short: "Estimate history and writes from retained traffic",
		Args: argsExit(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := loadSettings(cmd)
			if err != nil {
				return err
			}
			text, err := config.Estimate(int64(s.RollingDisk), rate)
			if err != nil {
				return &exitError{code: ExitUsage, err: err}
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), text)
			return err
		},
	}
	addConfigPathFlag(cmd.Flags())
	cmd.Flags().Float64Var(&rate, "bytes-per-second", 0, "retained bytes per second")
	return cmd
}
