package cli

import (
	"fmt"
	"time"

	"github.com/pelletier/go-toml/v2"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/lanpus/lastgasp/internal/config"
	"github.com/lanpus/lastgasp/internal/daemon"
)

func newConfigCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "config", Short: "Inspect and validate recorder settings"}
	show := &cobra.Command{
		Use: "show", Short: "Print the effective settings as TOML without dashboard credentials",
		Args: argsExit(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, _, err := resolveSettings(cmd)
			if err != nil {
				return err
			}
			return toml.NewEncoder(cmd.OutOrStdout()).Encode(s)
		},
	}
	validate := &cobra.Command{
		Use: "validate", Short: "Check recorder settings without starting the service",
		Args: argsExit(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, _, err := resolveSettings(cmd)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "Configuration is valid.")
			return err
		},
	}
	addSettingsFlags(cmd.PersistentFlags())
	cmd.AddCommand(show, validate, newConfigEditCmd(), newPresetCmd())
	return cmd
}

func addSettingsFlags(f *pflag.FlagSet) {
	addConfigPathFlag(f)
	s := config.Defaults()
	bindSettings(f, &s)
}

func addConfigPathFlag(f *pflag.FlagSet) {
	f.String("config", config.DefaultPath(), "TOML configuration file (optional at the default path)")
}

func bindSettings(f *pflag.FlagSet, s *config.Settings) {
	f.StringVar(&s.DB, "db", s.DB, "SQLite database path")
	f.StringVar(&s.Addr, "addr", s.Addr, "loopback address for the read-only JSON API")
	f.StringVar(&s.Iface, "iface", s.Iface, "interface to test (default: default-route interface)")
	f.DurationVar((*time.Duration)(&s.Timeout), "timeout", time.Duration(s.Timeout), "per-probe timeout")
	f.DurationVar((*time.Duration)(&s.GatewayInterval), "gateway-interval", time.Duration(s.GatewayInterval), "gateway (ICMP) probe interval")
	f.DurationVar((*time.Duration)(&s.InternetInterval), "internet-interval", time.Duration(s.InternetInterval), "internet (TCP) probe interval")
	f.DurationVar((*time.Duration)(&s.DNSInterval), "dns-interval", time.Duration(s.DNSInterval), "DNS probe interval")
	f.DurationVar((*time.Duration)(&s.AppInterval), "app-interval", time.Duration(s.AppInterval), "app-layer TCP probe interval")
	f.DurationVar((*time.Duration)(&s.MonitorInterval), "monitor-interval", time.Duration(s.MonitorInterval), "host snapshot / state-change polling interval")
	f.StringArrayVar(&s.Targets, "target", s.Targets, "TCP host:port target for the internet layer (repeatable)")
	f.StringArrayVar(&s.AppTargets, "app-target", s.AppTargets, "TCP host:port target for the app layer (repeatable)")
	f.StringVar(&s.PublicDNS, "public-dns", s.PublicDNS, "public resolver IP compared against the configured resolver")
	f.StringVar(&s.DNSName, "dns-name", s.DNSName, "domain name queried by the DNS probes")
	f.BoolVar(&s.NoICMP, "no-icmp", s.NoICMP, "skip ICMP echo probes (useful without raw socket permission)")
	f.IntVar(&s.Budget, "budget", s.Budget, "global probe budget in probes per minute (shared by all layers)")
	f.IntVar(&s.Parallel, "parallel", s.Parallel, "maximum concurrent probes inside one layer cycle")
	f.BoolVar(&s.Capture, "capture", s.Capture, "capture packets into a rolling ring and freeze them per incident")
	f.StringVar(&s.CaptureIface, "capture-iface", s.CaptureIface, "pin capture to this interface (default: follow the monitored interface)")
	f.StringVar(&s.CaptureProfile, "capture-profile", s.CaptureProfile, "capture profile: minimal (ARP, DHCP, DNS, ICMP full; TCP flags headers only) or full")
	f.BoolVar(&s.CapturePromisc, "capture-promiscuous", s.CapturePromisc, "capture every frame on the wire, not only this machine's traffic")
	f.StringVar(&s.CaptureDir, "capture-dir", s.CaptureDir, "directory for frozen pcapng files (default: an evidence directory next to the database)")
	f.Int64Var((*int64)(&s.RingBytes), "capture-ring-bytes", int64(s.RingBytes), "memory budget of the rolling capture ring")
	f.DurationVar((*time.Duration)(&s.RingAge), "capture-ring-age", time.Duration(s.RingAge), "how far back the rolling capture ring reaches")
	f.DurationVar((*time.Duration)(&s.CaptureAfter), "capture-after", time.Duration(s.CaptureAfter), "follow-up period before freezing incident evidence")
	f.Int64Var((*int64)(&s.RollingDisk), "capture-disk-bytes", int64(s.RollingDisk), "opt-in rolling disk budget in bytes (0 disables disk recording)")
	f.Int64Var((*int64)(&s.SegmentSize), "capture-segment-bytes", int64(s.SegmentSize), "rolling pcapng segment size in bytes (default: up to 16 MiB)")
	f.BoolVar(&s.NoUI, "no-ui", s.NoUI, "do not serve the web UI or create a token; JSON API only")
}

func loadSettings(cmd *cobra.Command) (config.Settings, error) {
	flags := cmd.Flags()
	path, err := flags.GetString("config")
	if err != nil {
		return config.Settings{}, &exitError{code: ExitUsage, err: err}
	}
	s, err := config.Load(path, flags.Changed("config"))
	if err != nil {
		return config.Settings{}, &exitError{code: ExitUsage, err: err}
	}
	return s, nil
}

// Read-only commands use the same database and API defaults as serve. An
// explicit client address or database path still wins over the saved setting.
func clientPaths(cmd *cobra.Command, db, addr *string) error {
	flags := cmd.Flags()
	if flags.Changed("db") && (addr == nil || flags.Changed("addr")) && !flags.Changed("config") {
		return nil
	}
	s, err := loadSettings(cmd)
	if err != nil {
		return err
	}
	if !flags.Changed("db") {
		*db = s.DB
	}
	if addr != nil && !flags.Changed("addr") {
		if err := config.CheckLoopbackAddr(s.Addr); err != nil {
			return &exitError{code: ExitUsage, err: err}
		}
		*addr = s.Addr
	}
	return nil
}

func resolveSettings(cmd *cobra.Command) (config.Settings, daemon.Options, error) {
	s, err := loadSettings(cmd)
	if err != nil {
		return config.Settings{}, daemon.Options{}, err
	}
	// Reuse the same bindings for the saved values. Visit only explicit flags,
	// including false booleans. Repeated targets replace the entire saved list.
	effective := pflag.NewFlagSet("settings", pflag.ContinueOnError)
	bindSettings(effective, &s)
	cmd.Flags().Visit(func(flag *pflag.Flag) {
		dst := effective.Lookup(flag.Name)
		if dst == nil || err != nil {
			return
		}
		if list, ok := flag.Value.(pflag.SliceValue); ok {
			err = dst.Value.(pflag.SliceValue).Replace(list.GetSlice())
		} else {
			err = dst.Value.Set(flag.Value.String())
		}
	})
	if err != nil {
		return config.Settings{}, daemon.Options{}, &exitError{code: ExitUsage, err: err}
	}
	opts, err := s.DaemonOptions()
	if err != nil {
		return config.Settings{}, daemon.Options{}, &exitError{code: ExitUsage, err: err}
	}
	return s, opts, nil
}
