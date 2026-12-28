package cli

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/lanpus/lastgasp/internal/doctor"
	"github.com/lanpus/lastgasp/internal/event"
	"github.com/lanpus/lastgasp/internal/platform"
	"github.com/lanpus/lastgasp/internal/probe"
	"github.com/lanpus/lastgasp/internal/version"
)

func newDoctorCmd() *cobra.Command {
	var (
		jsonOut   bool
		timeout   time.Duration
		iface     string
		targets   []string
		publicDNS string
		dnsName   string
		noICMP    bool
	)

	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "One-shot health check: name the broken layer right now",
		Long: "Doctor walks the network ladder once — link, address, gateway, internet, DNS —\n" +
			"prints the state of each layer, and gives one plain-language verdict with\n" +
			"the evidence behind it.\n\n" +
			"Exit codes: 0 healthy, 1 degraded or unknown, 2 broken, 3 usage error.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			for _, t := range targets {
				if !strings.Contains(t, ":") {
					return &exitError{code: ExitUsage, err: fmt.Errorf("invalid --target %q: want host:port", t)}
				}
			}
			host := platform.Native()
			opts := doctor.Options{
				Iface:           iface,
				Timeout:         timeout,
				InternetTargets: targets,
				PublicResolver:  publicDNS,
				DNSName:         dnsName,
				NoICMP:          noICMP,
				Clock:           event.Real{},
				Snapshotter:     host.Snapshotter,
			}
			if !noICMP {
				opts.Pinger = host.NewPinger()
				if closer, ok := opts.Pinger.(interface{ Close() error }); ok {
					defer closer.Close()
				}
			}
			report, err := doctor.Run(cmd.Context(), opts)
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				if err := enc.Encode(report); err != nil {
					return err
				}
			} else if err := doctor.RenderText(out, report, version.Version); err != nil {
				return err
			}

			if report.ExitCode != ExitHealthy {
				return &exitError{code: report.ExitCode}
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&jsonOut, "json", false, "output the full report as JSON")
	cmd.Flags().DurationVar(&timeout, "timeout", 4*time.Second, "per-probe timeout")
	cmd.Flags().StringVar(&iface, "iface", "", "interface to test (default: default-route interface)")
	cmd.Flags().StringArrayVar(&targets, "target", nil, "TCP host:port target for the Internet layer (repeatable; default 1.1.1.1:443, 8.8.8.8:443)")
	cmd.Flags().StringVar(&publicDNS, "public-dns", probe.DefaultPublicResolver, "public resolver IP compared against the configured resolver")
	cmd.Flags().StringVar(&dnsName, "dns-name", probe.DefaultDNSName, "domain name queried by the DNS probes")
	cmd.Flags().BoolVar(&noICMP, "no-icmp", false, "skip ICMP echo probes (useful without raw socket permission)")
	return cmd
}
