package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/spf13/cobra"

	"github.com/lanpus/lastgasp/internal/api"
	"github.com/lanpus/lastgasp/internal/capture"
	"github.com/lanpus/lastgasp/internal/daemon"
	"github.com/lanpus/lastgasp/internal/priv"
	"github.com/lanpus/lastgasp/internal/probe"
	"github.com/lanpus/lastgasp/internal/version"
)

func newServeCmd() *cobra.Command {
	var (
		dbPath          string
		addr            string
		iface           string
		timeout         time.Duration
		gwInterval      time.Duration
		inetInterval    time.Duration
		dnsInterval     time.Duration
		appInterval     time.Duration
		monitorInterval time.Duration
		targets         []string
		appTargets      []string
		publicDNS       string
		dnsName         string
		noICMP          bool
		budget          int
		parallel        int

		captureOn        bool
		captureIface     string
		captureProfile   string
		capturePromisc   bool
		captureDir       string
		captureRingBytes int64
		captureRingAge   time.Duration
	)

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the always-on recorder in the foreground (systemd runs this)",
		Long: "Serve watches host network state and probes each layer of the network ladder\n" +
			"on its own cadence, pausing and backing off on failures. Every probe result\n" +
			"and state change is recorded in SQLite, along with coverage rows that make\n" +
			"\"we were not watching\" (stopped, crashed, suspended) provable.\n\n" +
			"It also serves a read-only JSON API on loopback:\n" +
			"  GET /healthz  GET /v1/status  GET /v1/samples  GET /v1/events\n" +
			"  GET /v1/networks  GET /v1/coverage\n\n" +
			"Default cadence: gateway 2s, internet 5s, dns 10s, app 30s (app probes only\n" +
			"run when --app-target is given).",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := validateTargets(append(append([]string{}, targets...), appTargets...)); err != nil {
				return err
			}
			if err := checkLoopbackAddr(addr); err != nil {
				return err
			}
			profile, err := capture.ParseProfile(captureProfile)
			if err != nil {
				return &exitError{code: ExitUsage, err: err}
			}
			if capturePromisc {
				fmt.Fprintln(cmd.ErrOrStderr(),
					"lastgasp: promiscuous mode is on: every frame on the wire is captured, not only this machine's traffic.")
			}
			if captureOn && profile == capture.ProfileFull {
				fmt.Fprintln(cmd.ErrOrStderr(),
					"lastgasp: the full capture profile keeps every packet in full. It is more data than most incidents need.")
			}

			// Bind first so a busy port fails before anything touches the DB.
			ln, err := net.Listen("tcp", addr)
			if err != nil {
				return &exitError{code: ExitUsage, err: fmt.Errorf("serve: listen on %s: %w", addr, err)}
			}
			pinger := priv.NewPinger()
			if closer, ok := pinger.(io.Closer); ok {
				defer closer.Close()
			}
			opts := daemon.Options{
				DBPath:           dbPath,
				Version:          version.Version,
				Iface:            iface,
				Timeout:          timeout,
				IntervalGateway:  gwInterval,
				IntervalInternet: inetInterval,
				IntervalDNS:      dnsInterval,
				IntervalApp:      appInterval,
				MonitorInterval:  monitorInterval,
				InternetTargets:  targets,
				AppTargets:       appTargets,
				PublicResolver:   publicDNS,
				DNSName:          dnsName,
				NoICMP:           noICMP,
				BudgetPerMinute:  budget,
				MaxParallel:      parallel,
				Pinger:           pinger,
				Capture: daemon.CaptureConfig{
					Enabled:     captureOn,
					Interface:   captureIface,
					Profile:     profile,
					Promiscuous: capturePromisc,
					EvidenceDir: captureDir,
					RingBytes:   captureRingBytes,
					RingAge:     captureRingAge,
				},
			}
			d, err := daemon.New(opts)
			if err != nil {
				ln.Close()
				return &exitError{code: ExitUsage, err: fmt.Errorf("serve: %w", err)}
			}

			ctx, cancel := context.WithCancel(cmd.Context())
			defer cancel()

			srv := &http.Server{
				Handler:           api.Handler(d),
				ReadHeaderTimeout: 5 * time.Second,
				ReadTimeout:       10 * time.Second,
				WriteTimeout:      15 * time.Second,
				IdleTimeout:       60 * time.Second,
			}

			fmt.Fprintf(cmd.ErrOrStderr(), "lastgasp serve %s: api http://%s, db %s\n", version.Version, ln.Addr(), d.DBPath())

			runCh := make(chan error, 1)
			srvCh := make(chan error, 1)
			go func() { runCh <- d.Run(ctx) }()
			go func() {
				if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
					srvCh <- err
					return
				}
				srvCh <- nil
			}()

			var runErr, srvErr error
			runDone, srvDone := false, false
			select {
			case <-ctx.Done():
				// Interrupt or SIGTERM: shut down gracefully below.
			case runErr = <-runCh:
				runDone = true
				cancel()
			case srvErr = <-srvCh:
				srvDone = true
				cancel()
			}

			shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
			_ = srv.Shutdown(shutCtx)
			shutCancel()
			if !runDone {
				runErr = <-runCh
			}
			if !srvDone {
				srvErr = <-srvCh
			}
			if srvErr != nil {
				return &exitError{code: ExitUsage, err: fmt.Errorf("serve: api: %w", srvErr)}
			}
			if runErr != nil && !errors.Is(runErr, context.Canceled) {
				return &exitError{code: ExitUsage, err: fmt.Errorf("serve: %w", runErr)}
			}
			return nil
		},
	}

	f := cmd.Flags()
	f.StringVar(&dbPath, "db", daemon.DefaultDBPath(), "SQLite database path")
	f.StringVar(&addr, "addr", daemon.DefaultAddr, "loopback address for the read-only JSON API")
	f.StringVar(&iface, "iface", "", "interface to test (default: default-route interface)")
	f.DurationVar(&timeout, "timeout", time.Second, "per-probe timeout")
	f.DurationVar(&gwInterval, "gateway-interval", 2*time.Second, "gateway (ICMP) probe interval")
	f.DurationVar(&inetInterval, "internet-interval", 5*time.Second, "internet (TCP) probe interval")
	f.DurationVar(&dnsInterval, "dns-interval", 10*time.Second, "DNS probe interval")
	f.DurationVar(&appInterval, "app-interval", 30*time.Second, "app-layer TCP probe interval")
	f.DurationVar(&monitorInterval, "monitor-interval", 2*time.Second, "host snapshot / state-change polling interval")
	f.StringArrayVar(&targets, "target", nil, "TCP host:port target for the internet layer (repeatable; default 1.1.1.1:443, 8.8.8.8:443)")
	f.StringArrayVar(&appTargets, "app-target", nil, "TCP host:port target for the app layer (repeatable; none by default)")
	f.StringVar(&publicDNS, "public-dns", probe.DefaultPublicResolver, "public resolver IP compared against the configured resolver")
	f.StringVar(&dnsName, "dns-name", probe.DefaultDNSName, "domain name queried by the DNS probes")
	f.BoolVar(&noICMP, "no-icmp", false, "skip ICMP echo probes (useful without raw socket permission)")
	f.IntVar(&budget, "budget", 240, "global probe budget in probes per minute (shared by all layers)")
	f.IntVar(&parallel, "parallel", 2, "maximum concurrent probes inside one layer cycle")
	f.BoolVar(&captureOn, "capture", false, "capture packets into a rolling ring and freeze them per incident")
	f.StringVar(&captureIface, "capture-iface", "", "interface to capture on (default: the default-route interface)")
	f.StringVar(&captureProfile, "capture-profile", capture.ProfileNameMinimal, "capture profile: minimal (ARP, DHCP, DNS, ICMP full; TCP flags headers only) or full")
	f.BoolVar(&capturePromisc, "capture-promiscuous", false, "capture every frame on the wire, not only this machine's traffic")
	f.StringVar(&captureDir, "capture-dir", "", "directory for the frozen pcapng files (default: an evidence directory next to the database)")
	f.Int64Var(&captureRingBytes, "capture-ring-bytes", 64<<20, "memory budget of the rolling capture ring")
	f.DurationVar(&captureRingAge, "capture-ring-age", 10*time.Minute, "how far back the rolling capture ring reaches")
	return cmd
}

func validateTargets(targets []string) error {
	for _, t := range targets {
		host, port, err := net.SplitHostPort(t)
		if err != nil || host == "" || port == "" {
			return &exitError{code: ExitUsage, err: fmt.Errorf("invalid target %q: want host:port", t)}
		}
	}
	return nil
}

// checkLoopbackAddr keeps the unauthenticated read-only API on loopback.
func checkLoopbackAddr(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return &exitError{code: ExitUsage, err: fmt.Errorf("invalid --addr %q: want host:port", addr)}
	}
	if host == "localhost" {
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		return &exitError{code: ExitUsage, err: fmt.Errorf("refusing to bind the API to %q: it has no authentication and only binds loopback (for example %s)", addr, daemon.DefaultAddr)}
	}
	return nil
}
