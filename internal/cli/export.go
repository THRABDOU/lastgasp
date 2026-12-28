package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/lanpus/lastgasp/internal/bundle"
	"github.com/lanpus/lastgasp/internal/capture"
	"github.com/lanpus/lastgasp/internal/daemon"
	"github.com/lanpus/lastgasp/internal/event"
	"github.com/lanpus/lastgasp/internal/store"
	"github.com/lanpus/lastgasp/internal/version"
)

// newExportCmd exports one incident as a bundle.
func newExportCmd() *cobra.Command {
	var (
		dbPath   string
		outPath  string
		redacted bool
		offline  bool
	)

	cmd := &cobra.Command{
		Use:   "export <incident-id>",
		Short: "Export one incident as a .gasp bundle (timeline, packets, report)",
		Long: "Export writes one incident to a single file: the verdict, the whole\n" +
			"timeline, the packets of the freeze window and a self-contained HTML\n" +
			"report. The file opens on any machine, needs no privileges and needs no\n" +
			"network.\n\n" +
			"With --redact the identifying information is removed from the report and\n" +
			"from the packets: MAC addresses, IP addresses, host names, Wi-Fi names\n" +
			"and DNS queries are replaced by consistent pseudonyms, so two hosts are\n" +
			"still two hosts but nobody is named.\n\n" +
			"Exit codes: 0 the bundle was written, 3 usage or environment error.",
		Args: argsExit(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := clientPaths(cmd, &dbPath, nil); err != nil {
				return err
			}
			ctx := cmd.Context()
			id := args[0]
			out := outPath
			if out == "" {
				out = id + ".gasp"
			}
			b, notes, err := buildBundle(ctx, dbPath, id, redacted)
			if err != nil {
				if errors.Is(err, store.ErrNoIncident) {
					return &exitError{code: ExitUsage, err: fmt.Errorf("no incident %q", id)}
				}
				if errors.Is(err, store.ErrNoDatabase) {
					return &exitError{code: ExitUsage, err: fmt.Errorf("export: no database at %s", dbPath)}
				}
				return &exitError{code: ExitUsage, err: fmt.Errorf("export: %w", err)}
			}
			opts := bundle.Options{
				CreatedAt: time.Now().UTC(),
				Tool:      "lastgasp " + version.Version,
				Host:      hostInfo(),
				Redacted:  redacted,
				Notes:     notes,
			}
			if err := bundle.WriteFile(out, b, opts); err != nil {
				return &exitError{code: ExitUsage, err: fmt.Errorf("export: %w", err)}
			}
			st, _ := os.Stat(out)
			size := int64(0)
			if st != nil {
				size = st.Size()
			}
			fmt.Fprintf(cmd.OutOrStdout(), "wrote %s (%s, %d packets, %d events)\n",
				out, humanBytes(size), len(b.Packets), len(b.Events))
			if redacted {
				fmt.Fprintln(cmd.OutOrStdout(), "the bundle was redacted: addresses, names and queries are pseudonyms")
			}
			return nil
		},
	}

	f := cmd.Flags()
	addConfigPathFlag(f)
	f.StringVar(&dbPath, "db", defaultDBPath(), "database to read the incident from")
	f.StringVar(&outPath, "out", "", "file to write (default: <incident-id>.gasp)")
	f.BoolVar(&redacted, "redact", false, "remove identifying information from the report and the packets")
	f.BoolVar(&offline, "offline", true, "read the database read-only (export never talks to the daemon)")
	return cmd
}

// buildBundle assembles the bundle of one incident.
func buildBundle(ctx context.Context, dbPath, id string, redacted bool) (*bundle.Bundle, []string, error) {
	st, err := store.OpenReadOnly(dbPath)
	if err != nil {
		return nil, nil, err
	}
	defer st.Close()

	inc, ok, err := st.IncidentByID(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	if !ok {
		return nil, nil, store.ErrNoIncident
	}
	events, err := st.IncidentEvidence(ctx, inc)
	if err != nil {
		return nil, nil, err
	}
	var notes []string
	packets, hasCapture, err := loadCapture(ctx, st, inc, &notes)
	if err != nil {
		return nil, nil, err
	}

	b := &bundle.Bundle{
		Incident:   inc,
		Events:     events,
		Packets:    packets,
		HasCapture: hasCapture,
	}
	if redacted {
		host := hostInfo()
		redactedBundle, err := bundle.Redact(b, bundle.RedactOptions{
			Host:  host,
			Extra: extraSecrets(inc, events),
		})
		if err != nil {
			return nil, nil, err
		}
		b = redactedBundle
	}
	// The report is rendered from the final data, so it never shows a secret
	// the capture already hides.
	host := hostInfo()
	if redacted {
		// The host name is one of the secrets the redaction removes.
		host.Hostname = ""
	}
	opts := bundle.Options{
		CreatedAt: time.Now().UTC(),
		Tool:      "lastgasp " + version.Version,
		Host:      host,
		Redacted:  redacted,
		Notes:     notes,
	}
	report, err := bundle.ReportHTML(b, opts)
	if err != nil {
		return nil, nil, err
	}
	b.Report = report
	return b, notes, nil
}

// loadCapture reads the pcapng file of an incident, if there is one.
func loadCapture(ctx context.Context, st *store.Store, inc store.Incident, notes *[]string) ([]capture.Packet, bool, error) {
	rows, err := st.EvidenceForIncident(ctx, inc.ID)
	if err != nil {
		return nil, false, err
	}
	for _, ev := range rows {
		if ev.Kind != store.EvidenceCapture {
			continue
		}
		data, err := os.ReadFile(ev.Path)
		if err != nil {
			*notes = append(*notes, fmt.Sprintf("the capture file %s could not be read: %v", ev.Path, err))
			return nil, false, nil
		}
		packets, err := capture.ReadPcapng(strings.NewReader(string(data)))
		if err != nil {
			*notes = append(*notes, fmt.Sprintf("the capture file %s could not be read: %v", ev.Path, err))
			return nil, false, nil
		}
		if ev.Truncated {
			*notes = append(*notes, "the capture was cut: "+ev.CutNote)
		}
		return packets, true, nil
	}
	*notes = append(*notes, "no packets were captured for this incident")
	return nil, false, nil
}

// extraSecrets collects the names that must not leave the machine.
func extraSecrets(inc store.Incident, events []event.Event) []string {
	var out []string
	for _, ev := range events {
		if ssid := ev.Str("ssid"); ssid != "" {
			out = append(out, ssid)
		}
		if name := ev.Str("hostname"); name != "" {
			out = append(out, name)
		}
	}
	return out
}

// hostInfo describes this machine for the manifest.
func hostInfo() bundle.HostInfo {
	name, _ := os.Hostname()
	return bundle.HostInfo{
		Hostname: name,
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
		Version:  version.Version,
	}
}

// humanBytes renders a size in a readable way.
func humanBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f kB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

// defaultDBPath is the database path the commands read by default.
func defaultDBPath() string {
	return daemon.DefaultDBPath()
}
