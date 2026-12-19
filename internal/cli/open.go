package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/lanpus/lastgasp/internal/bundle"
	"github.com/lanpus/lastgasp/internal/capture"
	"github.com/lanpus/lastgasp/internal/diagnose"
)

// newOpenCmd replays a bundle.
func newOpenCmd() *cobra.Command {
	var (
		at       string
		window   time.Duration
		asJSON   bool
		color    string
		htmlPath string
		packets  bool
	)

	cmd := &cobra.Command{
		Use:   "open <bundle.gasp>",
		Short: "Open a bundle: the verdict, the timeline and the packets that match it",
		Long: "Open reads a bundle — the file `lastgasp export` writes — and replays it.\n" +
			"No privileges are needed: the bundle is a file, and everything the replay\n" +
			"shows comes out of it.\n\n" +
			"Without --at it prints the whole timeline. With --at it scrubs to that\n" +
			"moment: the state of every layer and the packets around it. The time is\n" +
			"RFC 3339 (2026-01-02T15:04:05Z) or a number of seconds after the start of\n" +
			"the incident.\n\n" +
			"Exit codes: 0 the bundle was read, 3 usage or environment error.",
		Args: argsExit(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := args[0]
			b, err := bundle.ReadFile(path, bundle.Limits{})
			if err != nil {
				if errors.Is(err, bundle.ErrBadBundle) {
					return &exitError{code: ExitUsage, err: fmt.Errorf("open: %w", err)}
				}
				return &exitError{code: ExitUsage, err: fmt.Errorf("open: %w", err)}
			}
			if htmlPath != "" {
				if err := os.WriteFile(htmlPath, b.Report, 0o644); err != nil {
					return &exitError{code: ExitUsage, err: fmt.Errorf("open: write report: %w", err)}
				}
				fmt.Fprintf(cmd.OutOrStdout(), "wrote %s\n", htmlPath)
				return nil
			}

			replay := bundle.NewReplay(b)
			scrub, err := parseScrubTime(at, replay)
			if err != nil {
				return &exitError{code: ExitUsage, err: fmt.Errorf("open: %w", err)}
			}

			if asJSON {
				return writeReplayJSON(cmd.OutOrStdout(), b, replay, scrub, window)
			}
			c := newColorizer(cmd.OutOrStdout(), color)
			writeReplay(cmd.OutOrStdout(), b, replay, scrub, window, c, packets)
			return nil
		},
	}

	f := cmd.Flags()
	f.StringVar(&at, "at", "", "scrub to this moment (RFC 3339 or seconds after the start)")
	f.DurationVar(&window, "window", 30*time.Second, "how much context to show around the scrubbed moment")
	f.BoolVar(&asJSON, "json", false, "print one JSON document instead of text")
	f.StringVar(&color, "color", "auto", "colorize the output: auto, always or never")
	f.StringVar(&htmlPath, "html", "", "write the embedded HTML report to this file and stop")
	f.BoolVar(&packets, "packets", false, "also list the packets of the window")
	return cmd
}

// parseScrubTime reads the --at value. An empty value means "no scrub".
func parseScrubTime(at string, replay *bundle.Replay) (time.Time, error) {
	at = strings.TrimSpace(at)
	if at == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, at); err == nil {
		return t.UTC(), nil
	}
	// A number of seconds after the start of the incident.
	var secs float64
	if _, err := fmt.Sscanf(at, "%g", &secs); err == nil {
		base := replay.From
		if base.IsZero() {
			base = time.Now()
		}
		return base.Add(time.Duration(secs * float64(time.Second))).UTC(), nil
	}
	return time.Time{}, fmt.Errorf("cannot read %q as a time (want RFC 3339 or seconds after the start)", at)
}

// writeReplay prints the bundle: the verdict first, then the timeline, then
// the state at the scrubbed moment.
func writeReplay(w io.Writer, b *bundle.Bundle, replay *bundle.Replay, scrub time.Time, window time.Duration, c *colorizer, withPackets bool) {
	var v diagnose.Verdict
	if err := json.Unmarshal(b.Incident.Verdict, &v); err == nil && v.Status != "" {
		fmt.Fprintf(w, "%s\n", c.bold("Verdict"))
		fmt.Fprintf(w, "  status:     %s\n", c.status(v.Status))
		fmt.Fprintf(w, "  confidence: %s\n", v.Confidence)
		if v.BrokenLayer != "" {
			fmt.Fprintf(w, "  layer:      %s\n", v.BrokenLayer)
		}
		if v.Verdict != "" {
			writeProse(w, "  ", v.Verdict)
		}
		if v.NextStep != "" {
			writeProse(w, "  next step:  ", v.NextStep)
		}
		if len(v.RuledOut) > 0 {
			fmt.Fprintf(w, "  ruled out:  %s\n", strings.Join(v.RuledOut, ", "))
		}
		fmt.Fprintln(w)
	}

	fmt.Fprintf(w, "%s\n", c.bold("Bundle "+b.Incident.ID))
	fmt.Fprintf(w, "  format:     %s\n", b.Manifest.Format)
	fmt.Fprintf(w, "  created:    %s\n", b.Manifest.CreatedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(w, "  incident:   %s / %s / %s\n", b.Incident.Kind, b.Incident.Layer, b.Incident.Phase)
	fmt.Fprintf(w, "  started:    %s\n", b.Incident.StartedAt.UTC().Format(time.RFC3339))
	if !b.Incident.EndedAt.IsZero() {
		fmt.Fprintf(w, "  ended:      %s\n", b.Incident.EndedAt.UTC().Format(time.RFC3339))
	}
	if b.Manifest.Redacted {
		fmt.Fprintf(w, "  redacted:   yes\n")
	}
	fmt.Fprintf(w, "  events:     %d\n", len(b.Events))
	fmt.Fprintf(w, "  packets:    %d\n", len(b.Packets))
	fmt.Fprintln(w)

	if !scrub.IsZero() {
		fmt.Fprintf(w, "%s %s\n", c.bold("At"), scrub.UTC().Format(time.RFC3339))
		for _, st := range replay.StatesAt(scrub) {
			fmt.Fprintf(w, "  %-9s %s  %s\n", st.Layer, c.state(st.State), st.Detail)
		}
		fmt.Fprintln(w)
	}

	fmt.Fprintf(w, "%s\n", c.bold("Timeline"))
	steps := replay.Steps()
	if len(steps) == 0 {
		fmt.Fprintln(w, "  (the timeline is empty)")
	}
	for _, s := range steps {
		marker := " "
		if !scrub.IsZero() && !s.At.After(scrub) {
			marker = ">"
		}
		fmt.Fprintf(w, " %s %s  %-8s %-12s %s\n",
			marker,
			s.At.UTC().Format("15:04:05.000"),
			s.Layer,
			s.Kind,
			s.Detail)
	}

	if withPackets || !scrub.IsZero() {
		pkts := replay.Packets
		if !scrub.IsZero() {
			pkts = replay.PacketsAround(scrub, window)
		}
		fmt.Fprintln(w)
		fmt.Fprintf(w, "%s (%d)\n", c.bold("Packets"), len(pkts))
		for _, p := range pkts {
			sum := capture.Summarize(p)
			fmt.Fprintf(w, "  %s  %-24s  kept %4d B  wire %4d B\n",
				p.At.UTC().Format("15:04:05.000"),
				packetLine(sum),
				sum.Kept,
				sum.Length)
		}
	}
}

// packetLine describes one packet in a single line.
func packetLine(s capture.PacketSummary) string {
	f := s.Frame
	switch {
	case f.ARP:
		return "ARP"
	case f.IsUDP() && f.HasUDPPort(capture.PortDNS):
		return "DNS " + strings.Join(f.DNSNames, " ")
	case f.IsUDP() && (f.HasUDPPort(capture.PortDHCP) || f.HasUDPPort(capture.PortDHCPClient)):
		return "DHCP"
	case f.Protocol == capture.ProtoICMP:
		return "ICMP"
	case f.Protocol == capture.ProtoICMPv6:
		return "ICMPv6"
	case f.IsTCP():
		return fmt.Sprintf("TCP %d -> %d", f.SrcPort, f.DstPort)
	default:
		return "frame"
	}
}

// writeReplayJSON prints the replay as one JSON document.
func writeReplayJSON(w io.Writer, b *bundle.Bundle, replay *bundle.Replay, scrub time.Time, window time.Duration) error {
	payload := map[string]any{
		"schema":   "lastgasp.replay.v1",
		"manifest": b.Manifest,
		"incident": b.Incident,
		"events":   replay.Steps(),
		"packets":  replay.Packets,
	}
	if !scrub.IsZero() {
		payload["at"] = scrub.UTC()
		payload["states"] = replay.StatesAt(scrub)
		payload["window_packets"] = replay.PacketsAround(scrub, window)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(payload)
}

// colorizer prints with or without ANSI colors.
type colorizer struct {
	enabled bool
}

func newColorizer(w io.Writer, mode string) *colorizer {
	switch strings.ToLower(mode) {
	case "always":
		return &colorizer{enabled: true}
	case "never":
		return &colorizer{enabled: false}
	}
	return &colorizer{enabled: os.Getenv("NO_COLOR") == "" && isTerminal(w)}
}

// isTerminal reports whether the writer looks like a terminal.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return st.Mode()&os.ModeCharDevice != 0
}

func (c *colorizer) wrap(code, s string) string {
	if !c.enabled || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (c *colorizer) bold(s string) string   { return c.wrap("1", s) }
func (c *colorizer) green(s string) string  { return c.wrap("32", s) }
func (c *colorizer) red(s string) string    { return c.wrap("31", s) }
func (c *colorizer) yellow(s string) string { return c.wrap("33", s) }
func (c *colorizer) grey(s string) string   { return c.wrap("90", s) }

// status colors a verdict status.
func (c *colorizer) status(s string) string {
	switch s {
	case diagnose.StatusHealthy:
		return c.green(s)
	case diagnose.StatusBroken:
		return c.red(s)
	case diagnose.StatusDegraded:
		return c.yellow(s)
	default:
		return c.grey(s)
	}
}

// state colors a layer state.
func (c *colorizer) state(s string) string {
	switch s {
	case bundle.StateUp:
		return c.green(s)
	case bundle.StateDown:
		return c.red(s)
	case bundle.StateDegraded:
		return c.yellow(s)
	default:
		return c.grey(s)
	}
}

// writeProse wraps human-facing text while leaving JSON and identifiers intact.
func writeProse(w io.Writer, prefix, text string) {
	if !isTerminal(w) {
		fmt.Fprintln(w, prefix+text)
		return
	}
	width := 80
	if columns, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && columns >= 32 && columns < 120 {
		width = columns
	}
	line := prefix
	for _, word := range strings.Fields(text) {
		if len(line) > len(prefix) && utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) > width {
			fmt.Fprintln(w, line)
			line = strings.Repeat(" ", len(prefix))
		}
		if len(line) > len(prefix) {
			line += " "
		}
		line += word
	}
	fmt.Fprintln(w, line)
}
