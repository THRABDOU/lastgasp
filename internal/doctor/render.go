package doctor

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/lanpus/lastgasp/internal/diagnose"
)

// RenderText writes the human report: a layer ladder, then the verdict.
func RenderText(w io.Writer, r Report, version string) error {
	var b strings.Builder

	at := r.At.UTC().Format("2006-01-02 15:04:05 UTC")
	header := fmt.Sprintf("LastGasp doctor %s", version)
	if r.Host != "" {
		header += " · " + r.Host
	}
	header += " · " + at
	fmt.Fprintln(&b, header)
	var ctxLine []string
	if r.Interface != "" {
		ctxLine = append(ctxLine, "Interface: "+r.Interface)
	}
	if r.Gateway != "" {
		ctxLine = append(ctxLine, "Gateway: "+r.Gateway)
	}
	if len(ctxLine) > 0 {
		fmt.Fprintln(&b, strings.Join(ctxLine, "   "))
	}
	for _, n := range r.Notes {
		fmt.Fprintln(&b, "note: "+n)
	}
	fmt.Fprintln(&b)

	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  LAYER\tSTATUS\tDETAIL")
	for _, row := range r.Ladder {
		fmt.Fprintf(tw, "  %s\t%s\t%s\n", strings.ToUpper(row.Layer), row.Status, row.Summary)
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	v := r.Verdict
	fmt.Fprintln(&b)
	fmt.Fprintf(&b, "VERDICT  (%s, confidence: %s)\n", statusLine(v), v.Confidence)
	fmt.Fprintf(&b, "  %s\n", v.Verdict)
	fmt.Fprintln(&b)
	if len(v.RuledOut) > 0 {
		fmt.Fprintf(&b, "  ruled out   %s\n", strings.Join(v.RuledOut, ", "))
	}
	if v.NextStep != "" {
		fmt.Fprintf(&b, "  next step   %s\n", v.NextStep)
	}
	fmt.Fprintf(&b, "  exit code   %d (%s)\n", r.ExitCode, v.Status)

	_, err := io.WriteString(w, b.String())
	return err
}

func statusLine(v diagnose.Verdict) string {
	if v.Status == diagnose.StatusBroken {
		return "broken at " + v.BrokenLayer
	}
	return v.Status
}

// RenderSummary is a compact one-liner for scripts and the future status view.
func RenderSummary(r Report) string {
	v := r.Verdict
	if v.Status == diagnose.StatusBroken {
		return fmt.Sprintf("%s: broken at %s (%s confidence)", r.At.UTC().Format(time.RFC3339), v.BrokenLayer, v.Confidence)
	}
	return fmt.Sprintf("%s: %s (%s confidence)", r.At.UTC().Format(time.RFC3339), v.Status, v.Confidence)
}
