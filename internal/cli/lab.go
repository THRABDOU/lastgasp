package cli

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/lanpus/lastgasp/internal/academy"
	"github.com/lanpus/lastgasp/internal/diagnose"
	"github.com/lanpus/lastgasp/internal/event"
)

// newLabCmd is the rootless way to practise reading network evidence:
// five realistic failures, a question before the answer, and the verdict the
// real diagnosis rules produce for the scenario.
func newLabCmd() *cobra.Command {
	var (
		answer int
		asJSON bool
		list   bool
	)
	cmd := &cobra.Command{
		Use:   "lab [scenario]",
		Short: "Practise diagnosing network failures with guided scenarios (no root needed)",
		Long: "Lab mode walks through five realistic network failures: rogue DHCP, a flapping link,\n" +
			"an upstream blackhole, a dead DNS resolver and DNS hijacking. Each scenario shows a\n" +
			"short story and the evidence the recorder would have collected, asks which layer is\n" +
			"broken before revealing anything, and then shows the verdict computed by the same\n" +
			"diagnosis rules a live incident uses.\n\n" +
			"With no argument it asks for a scenario and an answer on standard input. Pass a\n" +
			"scenario id (or its number) and --answer N for a non-interactive run. Answers are\n" +
			"numbered from 1.\n\n" +
			"Exit codes: 0 correct answer (or --list), 1 wrong answer, 3 usage error.",
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) > 1 {
				return &exitError{code: ExitUsage, err: fmt.Errorf("lab: expected at most one scenario, got %d arguments", len(args))}
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			all := academy.All()

			if list {
				if len(args) > 0 || cmd.Flags().Changed("answer") {
					return &exitError{code: ExitUsage, err: fmt.Errorf("lab: --list takes no scenario or --answer")}
				}
				if asJSON {
					type summary struct {
						ID    string `json:"id"`
						Title string `json:"title"`
						Layer string `json:"layer"`
					}
					doc := struct {
						Schema    string    `json:"schema"`
						Scenarios []summary `json:"scenarios"`
					}{Schema: academy.Schema}
					for _, s := range all {
						doc.Scenarios = append(doc.Scenarios, summary{ID: s.ID, Title: s.Title, Layer: s.Layer})
					}
					return writeLabJSON(out, doc)
				}
				writeLabList(out, all)
				return nil
			}

			in := bufio.NewReader(cmd.InOrStdin())
			var sc academy.Scenario
			if len(args) == 1 {
				found, ok := resolveScenario(all, args[0])
				if !ok {
					return &exitError{code: ExitUsage, err: fmt.Errorf("lab: unknown scenario %q (try `lastgasp lab --list`)", args[0])}
				}
				sc = found
			} else {
				fmt.Fprintln(out, "Scenarios:")
				writeLabList(out, all)
				fmt.Fprint(out, "scenario> ")
				line, err := in.ReadString('\n')
				if err != nil && strings.TrimSpace(line) == "" {
					return &exitError{code: ExitUsage, err: fmt.Errorf("lab: no scenario given on standard input")}
				}
				found, ok := resolveScenario(all, strings.TrimSpace(line))
				if !ok {
					return &exitError{code: ExitUsage, err: fmt.Errorf("lab: unknown scenario %q (try `lastgasp lab --list`)", strings.TrimSpace(line))}
				}
				sc = found
			}

			// Show the story, the evidence and the question before any answer.
			if !asJSON {
				writeLabScenario(out, sc)
			}

			given := 0 // 1-based as the student sees it
			if cmd.Flags().Changed("answer") {
				given = answer
			} else {
				if asJSON {
					// JSON is the scriptable interface: an answer is required,
					// never guessed and never prompted for on stdout.
					return &exitError{code: ExitUsage, err: fmt.Errorf("lab: --json needs --answer N (1-%d)", len(sc.Choices))}
				}
				fmt.Fprintf(out, "answer> ")
				line, err := in.ReadString('\n')
				if err != nil && strings.TrimSpace(line) == "" {
					return &exitError{code: ExitUsage, err: fmt.Errorf("lab: no answer given on standard input")}
				}
				n, convErr := strconv.Atoi(strings.TrimSpace(line))
				if convErr != nil {
					return &exitError{code: ExitUsage, err: fmt.Errorf("lab: answer must be a number from 1 to %d", len(sc.Choices))}
				}
				given = n
			}
			if given < 1 || given > len(sc.Choices) {
				return &exitError{code: ExitUsage, err: fmt.Errorf("lab: answer %d is out of range (choose 1-%d)", given, len(sc.Choices))}
			}

			idx := given - 1
			correct := sc.Check(idx)
			v := sc.Verdict()

			if asJSON {
				type scenarioRef struct {
					ID    string `json:"id"`
					Title string `json:"title"`
					Layer string `json:"layer"`
				}
				doc := struct {
					Schema      string           `json:"schema"`
					Scenario    scenarioRef      `json:"scenario"`
					Question    string           `json:"question"`
					Choices     []string         `json:"choices"`
					Given       int              `json:"given"`
					Correct     bool             `json:"correct"`
					Answer      int              `json:"answer"`
					Explanation string           `json:"explanation"`
					NextStep    string           `json:"next_step"`
					Verdict     diagnose.Verdict `json:"verdict"`
				}{
					Schema:      academy.Schema,
					Scenario:    scenarioRef{ID: sc.ID, Title: sc.Title, Layer: sc.Layer},
					Question:    sc.Question,
					Choices:     labChoiceTexts(sc),
					Given:       given,
					Correct:     correct,
					Answer:      sc.Answer + 1,
					Explanation: sc.Explanation,
					NextStep:    sc.NextStep,
					Verdict:     v,
				}
				if err := writeLabJSON(out, doc); err != nil {
					return err
				}
				if !correct {
					return &exitError{code: ExitDegraded}
				}
				return nil
			}

			if correct {
				fmt.Fprintln(out, "Correct.")
			} else {
				fmt.Fprintf(out, "Not quite — the answer is %d.\n", sc.Answer+1)
			}
			fmt.Fprintln(out)
			fmt.Fprintf(out, "Why: %s\n", sc.Explanation)
			fmt.Fprintln(out)
			writeLabVerdict(out, v)
			if !correct {
				return &exitError{code: ExitDegraded}
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.IntVar(&answer, "answer", 0, "answer to check (1-based choice number); skips the answer prompt")
	f.BoolVar(&asJSON, "json", false, "print the result as JSON (lastgasp.lab.v1)")
	f.BoolVar(&list, "list", false, "list the scenarios and exit")
	return cmd
}

// resolveScenario accepts a scenario id or its 1-based number in the list.
func resolveScenario(all []academy.Scenario, arg string) (academy.Scenario, bool) {
	if n, err := strconv.Atoi(arg); err == nil {
		if n >= 1 && n <= len(all) {
			return all[n-1], true
		}
		return academy.Scenario{}, false
	}
	return academy.ByID(arg)
}

func labChoiceTexts(s academy.Scenario) []string {
	out := make([]string, len(s.Choices))
	for i, c := range s.Choices {
		out[i] = c.Text
	}
	return out
}

func writeLabList(w io.Writer, all []academy.Scenario) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  #\tID\tLAYER\tTITLE")
	for i, s := range all {
		fmt.Fprintf(tw, "  %d\t%s\t%s\t%s\n", i+1, s.ID, s.Layer, s.Title)
	}
	_ = tw.Flush()
}

func writeLabScenario(w io.Writer, s academy.Scenario) {
	fmt.Fprintln(w, "LASTGASP / OFFLINE LAB")
	fmt.Fprintf(w, "%s\n", s.Title)
	writeProse(w, "", s.Story)
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Evidence:")
	for _, e := range s.Events {
		fmt.Fprintf(w, "  %s  %-8s %-12s %s\n",
			e.At.UTC().Format("15:04:05.000"), e.Layer.String(), e.Kind, labEventDetail(e))
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "Question: %s\n", s.Question)
	for i, c := range s.Choices {
		fmt.Fprintf(w, "  %d) %s\n", i+1, c.Text)
	}
	fmt.Fprintln(w)
}

// labEventDetail is the one-line description of an event for the lab
// timeline. It mirrors the wording the verdict's evidence uses.
func labEventDetail(e event.Event) string {
	switch e.Kind {
	case event.KindLinkState:
		if e.Bool("up") && e.Bool("carrier") {
			return fmt.Sprintf("%s: up, carrier present", e.Iface)
		}
		if e.Bool("up") {
			return fmt.Sprintf("%s: up, no carrier", e.Iface)
		}
		return fmt.Sprintf("%s: administratively down", e.Iface)
	case event.KindAddressState:
		usable := labStrings(e, "usable")
		ll := labStrings(e, "link_local")
		switch {
		case len(usable) > 0:
			return "usable address " + strings.Join(usable, ", ")
		case len(ll) > 0:
			return "self-assigned (link-local) " + strings.Join(ll, ", ")
		default:
			return "no usable address"
		}
	case event.KindGatewayState:
		resolved := "not resolved"
		if e.Bool("resolved") {
			resolved = "resolved"
		}
		return fmt.Sprintf("%s %s (mac %s, neighbour %s)", e.Str("ip"), resolved, e.Str("mac"), e.Str("neigh"))
	case event.KindProbeOK:
		return fmt.Sprintf("%s %s %s ok, %.1f ms", e.Str("proto"), e.Str("role"), e.Str("target"), e.Float("latency_ms"))
	case event.KindProbeFail:
		detail := fmt.Sprintf("%s %s %s failed: %s", e.Str("proto"), e.Str("role"), e.Str("target"), e.Str("class"))
		if t := e.Str("error"); t != "" {
			detail += " (" + t + ")"
		}
		return detail
	case event.KindDHCPNAK:
		return fmt.Sprintf("DHCP NAK from server %s for address %s", e.Str("server"), e.Str("address"))
	default:
		return formatEventData(e.Data)
	}
}

// labStrings reads a string-slice field from event data.
func labStrings(e event.Event, key string) []string {
	switch v := e.Data[key].(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// formatEventData renders arbitrary event data as sorted key=value pairs.
func formatEventData(data map[string]any) string {
	if len(data) == 0 {
		return "—"
	}
	keys := make([]string, 0, len(data))
	for k := range data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%v", k, data[k]))
	}
	return strings.Join(parts, " ")
}

// writeLabVerdict prints a verdict in the same shape as `lastgasp incidents
// --show`: status, broken layer, sentence, next step, ruled out, evidence.
func writeLabVerdict(w io.Writer, v diagnose.Verdict) {
	fmt.Fprintf(w, "Verdict: %s (%s confidence)\n", v.Status, v.Confidence)
	if v.BrokenLayer != "" {
		fmt.Fprintf(w, "  broken layer: %s\n", v.BrokenLayer)
	}
	if v.Verdict != "" {
		writeProse(w, "  ", v.Verdict)
	}
	if v.NextStep != "" {
		fmt.Fprintf(w, "  next step: %s\n", v.NextStep)
	}
	if len(v.RuledOut) > 0 {
		fmt.Fprintf(w, "  ruled out: %s\n", strings.Join(v.RuledOut, ", "))
	}
	if v.CoverageGap {
		fmt.Fprintln(w, "  coverage gap: yes, the outcome cannot be proven")
	}
	if len(v.Evidence) == 0 {
		fmt.Fprintln(w, "No evidence recorded.")
		return
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Evidence:")
	for _, ev := range v.Evidence {
		fmt.Fprintf(w, "  %s  %-8s %-12s %s\n",
			ev.At.UTC().Format("15:04:05.000"), ev.Layer, ev.Kind, ev.Detail)
		if ev.Ref != "" {
			fmt.Fprintf(w, "      ref: %s\n", ev.Ref)
		}
	}
}

func writeLabJSON(w io.Writer, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return &exitError{code: ExitUsage, err: fmt.Errorf("lab: encode json: %w", err)}
	}
	_, err = fmt.Fprintln(w, string(b))
	return err
}
