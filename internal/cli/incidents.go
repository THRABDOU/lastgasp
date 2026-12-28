package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/lanpus/lastgasp/internal/daemon"
	"github.com/lanpus/lastgasp/internal/diagnose"
	"github.com/lanpus/lastgasp/internal/store"
)

// newIncidentsCmd lists what the recorder has seen.
func newIncidentsCmd() *cobra.Command {
	var (
		addr       string
		dbPath     string
		apiTimeout time.Duration
		offline    bool
		limit      int
		asJSON     bool
	)

	cmd := &cobra.Command{
		Use:   "incidents",
		Short: "List detected incidents, newest first",
		Long: "Incidents lists the outages and degradations the recorder detected, newest\n" +
			"first. It asks the running daemon's loopback API first; if the daemon is\n" +
			"not reachable it opens the database read-only and lists what is stored\n" +
			"instead.\n\n" +
			"Each incident carries the verdict: which layer broke, how confident that\n" +
			"is, the evidence and what to do next.\n\n" +
			"Exit codes: 0 the list was produced, 1 no daemon and no database were\n" +
			"found, 3 usage or environment error.",
		Args: argsExit(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := clientPaths(cmd, &dbPath, &addr); err != nil {
				return err
			}
			ctx := cmd.Context()
			rows, err := loadIncidents(ctx, addr, dbPath, apiTimeout, offline, limit)
			if err != nil {
				if errors.Is(err, store.ErrNoDatabase) {
					fmt.Fprintf(cmd.OutOrStdout(), "no incidents: no daemon at %s and no database at %s\n", addr, dbPath)
					return &exitError{code: ExitDegraded}
				}
				return &exitError{code: ExitUsage, err: fmt.Errorf("incidents: %w", err)}
			}
			if asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(map[string]any{
					"schema": "lastgasp.incidents.v1", "count": len(rows), "incidents": rows,
				})
			}
			writeIncidentTable(cmd.OutOrStdout(), rows)
			return nil
		},
	}

	f := cmd.Flags()
	addConfigPathFlag(f)
	f.StringVar(&addr, "addr", daemon.DefaultAddr, "daemon API address to ask first")
	f.StringVar(&dbPath, "db", daemon.DefaultDBPath(), "database to read when the daemon is not reachable")
	f.DurationVar(&apiTimeout, "api-timeout", 1500*time.Millisecond, "how long to wait for the daemon API before falling back to the database")
	f.BoolVar(&offline, "offline", false, "skip the daemon API and read the database read-only")
	f.IntVar(&limit, "limit", 20, "how many incidents to show")
	f.BoolVar(&asJSON, "json", false, "print one JSON document instead of a table")
	return cmd
}

// newShowCmd shows one incident in full.
func newShowCmd() *cobra.Command {
	var (
		addr       string
		dbPath     string
		apiTimeout time.Duration
		offline    bool
		asJSON     bool
	)

	cmd := &cobra.Command{
		Use:   "show <incident-id>",
		Short: "Show one incident: what broke, why, and what to do next",
		Long: "Show prints one incident: the verdict, the evidence behind it, the layers\n" +
			"that were ruled out and the next step. It asks the running daemon's\n" +
			"loopback API first and falls back to the database read-only.\n\n" +
			"Exit codes: 0 the incident's verdict is healthy, 1 the verdict is\n" +
			"degraded or unknown, 2 the verdict says a layer was broken, 3 usage or\n" +
			"environment error.",
		Args: argsExit(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := clientPaths(cmd, &dbPath, &addr); err != nil {
				return err
			}
			ctx := cmd.Context()
			id := args[0]
			inc, err := loadIncident(ctx, addr, dbPath, apiTimeout, offline, id)
			if err != nil {
				if errors.Is(err, store.ErrNoIncident) {
					return &exitError{code: ExitUsage, err: fmt.Errorf("no incident %q", id)}
				}
				if errors.Is(err, store.ErrNoDatabase) {
					return &exitError{code: ExitUsage, err: fmt.Errorf("show: no daemon at %s and no database at %s", addr, dbPath)}
				}
				return &exitError{code: ExitUsage, err: fmt.Errorf("show: %w", err)}
			}
			if asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				if err := enc.Encode(map[string]any{
					"schema": "lastgasp.incident.v1", "incident": inc,
				}); err != nil {
					return err
				}
			} else {
				writeIncident(cmd.OutOrStdout(), inc)
			}
			return &exitError{code: verdictExitCode(inc)}
		},
	}

	f := cmd.Flags()
	addConfigPathFlag(f)
	f.StringVar(&addr, "addr", daemon.DefaultAddr, "daemon API address to ask first")
	f.StringVar(&dbPath, "db", daemon.DefaultDBPath(), "database to read when the daemon is not reachable")
	f.DurationVar(&apiTimeout, "api-timeout", 1500*time.Millisecond, "how long to wait for the daemon API before falling back to the database")
	f.BoolVar(&offline, "offline", false, "skip the daemon API and read the database read-only")
	f.BoolVar(&asJSON, "json", false, "print one JSON document instead of text")
	return cmd
}

// argsExit wraps cobra's argument validators so a wrong argument count is
// reported with the documented usage exit code (3) instead of a bare error.
func argsExit(check cobra.PositionalArgs) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if err := check(cmd, args); err != nil {
			return &exitError{code: ExitUsage, err: err}
		}
		return nil
	}
}

// verdictExitCode maps an incident's verdict to the exit-code contract.
func verdictExitCode(inc store.Incident) int {
	var v diagnose.Verdict
	if err := json.Unmarshal(inc.Verdict, &v); err != nil || v.Status == "" {
		return ExitHealthy
	}
	switch v.Status {
	case diagnose.StatusHealthy:
		return ExitHealthy
	case diagnose.StatusBroken:
		return ExitBroken
	default:
		return ExitDegraded
	}
}

// --- loading ------------------------------------------------------------------

// loadIncidents asks the daemon, then falls back to the stored database.
func loadIncidents(ctx context.Context, addr, dbPath string, timeout time.Duration, offline bool, limit int) ([]store.Incident, error) {
	if limit <= 0 {
		limit = 20
	}
	if !offline {
		rows, err := fetchAPIIncidents(ctx, addr, timeout, limit)
		if err == nil {
			return rows, nil
		}
	}
	return offlineIncidents(ctx, dbPath, limit)
}

// loadIncident asks the daemon for one incident, then falls back to the
// stored database.
func loadIncident(ctx context.Context, addr, dbPath string, timeout time.Duration, offline bool, id string) (store.Incident, error) {
	if !offline {
		inc, err := fetchAPIIncident(ctx, addr, timeout, id)
		if err == nil {
			return inc, nil
		} else if errors.Is(err, errIncidentNotFound) {
			return store.Incident{}, store.ErrNoIncident
		}
	}
	return offlineIncident(ctx, dbPath, id)
}

func offlineIncidents(ctx context.Context, dbPath string, limit int) ([]store.Incident, error) {
	st, err := store.OpenReadOnly(dbPath)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	return st.Incidents(ctx, limit)
}

func offlineIncident(ctx context.Context, dbPath, id string) (store.Incident, error) {
	st, err := store.OpenReadOnly(dbPath)
	if err != nil {
		return store.Incident{}, err
	}
	defer st.Close()
	inc, ok, err := st.IncidentByID(ctx, id)
	if err != nil {
		return store.Incident{}, err
	}
	if !ok {
		return store.Incident{}, store.ErrNoIncident
	}
	return inc, nil
}

// errIncidentNotFound means the daemon does not know the incident id.
var errIncidentNotFound = errors.New("no such incident")

func fetchAPIIncidents(ctx context.Context, addr string, timeout time.Duration, limit int) ([]store.Incident, error) {
	body, err := apiGet(ctx, addr, timeout, fmt.Sprintf("/v1/incidents?limit=%d", limit))
	if err != nil {
		return nil, err
	}
	var payload struct {
		Schema    string           `json:"schema"`
		Incidents []store.Incident `json:"incidents"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("decode incidents: %w", err)
	}
	if payload.Schema != "lastgasp.incidents.v1" {
		return nil, fmt.Errorf("unexpected schema %q", payload.Schema)
	}
	return payload.Incidents, nil
}

func fetchAPIIncident(ctx context.Context, addr string, timeout time.Duration, id string) (store.Incident, error) {
	body, err := apiGet(ctx, addr, timeout, "/v1/incidents/"+id)
	if err != nil {
		return store.Incident{}, err
	}
	var payload struct {
		Schema   string         `json:"schema"`
		Incident store.Incident `json:"incident"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return store.Incident{}, fmt.Errorf("decode incident: %w", err)
	}
	if payload.Schema != "lastgasp.incident.v1" {
		return store.Incident{}, fmt.Errorf("unexpected schema %q", payload.Schema)
	}
	return payload.Incident, nil
}

func apiGet(ctx context.Context, addr string, timeout time.Duration, path string) ([]byte, error) {
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(cctx, http.MethodGet, "http://"+addr+path, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, errIncidentNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, nil
}

// --- rendering ----------------------------------------------------------------

// writeIncidentTable prints the incidents as a compact table.
func writeIncidentTable(w io.Writer, rows []store.Incident) {
	if len(rows) == 0 {
		fmt.Fprintln(w, "no incidents recorded")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tKIND\tLAYER\tPHASE\tSTARTED\tDROPS\tBROKEN")
	for _, inc := range rows {
		var v diagnose.Verdict
		_ = json.Unmarshal(inc.Verdict, &v)
		broken := v.BrokenLayer
		if broken == "" {
			broken = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%s\n",
			inc.ID, inc.Kind, inc.Layer, inc.Phase,
			inc.StartedAt.UTC().Format("2006-01-02 15:04:05Z"), inc.Drops, broken)
	}
	_ = tw.Flush()
}

// writeIncident prints one incident in full: the facts, the verdict and the
// evidence behind it.
func writeIncident(w io.Writer, inc store.Incident) {
	var v diagnose.Verdict
	_ = json.Unmarshal(inc.Verdict, &v)

	fmt.Fprintf(w, "Incident %s\n", inc.ID)
	fmt.Fprintf(w, "  kind:      %s\n", inc.Kind)
	fmt.Fprintf(w, "  layer:     %s\n", inc.Layer)
	fmt.Fprintf(w, "  phase:     %s\n", inc.Phase)
	fmt.Fprintf(w, "  started:   %s\n", inc.StartedAt.UTC().Format(time.RFC3339))
	if !inc.EndedAt.IsZero() {
		fmt.Fprintf(w, "  ended:     %s\n", inc.EndedAt.UTC().Format(time.RFC3339))
	}
	if !inc.ClosedAt.IsZero() {
		fmt.Fprintf(w, "  closed:    %s (%s)\n", inc.ClosedAt.UTC().Format(time.RFC3339), inc.CloseReason)
	}
	fmt.Fprintf(w, "  drops:     %d\n", inc.Drops)
	if inc.Network != "" {
		fmt.Fprintf(w, "  network:   %s\n", inc.Network)
	}
	if inc.CoverageGap {
		fmt.Fprintf(w, "  gap:       yes, the recorder was not watching for part of this window\n")
	}
	fmt.Fprintln(w)

	if v.Status != "" {
		fmt.Fprintf(w, "Verdict: %s (%s confidence)\n", v.Status, v.Confidence)
		if v.BrokenLayer != "" {
			fmt.Fprintf(w, "  broken layer: %s\n", v.BrokenLayer)
		}
		if v.Verdict != "" {
			fmt.Fprintf(w, "  %s\n", v.Verdict)
		}
		if v.NextStep != "" {
			fmt.Fprintf(w, "  next step: %s\n", v.NextStep)
		}
		if len(v.RuledOut) > 0 {
			fmt.Fprintf(w, "  ruled out: %s\n", strings.Join(v.RuledOut, ", "))
		}
		if v.CoverageGap {
			fmt.Fprintf(w, "  coverage gap: yes, the outcome cannot be proven\n")
		}
		fmt.Fprintln(w)
	}

	if len(v.Evidence) == 0 {
		fmt.Fprintln(w, "No evidence recorded.")
		return
	}
	fmt.Fprintln(w, "Evidence:")
	for _, ev := range v.Evidence {
		fmt.Fprintf(w, "  %s  %-8s %-12s %s\n",
			ev.At.UTC().Format("15:04:05.000"), ev.Layer, ev.Kind, ev.Detail)
		if ev.Ref != "" {
			fmt.Fprintf(w, "      ref: %s\n", ev.Ref)
		}
	}
}
