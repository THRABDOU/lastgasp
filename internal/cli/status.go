package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/lanpus/lastgasp/internal/daemon"
	"github.com/lanpus/lastgasp/internal/store"
)

func newStatusCmd() *cobra.Command {
	var (
		addr       string
		dbPath     string
		apiTimeout time.Duration
		offline    bool
	)

	cmd := &cobra.Command{
		Use:   "status",
		Short: "Print a JSON snapshot of the recorder, its coverage and its health",
		Long: "Status asks the running daemon's loopback API for a live snapshot. If the\n" +
			"daemon is not reachable it opens the database read-only and reports what is\n" +
			"stored instead (source \"db\"). Output is always a single JSON document.\n\n" +
			"Exit codes: 0 snapshot produced from a live daemon or stored database,\n" +
			"1 neither a daemon nor a database was found, 3 usage or environment error.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := clientPaths(cmd, &dbPath, &addr); err != nil {
				return err
			}
			ctx := cmd.Context()
			now := time.Now().UTC()

			var (
				st        daemon.Status
				apiErr    error
				dataFound bool
			)
			if !offline {
				got, err := fetchAPIStatus(ctx, addr, apiTimeout)
				if err == nil {
					st = got
					dataFound = true
				} else {
					apiErr = err
				}
			}

			if !dataFound {
				off, err := daemon.OfflineStatus(ctx, dbPath)
				switch {
				case err == nil:
					st = off
					dataFound = true
					if offline {
						st.Notes = append(st.Notes, "live daemon not queried (--offline)")
					} else if apiErr != nil {
						st.Notes = append(st.Notes, fmt.Sprintf("daemon API at %s was not reachable (%v); showing the stored database view", addr, apiErr))
					}
				case errors.Is(err, store.ErrNoDatabase):
					notes := []string{fmt.Sprintf("no database at %s", dbPath)}
					if offline {
						notes = append(notes, "live daemon not queried (--offline)")
					} else if apiErr != nil {
						notes = append(notes, fmt.Sprintf("daemon API at %s was not reachable (%v)", addr, apiErr))
					}
					st = daemon.Status{
						Schema:        daemon.StatusSchema,
						Source:        "none",
						DaemonRunning: false,
						At:            now,
						DBPath:        dbPath,
						Notes:         notes,
					}
				default:
					return &exitError{code: ExitUsage, err: fmt.Errorf("status: %w", err)}
				}
			}

			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			if err := enc.Encode(st); err != nil {
				return err
			}
			if !dataFound {
				return &exitError{code: ExitDegraded}
			}
			return nil
		},
	}

	f := cmd.Flags()
	addConfigPathFlag(f)
	f.StringVar(&addr, "addr", daemon.DefaultAddr, "daemon API address to ask first")
	f.StringVar(&dbPath, "db", daemon.DefaultDBPath(), "database to read when the daemon is not reachable")
	f.DurationVar(&apiTimeout, "api-timeout", 1500*time.Millisecond, "how long to wait for the daemon API before falling back to the database")
	f.BoolVar(&offline, "offline", false, "skip the daemon API and read the database read-only")
	return cmd
}

func fetchAPIStatus(ctx context.Context, addr string, timeout time.Duration) (daemon.Status, error) {
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(cctx, http.MethodGet, "http://"+addr+"/v1/status", nil)
	if err != nil {
		return daemon.Status{}, err
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return daemon.Status{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return daemon.Status{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return daemon.Status{}, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var st daemon.Status
	if err := json.Unmarshal(body, &st); err != nil {
		return daemon.Status{}, fmt.Errorf("decode status: %w", err)
	}
	if st.Schema != daemon.StatusSchema {
		return daemon.Status{}, fmt.Errorf("unexpected schema %q", st.Schema)
	}
	return st, nil
}
