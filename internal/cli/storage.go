package cli

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/pelletier/go-toml/v2"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/lanpus/lastgasp/internal/config"
	"github.com/lanpus/lastgasp/internal/daemon"
	"github.com/lanpus/lastgasp/internal/store"
)

func newConfigEditCmd() *cobra.Command {
	var from string
	var apply bool
	cmd := &cobra.Command{
		Use: "edit", Short: "Preview a replacement TOML file and save it with --apply",
		Args: argsExit(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			var unsupported string
			cmd.Flags().Visit(func(flag *pflag.Flag) {
				switch flag.Name {
				case "config", "db", "from", "apply":
				default:
					unsupported = flag.Name
				}
			})
			if unsupported != "" {
				return &exitError{code: ExitUsage, err: fmt.Errorf("config edit: set %s in the replacement file", unsupported)}
			}
			if from == "" {
				return &exitError{code: ExitUsage, err: errors.New("config edit requires --from FILE or --from - for stdin")}
			}
			input := cmd.InOrStdin()
			if from != "-" {
				file, err := os.Open(from)
				if err != nil {
					return &exitError{code: ExitUsage, err: err}
				}
				defer file.Close()
				input = file
			}
			data, err := config.Read(input)
			if err != nil {
				return &exitError{code: ExitUsage, err: err}
			}
			s, err := config.Parse(data)
			if err != nil {
				return &exitError{code: ExitUsage, err: err}
			}
			if _, err := s.DaemonOptions(); err != nil {
				return &exitError{code: ExitUsage, err: err}
			}
			path, err := cmd.Flags().GetString("config")
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if _, err := fmt.Fprintf(out, "Proposed settings for %s\n", path); err != nil {
				return err
			}
			if err := toml.NewEncoder(out).Encode(s); err != nil {
				return err
			}
			if s.Retention != nil {
				if env := os.Getenv("LASTGASP_DB"); env != "" {
					s.DB = env
				}
				if cmd.Flags().Changed("db") {
					s.DB, err = cmd.Flags().GetString("db")
					if err != nil {
						return err
					}
				}
				if err := previewRetention(cmd, s, true); err != nil {
					return err
				}
			}
			if !apply {
				_, err := fmt.Fprintln(out, "Preview only. Use --apply to save this configuration.")
				return err
			}
			if err := cmd.Context().Err(); err != nil {
				return err
			}
			if err := config.Update(path, data); err != nil {
				return &exitError{code: ExitUsage, err: err}
			}
			_, err = fmt.Fprintln(out, "Configuration saved. Restart the recorder to load it.")
			return err
		},
	}
	f := cmd.Flags()
	f.StringVar(&from, "from", "", "complete replacement TOML file or - for stdin")
	f.BoolVar(&apply, "apply", false, "save the validated configuration and back up the previous file")
	return cmd
}

func newStorageCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "storage", Short: "Inspect stored recorder history"}
	var dryRun, apply bool
	var rawAge, rollupAge time.Duration
	var db string
	cleanup := &cobra.Command{
		Use: "cleanup", Short: "Preview eligible history or explicitly remove one bounded batch",
		Args: argsExit(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if dryRun == apply {
				return &exitError{code: ExitUsage, err: errors.New("storage cleanup requires exactly one of --dry-run or --apply")}
			}
			s, err := loadSettings(cmd)
			if err != nil {
				return err
			}
			if cmd.Flags().Changed("db") {
				s.DB = db
			}
			if s.Retention == nil {
				s.Retention = &config.Retention{}
			}
			if cmd.Flags().Changed("raw-age") {
				s.Retention.RawAge = (*config.Duration)(&rawAge)
			}
			if cmd.Flags().Changed("rollup-age") {
				s.Retention.RollupAge = (*config.Duration)(&rollupAge)
			}
			if _, err := s.DaemonOptions(); err != nil {
				return &exitError{code: ExitUsage, err: err}
			}
			if apply {
				return applyCleanup(cmd, s)
			}
			return previewRetention(cmd, s, false)
		},
	}
	f := cleanup.Flags()
	addConfigPathFlag(f)
	f.StringVar(&db, "db", daemon.DefaultDBPath(), "database to inspect read-only")
	f.BoolVar(&dryRun, "dry-run", false, "report eligibility without deleting rows")
	f.BoolVar(&apply, "apply", false, "delete one batch of up to 512 eligible rows per table")
	f.DurationVar(&rawAge, "raw-age", 0, "age limit for raw samples and events, e.g. 48h")
	f.DurationVar(&rollupAge, "rollup-age", 0, "age limit for minute aggregates, e.g. 2160h")
	cmd.AddCommand(cleanup, newStorageStatusCmd(), newEstimateCmd())
	return cmd
}

func newStorageStatusCmd() *cobra.Command {
	var db string
	cmd := &cobra.Command{
		Use: "status", Short: "Measure database use and available filesystem space",
		Args: argsExit(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := clientPaths(cmd, &db, nil); err != nil {
				return err
			}
			st, err := store.OpenReadOnly(db)
			if err != nil {
				return &exitError{code: ExitUsage, err: err}
			}
			defer st.Close()
			space, err := st.Space(cmd.Context())
			if err != nil {
				return &exitError{code: ExitUsage, err: err}
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Database %s\nLive SQLite pages: %d bytes\nDatabase files including WAL and SHM: %d bytes\nFilesystem free: %d bytes\n", db, space.UsedBytes, space.FileBytes, space.FreeBytes)
			return err
		},
	}
	addConfigPathFlag(cmd.Flags())
	cmd.Flags().StringVar(&db, "db", daemon.DefaultDBPath(), "database to inspect read-only")
	return cmd
}

func applyCleanup(cmd *cobra.Command, s config.Settings) error {
	p := s.Retention.Policy()
	if p.RawAge > 0 && p.RawAge < 10*time.Minute {
		return &exitError{code: ExitUsage, err: errors.New("cleanup requires at least 10 minutes of raw detector context")}
	}
	db, err := store.OpenForCleanup(s.DB)
	if err != nil {
		return &exitError{code: ExitUsage, err: err}
	}
	defer db.Close()
	space, err := db.Space(cmd.Context())
	if err != nil {
		return &exitError{code: ExitUsage, err: err}
	}
	if space.FreeBytes <= uint64(p.ReserveBytes) {
		return &exitError{code: ExitUsage, err: errors.New("cleanup deferred at filesystem reserve")}
	}
	rows, err := db.Cleanup(cmd.Context(), time.Now().UTC(), p.RawAge, p.RollupAge)
	if err != nil {
		return &exitError{code: ExitUsage, err: err}
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted one batch from %s\nSamples: %d · Events: %d · Rollups: %d\n", s.DB, rows.Samples, rows.Events, rows.Rollups)
	return err
}

func previewRetention(cmd *cobra.Command, s config.Settings, allowMissing bool) error {
	policy := s.Retention.Policy()
	rawAge, rollupAge := policy.RawAge, policy.RollupAge
	db, err := store.OpenReadOnly(s.DB)
	if allowMissing && errors.Is(err, store.ErrNoDatabase) {
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "No database at %s. No existing history to preview.\n", s.DB)
		return err
	}
	if err != nil {
		return &exitError{code: ExitUsage, err: err}
	}
	defer db.Close()
	now := time.Now().UTC()
	p, err := db.PreviewRetention(cmd.Context(), now, rawAge, rollupAge)
	if err != nil {
		return &exitError{code: ExitUsage, err: err}
	}
	out := cmd.OutOrStdout()
	if _, err := fmt.Fprintf(out, "Retention preview for %s at %s\n", s.DB, now.Format(time.RFC3339)); err != nil {
		return err
	}
	if rawAge > 0 {
		if _, err := fmt.Fprintf(out, "Raw rows older than %s\n  Samples: %d eligible, %d protected\n  Events: %d eligible, %d protected\n", rawAge, p.Samples, p.ProtectedSamples, p.Events, p.ProtectedEvents); err != nil {
			return err
		}
	}
	if rollupAge > 0 {
		if _, err := fmt.Fprintf(out, "Minute rollups older than %s: %d eligible, %d protected\n", rollupAge, p.Rollups, p.ProtectedRollups); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintln(out, "Preview only. No history was deleted.")
	return err
}
