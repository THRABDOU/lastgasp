package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/lanpus/lastgasp/internal/api"
	"github.com/lanpus/lastgasp/internal/bundle"
	"github.com/lanpus/lastgasp/internal/capture"
	"github.com/lanpus/lastgasp/internal/control"
	"github.com/lanpus/lastgasp/internal/daemon"
	"github.com/lanpus/lastgasp/internal/platform"
	"github.com/lanpus/lastgasp/internal/recorder"
	"github.com/lanpus/lastgasp/internal/version"
	"github.com/lanpus/lastgasp/web"
)

func newServeCmd() *cobra.Command {
	return serveCommand("", nil)
}

func serveCommand(operator string, ready func()) *cobra.Command {
	var uiToken string
	var localControl bool

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the always-on recorder in the foreground (systemd runs this)",
		Long: "Serve watches host network state and probes each layer of the network ladder\n" +
			"on its own cadence, pausing and backing off on failures. Every probe result\n" +
			"and state change is recorded in SQLite, along with coverage rows that make\n" +
			"\"we were not watching\" (stopped, crashed, suspended) provable.\n\n" +
			"Use lastgasp config show or config validate to check the effective settings.\n\n" +
			"It also serves a read-only JSON API on loopback:\n" +
			"  GET /healthz  GET /v1/status  GET /v1/samples  GET /v1/events\n" +
			"  GET /v1/networks  GET /v1/coverage\n\n" +
			"Default cadence: gateway 2s, internet 5s, dns 10s, app 30s (app probes only\n" +
			"run when --app-target or app_targets is set).\n\n" +
			"In a release build the same address also serves the embedded web UI, with\n" +
			"the timeline, incident replay and bundle export. The UI needs a token:\n" +
			"it is printed once on an interactive terminal at startup and kept in\n" +
			"<db>.token (mode 0600) and can be fixed with --ui-token. Pass --no-ui to\n" +
			"serve the JSON API only.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			settings, opts, err := resolveSettings(cmd)
			if err != nil {
				return err
			}
			if uiToken != "" && strings.TrimSpace(uiToken) == "" {
				return &exitError{code: ExitUsage, err: errors.New("--ui-token is blank")}
			}
			if localControl && settings.NoUI {
				return &exitError{code: ExitUsage, err: errors.New("--control requires the dashboard")}
			}
			if settings.CapturePromisc {
				fmt.Fprintln(cmd.ErrOrStderr(),
					"lastgasp: promiscuous mode is on: every frame on the wire is captured, not only this machine's traffic.")
			}
			if settings.Capture && opts.Capture.Profile == capture.ProfileFull {
				fmt.Fprintln(cmd.ErrOrStderr(),
					"lastgasp: the full capture profile keeps every packet in full. It is more data than most incidents need.")
			}
			if settings.Capture {
				if err := platform.CaptureAvailability(); err != nil {
					fmt.Fprintln(cmd.ErrOrStderr(), "lastgasp: health monitoring will continue.", err)
				}
			}
			if settings.Capture && opts.Capture.DiskBytes > 0 {
				fmt.Fprintln(cmd.ErrOrStderr(), "lastgasp: rolling disk capture is enabled. Filtered packets are saved even outside incidents.")
			}

			// Bind first so a busy port fails before anything touches the DB.
			ln, err := net.Listen("tcp", settings.Addr)
			if err != nil {
				return &exitError{code: ExitUsage, err: fmt.Errorf("serve: listen on %s: %w", settings.Addr, err)}
			}
			host := platform.Native()
			opts.Host = &host
			if !opts.NoICMP {
				opts.Pinger = host.NewPinger()
				if closer, ok := opts.Pinger.(io.Closer); ok {
					defer closer.Close()
				}
			}
			opts.Version = version.Version
			d, err := daemon.New(opts)
			if err != nil {
				ln.Close()
				return &exitError{code: ExitUsage, err: fmt.Errorf("serve: %w", err)}
			}

			handler := api.Handler(d)
			uiURL := ""
			generated := false
			var endpoints []recorder.Endpoint
			if !settings.NoUI {
				token, gen, err := ensureUIToken(d.DBPath(), uiToken)
				if err != nil {
					_ = d.Close()
					ln.Close()
					return &exitError{code: ExitUsage, err: fmt.Errorf("serve: ui token: %w", err)}
				}
				generated = gen
				var ui fs.FS
				if web.Built() {
					ui = web.DistFS()
				}
				dbPathForExport := d.DBPath()
				export := func(ctx context.Context, id string, redact bool) ([]byte, error) {
					b, notes, err := buildBundle(ctx, dbPathForExport, id, redact)
					if err != nil {
						return nil, err
					}
					var buf bytes.Buffer
					if err := bundle.Write(&buf, b, bundle.Options{
						CreatedAt: time.Now().UTC(),
						Tool:      "lastgasp " + version.Version,
						Host:      hostInfo(),
						Redacted:  redact,
						Notes:     notes,
					}); err != nil {
						return nil, err
					}
					return buf.Bytes(), nil
				}
				handler = api.NewHandler(d, api.Options{
					Token:          token,
					UI:             ui,
					Export:         export,
					StreamInterval: 2 * time.Second,
				})
				uiURL = fmt.Sprintf("http://%s/", ln.Addr())
				if isTerminal(cmd.ErrOrStderr()) {
					uiURL += "?token=" + url.QueryEscape(token)
				}
				if localControl {
					pipe, err := control.ListenForOperator(control.DefaultEndpoint(), operator)
					if err != nil {
						_ = d.Close()
						ln.Close()
						return &exitError{code: ExitUsage, err: fmt.Errorf("serve: local control: %w", err)}
					}
					endpoints = append(endpoints, recorder.Endpoint{Listener: pipe, Handler: control.Handler(ln.Addr().String(), token)})
				}
			}
			endpoints = append(endpoints, recorder.Endpoint{Listener: ln, Handler: handler})

			if settings.NoUI {
				fmt.Fprintf(cmd.ErrOrStderr(), "lastgasp serve %s: api http://%s, db %s\n", version.Version, ln.Addr(), d.DBPath())
			} else {
				fmt.Fprintf(cmd.ErrOrStderr(), "lastgasp serve %s: api http://%s, ui %s, db %s\n", version.Version, ln.Addr(), uiURL, d.DBPath())
				if generated || !isTerminal(cmd.ErrOrStderr()) {
					fmt.Fprintf(cmd.ErrOrStderr(), "lastgasp: the UI token is also stored in %s (mode 0600)\n", uiTokenPath(d.DBPath()))
				}
			}

			if ready != nil {
				ready()
			}
			if err := recorder.Run(cmd.Context(), d.Run, endpoints...); err != nil {
				return &exitError{code: ExitUsage, err: fmt.Errorf("serve: %w", err)}
			}
			return nil
		},
	}

	f := cmd.Flags()
	f.BoolVar(&localControl, "control", false, "allow the local desktop app to connect through an authenticated OS endpoint")
	addSettingsFlags(f)
	f.StringVar(&uiToken, "ui-token", "", "token for the web UI and the token-protected API routes (default: reuse or create <db>.token)")
	return cmd
}

// uiTokenPath is where the UI token lives: next to the database, never
// inside it, with mode 0600.
func uiTokenPath(dbPath string) string { return dbPath + ".token" }

// ensureUIToken returns the token the UI handler checks. An explicit token
// wins and is persisted too, so a browser reload and a later restart agree.
// Otherwise an existing <db>.token is reused, and when there is none a
// fresh 32-byte random token is generated. Every path leaves the file with
// mode 0600 on disk.
func ensureUIToken(dbPath, explicit string) (token string, generated bool, err error) {
	path := uiTokenPath(dbPath)
	if explicit != "" {
		token = strings.TrimSpace(explicit)
		if token == "" {
			return "", false, errors.New("--ui-token is blank")
		}
		if err := writeTokenFile(path, token); err != nil {
			return "", false, err
		}
		return token, false, nil
	}
	if data, err := os.ReadFile(path); err == nil {
		if t := strings.TrimSpace(string(data)); t != "" {
			// Keep the mode tight even if the file was created by hand.
			_ = os.Chmod(path, 0o600)
			return t, false, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", false, err
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", false, fmt.Errorf("generate token: %w", err)
	}
	token = hex.EncodeToString(raw[:])
	if err := writeTokenFile(path, token); err != nil {
		return "", false, err
	}
	return token, true, nil
}

func writeTokenFile(path, token string) error {
	// O_CREATE|O_TRUNC with 0600; chmod afterwards in case the file already
	// existed with wider permissions.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(token + "\n"); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}
