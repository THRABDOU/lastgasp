# LastGasp engineering handoff

Updated 2026-12-28. The optional Windows Npcap backend is implemented. Live packet capture and installed-driver package checks remain pending.

## Start here

- [Desktop plan and milestones](docs/desktop-roadmap.md) governs the path to a graphical Windows and Linux app. Keep the headless recorder and CLI.
- [README live quick start](README.md#quick-start) covers building, checking the daemon and verifying a local outage. The offline demo is optional.
- [Linux release checklist](docs/release-roadmap.md) tracks the original hardware, evidence, usability and packaging checks. Earlier phase files are historical.
- Read the [threat model](docs/threat-model.md) and [capture guidance](docs/capture-ethics.md) before changing privileges, local access or evidence retention.

## Current behavior

Linux supports foreground and systemd recording, deterministic diagnosis, SQLite history, optional packet capture, bundle replay and the embedded ABYSSAL dashboard. The Windows preview provides a native service, TCP and DNS monitoring, and the shared desktop with guided settings.

| Area | Starting points | Current behavior to preserve or address |
| --- | --- | --- |
| CLI and service | [serve.go](internal/cli/serve.go), [systemd.go](internal/service/systemd.go) | Keep current flags and service paths. Application probes require an explicit TCP endpoint. |
| Capture | [ring.go](internal/capture/ring.go), [profile.go](internal/capture/profile.go), [window.go](internal/capture/window.go) | Capture is opt-in. Minimal is the default profile. The RAM ring evicts by age or size at 10 minutes or 64 MiB by default. This excludes metadata and other process memory. |
| Incident evidence | [detect.go](internal/daemon/detect.go), [capture.go](internal/daemon/capture.go) | At closure the recorder selects available frames, capped at 16 MiB by default. Long outages can lose earlier packets. Power loss clears the live ring. |
| History | [store.go](internal/store/store.go), [coverage.go](internal/store/coverage.go) | SQLite WAL history persists. Opt-in cleanup protects incident windows. Restart closes dangling coverage at the last stored observation. |
| UI and API | [frontend](web/src), [API](internal/api), [embedding](web/embed.go) | Reuse ABYSSAL and MEDUSA. Preserve read-only browser access. Authorize future settings changes separately. |

## Live Timeline (v0.2)

**Done.** The embedded frontend was rebuilt. The frontend tests, production build, Go tests and `go vet ./...` passed on Windows amd64.

The dashboard now refreshes [Timeline](web/src/screens/Timeline.tsx) while the tab is visible. It waits 10 seconds after each request for 1h and 6h, 30 seconds for 24h and 60 seconds for 7d. Longer ranges read more samples per request. Click a track or use the keyboard slider to hold the selected timestamp. **Resume live** fetches the latest window immediately. The header shows the last successful update and marks stale data on disconnect.

On Windows amd64, the [Chromium checks](web/visual-test.cjs) passed for simulated outage and recovery in all four ranges, keyboard focus, reconnect, tab visibility, stale responses, manual retry and navigation. The embedded dashboard also passed a live 1h check using the Go recorder with a temporary SQLite database and a loopback TCP endpoint. Stopping and restarting the endpoint changed the internet track from healthy to broken and back, and the incident marker opened and closed automatically.

Repeat the [live acceptance test](docs/desktop-roadmap.md#live-timeline) on Linux hardware across all four ranges. The Windows check exercised the TCP probe and the dashboard with a local target.

## Shared configuration (v0.2)

The [Go settings model](internal/config/config.go) and [CLI bindings](internal/cli/config.go) load optional TOML settings for `serve`, including systemd startup. `config show` excludes dashboard tokens. `config validate` checks settings before any database or listener is opened. The presets set RAM limits only. Capture needs explicit consent. [Usage and precedence](README.md#save-and-check-recorder-settings)

On Windows amd64, `go test -count=1 ./...` and `go vet ./...` passed. Tests cover missing files, presets, units, invalid values, flag precedence and the database shared by `serve` and offline `status`. Verify the installed service on Linux with a readable default config file and the unit's explicit `--db` and `--addr` flags.

## Atomic updates and retention previews (v0.2)

The [configuration writer](internal/config/update.go) validates the candidate, backs up the previous working file and replaces it with a same-directory rename. [CLI commands](internal/cli/storage.go) preview by default. The [SQLite preview](internal/store/retention.go) uses one read-only snapshot and protects incident windows. Saved ages are advisory unless enforcement is enabled. [Usage](README.md#preview-and-apply-configuration-changes)

Windows tests covered repeated saves, invalid files, failed backups, update conflicts and read-only previews on disposable databases with schemas v1 through v4. The preview preserved schema versions and row counts. Verify file ownership, permissions and service access on Linux.

## Bounded cleanup and low-space behavior (v0.2)

The [storage policy](internal/store/storage.go) pauses history flushes at the live-page threshold or filesystem reserve. Cleanup uses a single transaction for up to 512 rows per eligible table. Defaults with enforcement enabled are 1 GiB of live pages and 256 MiB of free space. The database can grow by a batch past this threshold. Incident evidence has no automatic expiry. [Configuration and status](README.md#limit-stored-history)

Windows tests covered rollback, bounded batches, startup cleanup, simulated reserve exhaustion and recovery, and continued probing during a write pause. The Linux amd64 build passed. Verify actual disk pressure, WAL growth, service access and memory use on constrained hardware before finalizing presets.

## Rolling disk capture (v0.3)

The [disk writer](internal/capture/disk.go) accepts filtered frames through a queue limited to 1,024 packets and 4 MiB of payload. It uses an exclusive directory lock, rotates restricted pcapng files and syncs every five seconds. The [recovery reader](internal/capture/recovery.go) rebuilds the index from complete blocks. [Incident protection](internal/store/evidence.go) checks overlapping windows before rotation. [Usage](README.md#enable-rolling-disk-capture)

The full Go suite and `go vet` passed on Windows amd64. The Linux amd64 build passed. Tests used synthetic frames and temporary databases to verify rotation, a torn packet tail, queue overflow, protected segments, recovery of evicted packets and restart with an unfinished incident.

## Portable recorder (v0.4)

The host adapter supplies snapshots, events, lifecycle, capture and ICMP. The recorder owns the dashboard and optional local control listener together. Desktop discovery requires `serve --control` and a matching local identity. The Windows test suite covers the named pipe. The Linux lab uses a three-second `--capture-after` interval and checks the evidence end time. Production defaults to two minutes.

## Desktop shell (v0.5)

The [desktop module](desktop/main.go) embeds the browser dashboard. Start the recorder with `serve --control` under the same account. The WebView polls status every two seconds through the Go handler. Each request discovers the current recorder and authenticates in Go. Closing the window exits the client. The separate recorder continues running.

From `desktop/`, build with `go build -tags production -ldflags "-H windowsgui" .` on Windows with WebView2 or `go build -tags production,webkit2_41 .` on Linux with GTK 3 and WebKitGTK 4.1 development headers. Run `go test -tags production ./...` on Windows. The reconnect test rotates the recorder port and token. Verify native rendering, keyboard operation, downloads and memory on both platforms.

## Guided settings (v0.6)

Open Settings in the desktop to choose interfaces, TCP targets, DNS, capture mode and history limits. Review the generated TOML before saving. The machine file requires write permission. A stale preview fails under the update lock. Restore uses the last valid backup. Restart the service to load changes.

Use `lastgasp setup` or `lastgasp config preset balanced` to preview. Add `--apply` to save. Capture requires `--mode minimal --consent` or explicit full capture consent. `lastgasp storage estimate --bytes-per-second 1250000` uses the saved rolling disk budget. Automatic service startup, alerts and hardware-based profile recommendations remain open.

## Linux packaging (v0.7)

Install the matching amd64 recorder and desktop packages together. The desktop package supplies a launcher and systemd units. Add authorized operators to the `lastgasp` group and sign in again. Enable the recorder with `sudo systemctl enable --now lastgasp.service`. The socket grants group members access to incident data. The private foreground socket takes priority. Removal preserves settings and history.

Build with `LASTGASP_VERSION=0.7.0 sh packaging/linux/build.sh` on Linux with nFPM, GTK 3 and WebKitGTK 4.1 development headers. The window provides a fallback on desktops without a tray. Linux notifications use generic incident messages while the window is open. Verify clean installs, upgrades, removal and service access on real systems.

## Windows recorder (v0.8)

From an elevated terminal in a protected installation directory, use `lastgasp service install` followed by `lastgasp service start`. The service starts automatically at boot under the virtual account `NT SERVICE\LastGasp`. The installing user gets desktop access by default. Use `--operator SID` during installation to designate a different user. Commands include `service status`, `service stop` and `service remove`. Removal preserves the database in `%ProgramData%\LastGasp\data`.

Windows polls IP Helper for adapters, the IPv4 route and resolver addresses. Gateway neighbor state is unavailable. The service uses TCP and DNS without raw ICMP. The test suite exercises a live adapter snapshot and simulated service control. Verify permissions, sleep and network transitions on Windows hardware.

## Windows packaging and updates (v0.9)

Build with Inno Setup 6 and the Windows SDK using `packaging/windows/build.ps1 -Version 0.9.0`. Supply the certificate thumbprint in `LASTGASP_CERT_THUMBPRINT` and the 32-byte Ed25519 public key as hex in `LASTGASP_UPDATE_KEY`. The GitHub release workflow reads the public key from the repository variable of the same name. CI uses an unsigned test installer on a disposable Windows runner.

Use `lastgasp update verify ARTIFACT --manifest update.json --signature update.json.sig` before a manual upgrade. The manifest contains `schema` set to `lastgasp.update.v1`, `version` with a leading v, `os`, `arch`, `file` and the lowercase `sha256`. Sign the exact JSON bytes offline with the release key. The detached signature is 64 raw bytes. Use `--rollback` only for an explicitly selected older release. Keep the previous trusted package and back up history before changing versions.

## Windows capture milestone

Baseline [e5a6149](https://github.com/THRABDOU/lastgasp/actions/runs/52341819923) passed all eight CI jobs. The [Windows backend](internal/priv/capture_windows.go) checks the system Npcap DLL on demand and maps IP Helper adapter names to NPF device GUIDs. Linux still uses AF_PACKET. The [source supervisor](internal/daemon/capture.go) keeps the shared ring and disk writer alive across retries, adapter changes and resume. The [service](internal/cli/service_windows.go) honors saved capture settings. Settings requires explicit consent and reports missing dependencies.

Windows amd64 tests passed for invalid libraries, adapter mapping, native packet header decoding, service opt-in, health monitoring with no driver, reconnection, pinned adapter loss, multi-interface PCAPNG and redacted bundles. The committed demo remains byte-identical. The [verification record](docs/release-roadmap.md#windows-npcap-verification) lists commands, test scope and remaining hardware checks. No Npcap driver or Inno Setup compiler was present locally.

## Release readiness

The [v0.9 CI run](https://github.com/THRABDOU/lastgasp/actions/runs/52340303650) passed all eight jobs. A disposable Windows runner installed, started, upgraded and removed the unsigned test build while preserving history. Linux CI built the desktop DEB and RPM and ran the network lab.

Before tagging v1.0, complete the [release checks](docs/desktop-roadmap.md#release-checks). Record seven-day laptop and Pi soaks, Windows sleep and network transitions, Linux power-loss results, Wireshark inspection, signed package installation and rollback, and ten independent onboarding sessions. No release signing identity was available on the development machine.

## Development checks

From the repository root use the Go version in [go.mod](go.mod). The module path differs from the GitHub owner. Preserve it unless a deliberate migration is planned.

```sh
go version
go build -o bin/lastgasp ./cmd/lastgasp
./bin/lastgasp version
./bin/lastgasp open examples/demo.gasp
go test ./...
go vet ./...
git diff --check
```

For frontend work use Node.js 22 or newer, run `npm ci`, `npm test` and `npm run build` in `web/`, then include updated tracked `web/dist` assets. Record the platform and actual results for each milestone. A successful cross-build alone cannot verify native monitoring.

Keep binaries, live databases, WAL and SHM files, dashboard tokens, captures and private reports out of Git. Use a separate data directory and loopback port for tests. Avoid disrupting a running recorder or disconnecting a remote session. Hardware soaks, power-loss recovery, Windows runtime support and independent onboarding tests remain unverified.
