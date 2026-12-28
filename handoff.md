# LastGasp engineering handoff

Updated 2026-12-28. Code baseline `57f894c` on `main`. This documentation update adds the live quick start and product plan. Desktop features remain proposed.

## Start here

- [Desktop plan and milestones](docs/desktop-roadmap.md) governs the path to a graphical Windows and Linux app. Keep the headless recorder and CLI.
- [README live quick start](README.md#quick-start) covers building, checking the daemon and verifying a local outage. The offline demo is optional.
- [Linux release checklist](docs/release-roadmap.md) tracks the original hardware, evidence, usability and packaging checks. Earlier phase files are historical.
- Read the [threat model](docs/threat-model.md) and [capture guidance](docs/capture-ethics.md) before changing privileges, local access or evidence retention.

## Current behavior

Linux supports foreground and systemd recording, deterministic diagnosis, SQLite history, optional packet capture, bundle replay and the embedded ABYSSAL dashboard. The Windows desktop, native recorder service, installers, disk rotation, configuration wizard and new CLI commands remain open.

| Area | Starting points | Current behavior to preserve or address |
| --- | --- | --- |
| CLI and service | [serve.go](internal/cli/serve.go), [systemd.go](internal/service/systemd.go) | Keep current flags and service paths. Application probes require an explicit TCP endpoint. |
| Capture | [ring.go](internal/capture/ring.go), [profile.go](internal/capture/profile.go), [window.go](internal/capture/window.go) | Capture is opt-in. Minimal is the default profile. The RAM ring evicts by age or size at 10 minutes or 64 MiB by default. This excludes metadata and other process memory. |
| Incident evidence | [detect.go](internal/daemon/detect.go), [capture.go](internal/daemon/capture.go) | At closure the recorder selects available frames, capped at 16 MiB by default. Long outages can lose earlier packets. Power loss clears the live ring. |
| History | [store.go](internal/store/store.go), [coverage.go](internal/store/coverage.go) | SQLite WAL history persists. Automatic quotas remain open. Abrupt shutdown can overstate coverage until restart. |
| UI and API | [frontend](web/src), [API](internal/api), [embedding](web/embed.go) | Reuse ABYSSAL and MEDUSA. Preserve read-only browser access. Authorize future settings changes separately. |

## First UI fix — live Timeline (v0.2)

**User report** — During live monitoring, Timeline → Ladder over time only changed after clicking **Refresh**. This is open work in the current web dashboard. See the [acceptance criteria](docs/desktop-roadmap.md#live-timeline).

Start in [Timeline.tsx](web/src/screens/Timeline.tsx). The load effect depends on the time range and load callback. It has no periodic trigger. Reuse the existing timeline request and sequence guard. Schedule a new end time while visible, clean up on navigation and avoid overlapping requests. Keep the last good chart visible during refresh and preserve a selected historical timestamp as the time axis moves.

Test automatic updates with a simulated clock and changing samples. Cover range changes, stale responses, reconnect, tab visibility, unmount and manual retry. Verify a live outage and recovery without clicking Refresh, then rebuild the tracked frontend assets. This fix can ship independently of configuration and desktop work.

## Next backend change — v0.2 configuration

1. Add a shared Go configuration model and table-driven tests for defaults, presets, byte units, durations, invalid values and precedence. Keep reading existing flags and supported environment variables. A missing config must preserve today's behavior.
2. Resolve preset values separately from capture consent. Balanced proposes 128 MiB of packet data and 2 GiB of rolling disk for new setups that opt in. A preset alone must never start capture. Until the disk writer exists, report unavailable options clearly.
3. Connect the resolver to CLI and service startup. Test that omitted flags preserve saved values and explicit flags win. Add redacted configuration display and validation before implementing edits.
4. Implement atomic configuration updates and retention previews. Test migrations against disposable copies, including old databases and invalid config. Protect the last working settings, user exports and active incidents.
5. Add bounded history cleanup and low-space behavior. Record decisions on database quota, free-space reserve and protected evidence expiry before v0.3. Benchmark memory on constrained devices before finalizing presets.

The next milestone adds the rolling writer and crash recovery. Prototype Wails after OS boundaries are isolated. Decide on the Windows capture backend only after testing driver-free monitoring and reviewing packaging rights.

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
