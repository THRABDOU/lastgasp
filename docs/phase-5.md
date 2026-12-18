# Phase 5 build log — Product, UI & trust (v0.6 + v1.0)

Status: **implemented and verified on Linux CI** — the embedded web UI, the new read-only
API endpoints, rootless `lastgasp lab`, GoReleaser packages, the hardened systemd unit with
packet capture, native fuzz targets, the license audit, the AST egress assertion, the
threat model and the docs are covered by unit tests and the CI jobs `vet, test, build`,
`lab`, `soak`, `package` and `fuzz`. What CI cannot prove — ten outside testers installing
and reading a verdict unaided, a non-technical person explaining a verdict back, the 7-day
capture soak, Wireshark on a real incident, a formal tagged release publish — is listed
under "Still open".

## What shipped

| Deliverable | Where | Notes |
| --- | --- | --- |
| Between-queries | `internal/store/queries.go` | `SamplesBetween`, `EventsBetween`: ascending, inclusive bounds, work on read-only opens, timestamps bound as Unix milliseconds |
| Schema migration tests | `internal/store/store_test.go` | v1 → v4 and v2 → v4 preserve rows; a database written by a newer schema is refused rather than misread |
| Evidence sequence parity | `internal/event/event.go`, `internal/store/store.go`, `internal/store/incidents.go`, `internal/daemon/daemon.go`, `internal/detect/detect.go` | Schema v4 adds a hidden global publish `seq` to samples/events and `evidence_seq` to incidents; each verdict records the publish sequence it was judged through and `IncidentEvidence` stops there, so events published later in the same millisecond cannot break replay parity |
| Daemon read accessors | `internal/daemon/status.go` | `SamplesBetween`, `EventsBetween`, `IncidentEvidence`, `EvidenceForIncident` delegate to the store for the API |
| API options | `internal/api/api.go` | `Options{Token, UI, Export, StreamInterval}` + `NewHandler`; `Handler(src)` stays exactly `NewHandler(src, Options{})` so the Phase 2–4 endpoints keep their behaviour |
| UI-mode guards | `internal/api/api.go` | Loopback `Host` required, loopback `Origin` required when present, constant-time token compare on `/`, non-asset UI routes, `/v1/stream`, `/v1/timeline`, `/v1/incidents/<id>/replay`, `/v1/incidents/<id>/bundle`. `/healthz`, `/assets/*` and the legacy `/v1/*` endpoints stay token-free |
| Timeline API | `GET /v1/timeline?since=&until=` | Schema `lastgasp.timeline.v1`: ≤ 720 buckets (≥ 1 s), per `(layer, role, target, proto)` series with ok/total/loss/median/p95/max, coverage intervals, overlapping incidents, `coverage_gap` (not-watching rows + uncovered stretches). Rejects `since >= until` and spans over 31 days with 400 |
| Replay API | `GET /v1/incidents/<id>/replay` | Schema `lastgasp.replay.v1`: `steps`, per-layer `states` at `?at=` (default incident end / close / start), summarized packets around `?at=` within `?window=` (default 30 s) or all with `?packets=all`; capped at 2000 packets with `packets_truncated`; a missing capture file is a note, never a 500 |
| Bundle export API | `GET /v1/incidents/<id>/bundle?redact=0\|1` | Streams a `.gasp` attachment; 404 for an unknown incident; 501 when the server has no exporter configured |
| SSE stream | `GET /v1/stream` | `text/event-stream`, `no-store`, `X-Accel-Buffering: no`, write deadline cleared through `http.ResponseController`, one `event: status` (`lastgasp.stream.v1`) immediately and then every interval; exits on request cancellation |
| Embedded UI | `web/`, `web/embed.go`, `web/dist/` | Vite + React + TS + uPlot; three screens (Now, Timeline, Incident) with hash routing `#/now`, `#/timeline`, `#/incident/<id>`; live via SSE; token from `?token=` or local storage, 401 shows a token form; no external runtime resources (CSP `default-src 'self'`); `web/dist` committed and embedded with `go:embed all:dist`; `npm run dev` proxies `/v1` and `/healthz` to `127.0.0.1:8787` |
| Serve UI wiring | `internal/cli/serve.go` | `--ui-token`, `--no-ui`; token reused from `<db>.token` or generated from 32 random bytes and always persisted mode 0600; startup line prints the UI URL once; `--no-ui` skips the token |
| Rootless lab scenarios | `internal/academy/academy.go` | Five pure scenarios — `rogue-dhcp`, `dead-resolver`, `flapping-link`, `upstream-blackhole`, `dns-hijack` — each with a story, timeline events shaped like the real daemon events, a question, 3–4 choices, one correct answer, an explanation and a next step; verdicts come from the real `diagnose.Evaluate` |
| Lab CLI | `internal/cli/lab.go` | `lastgasp lab [scenario] [--answer N] [--json] [--list]`; question and choices are shown before the answer is revealed; `--list` table; interactive prompts when no `--answer`; exit 0 correct/listed, 1 wrong, 3 usage |
| Systemd unit | `internal/service/systemd.go`, `internal/cli/install.go` | `RestrictAddressFamilies` includes `AF_PACKET`; `install --capture` appends `--capture` to `ExecStart`; hardening unchanged (`ProtectSystem=strict`, `NoNewPrivileges=true`, `DynamicUser=yes`, `StateDirectory=lastgasp`, `CapabilityBoundingSet=CAP_NET_RAW`, `AmbientCapabilities=CAP_NET_RAW`) |
| Packaging | `.goreleaser.yaml`, `.github/workflows/release.yml` | GoReleaser v2: linux amd64/arm64 tar.gz with README, LICENSE, `docs/`, `examples/`, deb + rpm with `/usr/share/doc/lastgasp/`, `checksums.txt`; tag workflow on `v*` (and `workflow_dispatch`) |
| CI | `.github/workflows/ci.yml` | `test`: web build with Node 22 + `web/dist` in-sync check, `go mod download all`, gofmt over `./cmd ./internal ./lab ./web ./tools`, vet, `go test -race -count=1 ./...`, Linux amd64/arm64 builds, Linux test-binary compile incl. `academy`, `audit`, `web`; new `package` job (GoReleaser snapshot, `sha256sum -c`, artifact upload); new `fuzz` job (five targets × 8 s) |
| Fuzz targets | `internal/capture/fuzz_test.go`, `internal/bundle/fuzz_test.go`, `internal/diagnose/fuzz_test.go` | `FuzzParseFrame` (covers DHCP and DNS frames), `FuzzReadPcapng`, `FuzzRedactorFrame` (length preserved, parse result unchanged, input not mutated, deterministic pseudonyms), `FuzzRead` (then report, replay, steps, states, packets), `FuzzEvaluate` (JSON events → verdict; non-nil slices, deterministic) |
| Pcapng hardening | `internal/capture/pcapng.go`, `internal/capture/capture_test.go` | The fuzz smoke caught gopacket's ng reader panicking on a malformed `if_tsresol` option; `ReadPcapng` turns reader panics into parse errors and `TestPcapngRejectsOverflowingTimestampResolution` pins the 10⁻⁶⁴ exponent case |
| License audit | `internal/audit/deps_test.go`, `docs/dependencies.md` | Every module in `go list -m -json all` is classified from its own license file against the allowlist (Apache-2.0, MIT, BSD-2-Clause, BSD-3-Clause, ISC, MPL-2.0, Unlicense, CC0-1.0); a module missing from the cache is fetched with `go mod download all` first, and a module still without source, license file, recognised text or an allowlisted license fails; `docs/dependencies.md` lists all 48 modules and is generated (`UPDATE_DEPS=1 go test ./internal/audit`); a test fails when it drifts |
| Egress assertion | `internal/audit/egress_test.go` | `go/parser` + `go/ast` rules: the 11 offline packages import no network/exec/plugin/syscall packages and make no dial/request calls; CLI uses no package-level HTTP helpers or `net.Dial*` and every `http.Client` sets a timeout; `open`/`lab` import nothing network or process-spawning; `doctor.go` measures only through `internal/doctor`; `daemon`/`probe`/`priv`/`doctor`/`watch` have no `net/http`, `api` never calls out; no telemetry/update hosts in sources; no external runtime URLs in `web/src` |
| Sample bundle | `examples/demo.gasp`, `examples/README.md`, `internal/bundle/examples_test.go` | Deterministic upstream-blackhole bundle (fixed timestamps, documentation addresses/names, 13 events, 8 packets, rendered report); the test rebuilds it and fails on any byte difference, checks the verdict is `internet`/`broken`/`high` with link/address/gateway ruled out, and checks a redacted copy leaks none of the demo's addresses, MAC, or DNS name |
| Demo GIF | `docs/demo.gif`, `tools/demogif/main.go` | 900 px wide, 27 frames, ~11 s, under 1 MB; every frame is the exact stdout of `lastgasp open examples/demo.gasp --packets [--at …]` scrubbed from `0s` to `10s`, drawn with a hand-rolled 5×7 bitmap font by `go run tools/demogif/main.go` |
| Docs | `README.md`, `CONTRIBUTING.md`, `docs/capture-ethics.md`, `docs/troubleshooting.md`, `docs/faq.md`, `docs/threat-model.md` | README quick start (UI, lab, install), Phase 5 status and demo GIF; contributing rules and design invariants; capture profile/retention/redaction/consent/legal notes; real-world failures; common questions; assets, actors, trust boundaries, mitigations mapped to code/tests and residual risks |

## Contracts and decisions

- **`api.Handler(src)` did not change.** The token, `Host` and `Origin` checks only exist in
  UI mode, defined as `Options.UI != nil || Options.Token != ""`. `Handler(src)` is still
  `NewHandler(src, Options{})`, so the existing API tests (which send `Host: example.com`
  and no token) pass untouched, and the CLI's token-free `/v1/status|samples|events|…` reads
  keep working against a UI-enabled `serve`.
- **One rule for token-protected paths.** Everything that can expose incident content or
  start an export needs the token: `/`, unknown non-asset UI routes, `/v1/stream`,
  `/v1/timeline`, `/v1/incidents/<id>/replay`, `/v1/incidents/<id>/bundle`. The shell, the
  health probe, the hashed assets and the legacy JSON endpoints stay token-free. The
  browser-facing routes also require a loopback `Host` and, when present, a loopback
  `Origin`; the check runs before routing on every request in UI mode. The token is
  accepted as `Authorization: Bearer`, `X-LastGasp-Token` or `?token=` and compared with
  `subtle.ConstantTimeCompare`.
- **The effective token is always on disk.** `ensureUIToken` reads `<db>.token` when it
  exists, generates 32 random bytes (64 hex chars) otherwise, and always writes the
  effective token (including an explicit `--ui-token`) back with mode 0600 so a browser
  reload after a restart with the same database still works; a blank explicit token is an
  error. `--no-ui` creates no token.
- **Timeline buckets are chosen to stay small.** `ceil(span / 720)` rounded up to a 1 s
  minimum; a bucket holds samples with `at >= bucket start` and `< bucket start + bucket
  size`; percentiles are computed over OK samples (nearest-rank p95, median as the middle
  or average of the two middle values); loss is `failed / total`. Every layer with at least
  one sample appears, in ladder order then alphabetically. `coverage_gap` combines
  coverage rows with `Watching=false` and stretches inside `[since, until]` not covered by a
  watching row that reaches the end of the range.
- **Replay defaults to the end of the incident.** `states_at` is `?at=` when given, else
  the incident's `EndedAt`, `ClosedAt`, `StartedAt`, the last replay event or "now", in
  that order. The packet window is `[at − window, at + window]` (30 s default), capped at
  2000 packets unless `?packets=all`; the response says `packets_truncated` when packets
  were left out. A capture file that has been deleted or is unreadable becomes a note and
  `has_capture: false`, never a 500.
- **SSE is a single small event per tick.** The stream clears its write deadline with
  `http.NewResponseController(w).SetWriteDeadline(time.Time{})`, flushes headers, sends one
  `lastgasp.stream.v1` event immediately, then one per `StreamInterval` (2 s in `serve`),
  and returns as soon as the request context is cancelled. The payload is the status
  snapshot plus `server_time` and `latest_incident_at`, so a broken browser connection
  cannot make the server buffer history.
- **Lab scenarios are the rules' own input.** Each scenario's events use the exact kind and
  `data` keys `internal/diagnose/rules.go` reads (`probe.ok`, `probe.fail`, `link.down`,
  `link.up`, `dhcp.nak`, `address.state`, `gateway.state`, …). Timestamps are fixed UTC
  values so `diagnose.Evaluate` is deterministic. Tests assert the real verdict for every
  scenario (`broken_layer`, `status`, `confidence`, non-empty evidence refs, next step and
  sentence). The academy's explanation and next-step prose is teaching copy; the verdict
  sentence, confidence, evidence and ruled-out list shown to the student come from
  `diagnose.Evaluate`.
- **Lab answers are 1-based to the user, index-based in JSON.** Choices are printed
  `1) …`; `--answer N` takes the printed number; out-of-range is a usage error (exit 3);
  JSON `answer` is the 1-based correct choice and `given` echoes the user's number. A wrong
  answer exits 1. JSON requires `--answer`; without it `--json` is a usage error.
- **Capture and hardening are additive.** `AF_PACKET` is always in
  `RestrictAddressFamilies` (a process without capture permission simply does not open
  the socket); `--capture` only appends the flag to `ExecStart`. The capability lines stay
  exactly `CAP_NET_RAW` in both `CapabilityBoundingSet` and `AmbientCapabilities`, and the
  contract is pinned by `TestRenderSystemdUnitHardeningContract`.
- **Packages carry docs, not a unit file.** The systemd unit embeds the install-time
  binary and database paths, so it is generated by `lastgasp install` rather than shipped
  as a static file. Tarballs include `README.md`, `LICENSE`, `docs/*.md`, `docs/demo.gif`
  and `examples/`; deb/rpm put the docs under `/usr/share/doc/lastgasp/`.
- **Evidence parity is pinned by publish sequence, not only by timestamp.** A
  millisecond timestamp can be shared by several events, and the store subscriber and
  detector see them in `d.emit` order under one lock. `emit` stamps each event with a
  monotonically increasing `Seq` (resumed from `MaxSeq` on daemon restart), the store
  persists it in `samples.seq`/`events.seq`, and each verdict stores the `EvidenceSeq` of
  the event being handled. Both live `Engine.evidence` and `store.IncidentEvidence` keep
  only rows with `seq <= EvidenceSeq` (plus seq-0 legacy/direct rows) in the same timestamp
  windows, then sort with `event.Less`, so live and replayed evidence lists are equal by
  construction. `TestIncidentEvidenceStopsAtEvidenceSeq` and
  `TestVerdictEvidenceStopsAtItsPublishSequence` pin the tie behavior; the field stays
  `json:"-"` so the API and bundle schemas do not change.
- **Hostile pcapng files cannot crash a replay or import.** The fuzz smoke job found a
  crafted pcapng whose interface timestamp-resolution option (`if_tsresol`) has an exponent
  large enough (64, meaning 10⁻⁶⁴ s) to overflow gopacket's internal divisor to zero and
  panic with a division by zero. `capture.ReadPcapng` recovers reader panics and returns an
  ordinary parse error instead, so a malformed bundle is rejected rather than taking down a
  replay, an import or a fuzz worker; `TestPcapngRejectsOverflowingTimestampResolution`
  builds that minimal section/interface header and asserts the error.
- **The license allowlist is an allowlist, over the whole build list.** Unknown license
  text and a missing license file both fail, so a new dependency cannot arrive silently.
  `MPL-2.0` (`hashicorp/golang-lru/v2`, indirect) is file-level copyleft and is compatible
  with shipping the module unmodified inside an Apache-2.0 binary. The upstream module
  cache is not a reliable input — plain `go mod download` leaves out modules that only
  dependencies' tooling or tests use, so what got audited depended on what had been built
  on that machine. The test therefore runs `go mod download all` when any module in
  `go list -m -json all` has no source directory yet and audits every module in the build
  list (48 rows, the main module included); a module still missing from the cache is an
  error, not a skip. The same command is in CI before the tests, so the list is identical
  on every runner and `docs/dependencies.md` does not drift.
- **Egress rules are structural, not grep-only.** Pure packages are checked for banned
  imports *and* banned selector calls with the local import name resolved, so an aliased
  `net` or a helper package import cannot hide a dial. `internal/cli` may use `net/http`
  but every `&http.Client{}` must set `Timeout` and the test requires at least the two
  bounded clients `status` and `incidents` use; `open` and `lab` are stricter still. The
  probe packages are the documented exception: they are the product's measurement.
- **`examples/demo.gasp` is byte-for-byte reproducible on every platform.** The generator
  in `internal/bundle/examples_test.go` never calls `time.Now`, never reads the host name
  and uses only documentation values (192.168.1.0/24 as the LAN, 1.1.1.1 / 8.8.8.8 as the
  public resolvers/targets, `portal.example.com` as the DNS name, locally administered
  MACs); `bundle.Write` derives zip timestamps from `CreatedAt`, and `encoding/json` sorts
  map keys. `capture.WritePcapng` builds the pcapng section and interface blocks from
  explicit fields instead of `pcapgo.DefaultNgWriterOptions`/`DefaultNgInterface`, which
  embed `runtime.GOOS` and `runtime.GOARCH` (otherwise the same bundle came out
  2 bytes different on Linux than on Windows); `TestPcapngIsPlatformIndependent` pins
  that no host value appears in the capture bytes.
  `UPDATE_EXAMPLES=1 go test ./internal/bundle -run TestDemoBundle` regenerates it; the
  test fails if the committed file differs and prints which entry, CRC and first byte
  changed.
- **The GIF is generated from real output.** `tools/demogif/main.go`
  (`//go:build ignore`, so `go test ./...` ignores it) builds the CLI, runs
  `lastgasp open examples/demo.gasp --color never --packets` once for the full timeline
  and once per scrub moment (`0s`, `1s`, `2s`, `2.1s`, `3s`, `5s`, `7s`, `10s`), wraps long
  lines to the fixed width and draws the text with the built-in 5×7 bitmap font. It holds
  each of the 9 frames for 3 ticks at 25 fps (about 11 s), 900 px wide, 10-colour
  palette, 989 KB — under the 2 MB budget. The text is never invented; the only
  transformation is line wrapping and colouring.

## Linux CI verification

Run
[`50340598428`](https://github.com/THRABDOU/lastgasp/actions/runs/50340598428) on
`ubuntu-latest` at `33c9d2b` (Go 1.27.5, Node 22): all five jobs green — `vet, test, build`
in 1 m 8 s, the netns lab in 2 m 14 s, the package snapshot in 35 s, the 60-second live soak
in 1 m 56 s, and the fuzz smoke in 2 m 19 s.

- **vet, test, build**: web build and `web/dist` sync check, `go mod download all`, gofmt,
  vet and `go test -race -count=1 ./...` all pass across the 19 test packages (plus the
  three test-less packages). The race run covers the replay-parity tests
  (`TestReplayParity`, `TestReplayIncidentMatchesTheStoredVerdict`,
  `TestIncidentEvidenceStopsAtEvidenceSeq` and `TestVerdictEvidenceStopsAtItsPublishSequence`)
  and the new pcapng hardening test; `internal/daemon` took 8.290 s under `-race`,
  `internal/cli` 1.824 s, `internal/store` 1.633 s, `internal/bundle` 1.289 s,
  `internal/api` 1.270 s, `internal/audit` 1.176 s, `internal/capture` 1.026 s and `web`
  1.007 s. The license audit regenerated and matched all 48 modules. Both Linux builds
  (amd64/arm64) succeed and the Linux test binaries compile, including `academy`, `audit`
  and `web`.
- **linux network-namespace lab**: `TestLabCaptureFlightRecorder` passes in 31.52 s on a
  real kernel: the ring recorded `seen=16 kept=12 filtered=4 bytes=744 packets=12
  segments=1` on `lgc0`; pulling the link opened incident `inc-1797612172069-link`,
  restoring it recovered the incident, and the frozen capture was **1492 packets in 151472
  bytes, 12 of them before the incident started**; the test checked the evidence hash and
  size, parsed, exported, replayed (`open`, `--json`, `--html`) and redacted it with no
  leak. `TestLabDaemon` (5.46 s) passes, `TestLabIncidents` (31.85 s) passes the live open →
  recovered cycle, `TestLabIncidentUnknownAfterRestart` (1.04 s) checks the daemon restart
  gap (`CloseReason:daemon restart`, `CoverageGap:true`) and all six `TestLabFaults`
  subtests (3.47 s total: healthy 0.24 s, cable down 0.24 s, DHCP failed 0.25 s, gateway
  unreachable 1.25 s, upstream blackhole 1.26 s, dead configured resolver 0.23 s) pass.
- **short soak (60 s live daemon)**: `scripts/soak.sh --duration 60s --interval 5s
  --warmup 15s` reports PASS: peak RSS 32.2 MB (limit 50 MB), peak 38 goroutines, idle CPU
  0.17% of one core (limit 1.00%), slowest DB flush 1 ms (limit 1000 ms) with 0 errors and
  0 dropped rows, 0 bus drops, 0 watcher restarts, last sample 30 probes ok / 0 failed,
  0 incidents recorded and 0 still open, coverage watching 60 s with 0 gaps and 100.00%
  covered, 1/1 hours accounted for, and 12/12 status samples with open coverage.
- **package (goreleaser snapshot)**: GoReleaser v2.20.6 builds the `0.0.1-next` snapshot
  (2 tar.gz, 2 deb, 2 rpm, `checksums.txt`); `sha256sum -c checksums.txt` verifies all six
  packages (`OK`): amd64 tar.gz 8.5M, deb 8.5M, rpm 8.7M; arm64 tar.gz 7.9M, deb 7.9M,
  rpm 8.0M. The amd64 tarball contains `lastgasp`, `LICENSE`, `README.md`, every
  `docs/*.md` including `docs/phase-5.md`, `docs/demo.gif`, `examples/README.md` and
  `examples/demo.gasp`; `dpkg-deb -c` on the amd64 `.deb` confirms `/usr/bin/lastgasp`
  plus the same files under `/usr/share/doc/lastgasp/`. The `lastgasp-snapshot` artifact
  bundle (7 files, 51,497,577 bytes) uploads successfully.
- **fuzz smoke**: all five targets run for 8 s and pass with no crashes: `FuzzReadPcapng`
  125,660 execs (package 9.893 s), `FuzzParseFrame` 201,058 execs (8.078 s),
  `FuzzRedactorFrame` 129,620 execs (8.105 s), `FuzzRead` 22,315 execs (9.036 s), and
  `FuzzEvaluate` 160,295 execs (8.455 s). The pcapng crash that the fuzz smoke caught on an
  earlier Phase 5 run is fixed in `33c9d2b` and pinned by
  `TestPcapngRejectsOverflowingTimestampResolution`.

## Still open (real humans / hardware / release)

These are the Phase 5 items that cannot be closed from a Linux CI container:

- [ ] **10 outside testers** install LastGasp on their own machines and read a real verdict
      unaided, start to finish, with no help from the author. Every stumble becomes a docs
      fix, and every wrong verdict becomes a golden fixture.
- [ ] **A non-technical person explains a verdict back correctly** after reading only the
      bundle or the HTML report: what broke, where it broke, what to do next.
- [ ] **7-day capture soak** with `--capture` on a Raspberry Pi and a laptop: stable RSS
      with the 64 MiB ring, capture drops near zero under real traffic, ring rotation with
      no write stalls, and every hour accounted for in `coverage`.
- [ ] **Open a self-captured incident in Wireshark** on a desktop and confirm the frozen
      pcapng is legible there, including a long-incident capture whose cut note is visible
      in the report.
- [ ] **Unprivileged `open` and `lab` on a stock host** (not root, no `CAP_NET_RAW`, not the
      build tree): confirm the release binary needs no capabilities for replay, lab or
      export.
- [ ] **IPv6 / DHCPv6 redaction on a real IPv6 LAN**, not only fixtures: confirm addresses,
      prefixes and DHCPv6 identifiers are pseudonymised in the capture and report.
- [ ] **Disk-backed crash/power-cut ring** (from the build plan, not implemented): today
      the capture ring is in memory and an incident is frozen when it closes, so a daemon
      killed mid-incident loses the ring (the next start closes the incident as `unknown`).
- [ ] **Formal tagged release publish**: run the `release.yml` workflow on a real `v1.0.0`
      tag so the GitHub release, deb/rpm and checksums are published (CI validates the
      GoReleaser snapshot build on every push, but no tag has been pushed as part of this
      phase).
