# LastGasp — Roadmap to the first public release

> This checklist covers Linux and [Windows Npcap verification](#windows-npcap-verification). Follow the [desktop roadmap](desktop-roadmap.md) and [engineering handoff](../handoff.md) for the remaining checks.

**Goal:** turn the current working recorder and ABYSSAL interface into a release that people can install, trust and use independently.

The repository already has a working Go recorder, deterministic diagnosis, packet evidence, offline replay, the ABYSSAL dashboard and a green GitHub Actions pipeline. The next milestone is proving that the software behaves reliably on real hardware and that someone unfamiliar with the project can investigate an outage without assistance.

The recommended initial public version is `v0.1.0`, consistent with the current development version. A beta or release candidate is an option for early testers. Reserve a formal `v1.0.0` claim for the broader acceptance gates in [Phase 5](phase-5.md).

## 1. Priorities at a glance

| Priority | Work | Expected effort | Definition of done |
| --- | --- | --- | --- |
| P0 | Real hardware and seven-day monitoring | 1 day setup, 7 days running | Pi and laptop results recorded, no unexplained crashes or false verdicts |
| P0 | Power-loss recovery and storage limits | Implementation and hardware fault testing | Saved history and incident evidence recover within documented bounds, downtime stays unknown, disk growth is managed |
| P0 | Evidence and privacy verification | 1–2 sessions | Real capture opens in Wireshark, replay agrees with verdict, redaction reviewed |
| P1 | ABYSSAL browser QA | 1–2 days | All supported screens and states usable on desktop and mobile |
| P1 | Independent testers | 3–7 days, overlapping the soak | Ten people attempt the installation and diagnosis workflow |
| P0 | Release and package validation | 1–2 days | Downloads, checksums, installation and offline replay verified |
| P2 | Future improvements | After validation | Prioritized using actual incidents and tester feedback |

Start both long-running hardware tests early. While they run, work on the interface, evidence replay and release packaging. Keep the current scope stable until there is a reproducible reason to change something.

## 2. Prepare the test environment

### What you need

- A Linux laptop or desktop running an AMD64 distribution with systemd.
- A Raspberry Pi running a supported 64-bit Linux distribution (ARM64).
- A network that you administer or have permission to monitor.
- Go matching `go.mod`, Git, Bash and Python 3. Node.js 22 or newer is needed for frontend builds. Wireshark or TShark is useful for capture review.
- A writable disk with enough space for the database, incident captures and test logs.

Your Windows preview is useful for visual work and rootless replay. Use real Linux machines for the recorder, netlink, raw-socket capture and service validation.

### Build the exact version to test

Run the following on Linux from a clean checkout.

```sh
git clone https://github.com/THRABDOU/lastgasp.git
cd lastgasp
git rev-parse HEAD
go version
uname -m
mkdir -p bin
CGO_ENABLED=0 go build -trimpath -o bin/lastgasp ./cmd/lastgasp
./bin/lastgasp version
go test ./...
go vet ./...
```

Save the commit SHA separately because a source build can report the development version and an unset commit field. Record the OS, hardware, RAM, storage type and network connection for each device. If you use the same commit on both machines, their results can be compared.

Keep test data outside the repository. Status JSON, databases and full captures can contain private device and network information.

## 3. Validate the recorder on real hardware

### Step 1. Run a short smoke test first

The existing [soak script](../scripts/soak.sh) starts a fresh recorder, polls its status, stops it gracefully and writes a report. It accepts ordinary Linux paths and can run the same test on either hardware architecture.

```sh
umask 077
mkdir -p "$HOME/lastgasp-validation"
sudo env LASTGASP_BIN="$PWD/bin/lastgasp" bash scripts/soak.sh \
  --duration 60s --interval 5s --warmup 15s \
  --addr 127.0.0.1:18787 \
  --out "$HOME/lastgasp-validation/smoke"
```

If the folder already contains a previous run, choose a new name so the database and samples belong to this test alone. The test uses port 18787 to avoid the normal service port 8787. The script refuses to use a port already occupied by another recorder.

Inspect the result with `sudo cat "$HOME/lastgasp-validation/smoke/report.txt"`. Expected result is `soak report: PASS`, successful probes, zero store errors, zero dropped rows and closed coverage after shutdown.

### Step 2. Start the seven-day capture soak

On each machine, run the following from a persistent terminal session such as tmux. Use a fresh output folder for each run. The capture profile remains minimal by default.

```sh
run_dir="$HOME/lastgasp-validation/soak-$(hostname)-$(date +%Y%m%d)"
sudo env LASTGASP_BIN="$PWD/bin/lastgasp" bash scripts/soak.sh \
  --duration 7d --interval 60s --warmup 5m \
  --addr 127.0.0.1:18787 \
  --out "$run_dir" --max-rss-mb 114 -- --capture
```

The script's default 50 MiB RSS gate applies to the core recorder. The suggested 114 MiB total-RSS ceiling for this capture run allows for the default 64 MiB ring. It is a working acceptance threshold, derived from the existing budgets. Measure actual memory, including allocation overhead, and investigate sustained growth. Avoid changing the limits simply to obtain a passing result.

For a deliberately quiet network, append `--max-incidents 0` **before** the `--` separator. A normal home network may have genuine outages. Review those incidents against the actual observed events and require zero false incidents.

If the laptop is intentionally allowed to sleep, append `--allow-gaps` before the separator and log each planned sleep/resume. For the strict uninterrupted performance test, keep the hardware awake and connected. Run a separate suspend/restart exercise later.

### Step 3. Monitor while the soak runs

Use another terminal on the same machine. Substitute the actual output folder printed by the script for the example below.

```sh
./bin/lastgasp status --addr 127.0.0.1:18787
sudo tail -n 15 "$run_dir/progress.log"
sudo du -sh "$run_dir"
```

The monitor should establish whether memory, disk usage, capture and storage are stable. Save private status snapshots at least daily. For a headless Pi, a terminal on the Pi is sufficient for these measurements.

```sh
sudo ./bin/lastgasp status --addr 127.0.0.1:18787 \
  | sudo tee "$run_dir/status-$(date +%Y%m%d-%H%M%S).json" >/dev/null
```

| Measurement | Target or expected behavior |
| --- | --- |
| Daemon uptime | Seven days without an unexpected exit or restart |
| Core memory | Below the existing 50 MiB idle RSS target |
| Capture memory | Bounded ring, total RSS stable after warm-up |
| CPU | Existing idle target below 1% of one core on normal traffic |
| SQLite | Flushes below 1 second, no flush errors or dropped rows |
| Event bus | Zero dropped events |
| Capture | Enabled and running, kernel drops zero or near-zero and understood |
| Ring | At most 64 MiB of retained packet bytes, with expected age/size eviction |
| Coverage | Every elapsed period accounted for, expected gaps explicitly recorded |
| Incidents | Genuine failures classified correctly, zero false incidents |
| Disk | Database growth and evidence file sizes measured; automatic retention and quota enforcement are still planned |

The soak CSV records core process, storage and coverage measurements. Inspect the complete status JSON separately for `capture.errors`, `capture.kernel_drops`, `capture.ring.bytes`, `capture.ring.evicted` and `detector.errors`. Ring eviction is expected as the rolling window advances.

### Step 4. Close and review the test

Let the script finish naturally. It sends SIGTERM, reads the database offline and produces a report.

```sh
sudo cat "$run_dir/report.txt"
sudo ./bin/lastgasp status --offline --db "$run_dir/lastgasp.db"
sudo ./bin/lastgasp incidents --offline --db "$run_dir/lastgasp.db" --json
sudo du -sh "$run_dir" "$run_dir/evidence"
```

The evidence directory is optional and can be absent if no incident was captured.

Check that the actual run lasted seven days. The current script can print PASS after an interrupted run and its hourly accounting is based on sampled hours. Compare the recorded timestamps, actual elapsed time, offline coverage and samples CSV. Account for any missing hours explicitly. If the sample count stops increasing unexpectedly or a scripted check fails, investigate the measurement against the underlying coverage data.

Record results privately using the table below. A summary of metrics without private identifiers can later be published in the project documentation.

| Device / commit | Duration | Peak RSS | Idle CPU | Max flush | Drops | Incidents / gaps | Outcome |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Pi / ARM64 | | | | | | | Pending |
| Laptop / AMD64 | | | | | | | Pending |

### Step 5. Test real network and service transitions separately

Run a short recorder session on a spare machine or dedicated test network where you can deliberately interrupt connectivity. Keep the seven-day soak results separate. Record the time, expected broken layer, observed verdict and recovery time for each scenario.

| Scenario | How to exercise it | Expected outcome |
| --- | --- | --- |
| Link failure | Unplug the Ethernet cable locally, then reconnect | Link failure, followed by recovery evidence |
| Wi-Fi change | Move the test laptop between two authorized networks | Network identity changes and baseline is re-established |
| Upstream failure | Disconnect the WAN on a dedicated test router with LAN still active | Gateway remains reachable while upstream probes fail |
| DNS failure | Use an intentionally unavailable resolver on a disposable test network | DNS-specific diagnosis when the other evidence supports it |
| Suspend/resume | Suspend the laptop during a separate recording session | Explicit coverage gap, unknown state for the unwatched interval |
| Restart | Stop and restart the recorder using the same test DB | Recording resumes and the interruption is visible |
| App failure | Monitor a configured test app target, then stop that service | App-layer failure when network and DNS remain available |

Use the built-in rootless scenarios or the existing Linux network-namespace lab for DHCP and other faults that would disrupt a shared LAN. Review [Phase 2](phase-2.md) and [Phase 3](phase-3.md) for the physical-interface and lifecycle acceptance criteria.

Also install on a real systemd test host, verify that the hardened service starts and survives reboot, inspect its unit and check that install/uninstall preserve the database.

```sh
sudo install -m 0755 bin/lastgasp /usr/local/bin/lastgasp
sudo lastgasp install --dry-run
sudo lastgasp install --capture
systemctl status lastgasp
systemctl cat lastgasp
sudo journalctl -u lastgasp -n 50
```

After reviewing the service and completing the reboot test, use `sudo lastgasp uninstall --dry-run` and `sudo lastgasp uninstall` if you want to remove the test service. Recorded evidence is retained.

## 4. Verify packet evidence and redaction

**Why this matters:** evidence and reliable diagnosis are the project's primary differentiators. A real incident file needs to be readable by someone who never had access to the original recorder.

### Windows Npcap verification

**2026-12-28, Windows amd64.** The starting commit was [e5a6149](https://github.com/THRABDOU/lastgasp/actions/runs/52341819923). The machine had no Npcap service, driver, registry entry or system DLL. The local Windows installer compiler was also absent. The tests below used temporary files and isolated fixtures. No live Windows packets were recorded.

| Check | Command and result |
| --- | --- |
| Native error handling | `go test -count=1 ./internal/priv ./internal/cli ./internal/capture ./internal/bundle ./internal/config` passed. Coverage includes missing and invalid DLLs, GUID mapping, malformed headers, timestamp conversion, buffer copying, service opt-in, consent, multi-adapter PCAPNG and redaction. |
| Recovery | `go test -count=5 -run 'TestCaptureReopens\|TestCapturePinned' ./internal/daemon` passed. Injected source errors, loss of a pinned adapter, route changes, device replacement and resume exercised the supervisor. |
| Missing driver | `go test -count=1 -run TestMissingNpcapKeepsHealthMonitoring ./internal/daemon` passed with the actual Windows loader, simulated probes and no packet source. The ring stayed empty. |
| Offline use | `dist\lastgasp-npcap.exe open examples/demo.gasp --packets` replayed the committed sample. `setup --config dist\npcap-preview.toml --mode health` showed `capture = false`. The same preview with `--mode minimal --consent` returned Npcap installation guidance. |
| Builds | `go build -buildvcs=false -trimpath -o dist/lastgasp-npcap.exe ./cmd/lastgasp` and `go -C desktop build -tags production -ldflags "-H windowsgui" -o ../dist/lastgasp-npcap-desktop.exe .` passed. Linux amd64 cross-build passed with `GOOS=linux GOARCH=amd64 CGO_ENABLED=0`. |
| Regression checks | `go test -count=1 ./...`, `go vet ./...`, `go -C desktop test -tags production ./...`, `npm.cmd --prefix web test` and `npm.cmd --prefix web run build` passed locally. |

**Pending on an authorized Windows test machine.** Use a disposable x64 host with a dedicated test adapter. Keep raw frames, tokens and incident bundles private. Record the commit, Windows build, Npcap version, adapter type, service account, profile, timestamps, packet counts and any gaps.

1. Install the LastGasp package alone. Verify health-only startup, disabled packet choices with setup guidance and offline replay. Enable capture in a test configuration and confirm that the service continues monitoring with a clear error and zero packets. Check the install directory for driver or DLL files.
2. Install Npcap separately under your own license. Repeat package install, upgrade and removal. Confirm the existing Npcap installation survives unchanged. Verify service startup with capture disabled before enabling it. Check `Get-Service npcap`, `Get-NetAdapter` and `lastgasp status`. Test the service identity separately from the foreground user. With capture permission denied, expect health probes to continue and a visible error.
3. Select an Ethernet-format adapter and `minimal` in Settings, confirm consent, save and restart the service. Check `capture.running`, the selected interface, `capture.ring.kept` and drop counters. Use a controlled DNS lookup, a DHCP renewal on the isolated adapter and TCP connections to a local test server. Verify DNS and DHCP frames, TCP SYN/FIN/RST headers and the absence of ordinary TCP payloads in Wireshark. Repeat with explicit `full` consent and a known harmless test payload.
4. Cause a controlled failure of a monitored test endpoint, restore it and wait for the configured post-recovery window. Inspect the frozen file under `%ProgramData%\LastGasp\data\evidence` and compare timestamps with the independent event log. Check the lead-up and recovery packets, adapter labels, original lengths and any cut notes.
5. Disconnect and reconnect the adapter, switch routes, suspend and resume, then restart the service. Check that pinned capture waits for the chosen device, automatic capture follows the monitored interface, retries recover and the recorder reports gaps. Repeat with a small disk budget, verify rotation and segment recovery, and confirm the configured bounds and evidence protection.
6. In an authorized elevated terminal, set `$db = "$env:ProgramData\LastGasp\data\lastgasp.db"` and select the incident ID from `lastgasp incidents --db $db`. Set `$id` to that value and run the commands below. Inspect both PCAPNG files and the redacted report for original MAC and IP addresses, adapter names, DNS names and DHCP identifiers. Confirm the redacted file preserves packet lengths and removes DHCP payloads. Full captures may still contain sensitive payloads.

```powershell
lastgasp export $id --db $db --out case.gasp
lastgasp export $id --db $db --out case-redacted.gasp --redact
lastgasp open case.gasp --packets
lastgasp open case-redacted.gasp --packets
```

### Capture and export an actual incident

Use an authorized Linux test network. Start capture and generate one safe, controlled outage, record the failure time independently, and restore connectivity. Allow the recovery and post-incident capture window to complete. Capture evidence is written when the incident closes.

```sh
mkdir -p "$HOME/lastgasp-validation/evidence-test"
sudo ./bin/lastgasp serve --capture \
  --db "$HOME/lastgasp-validation/evidence-test/lastgasp.db" \
  --addr 127.0.0.1:18788
```

From another terminal on the test machine, start in the checkout. List and inspect the resulting incident. Replace the sample shell variable with its real ID.

```sh
lastgasp_bin="$PWD/bin/lastgasp"
"$lastgasp_bin" incidents --addr 127.0.0.1:18788
incident_id='REPLACE_WITH_INCIDENT_ID'
"$lastgasp_bin" show "$incident_id" --addr 127.0.0.1:18788
umask 077
cd "$HOME/lastgasp-validation/evidence-test"
sudo "$lastgasp_bin" export "$incident_id" --db "$PWD/lastgasp.db" --out case.gasp
sudo "$lastgasp_bin" export "$incident_id" --db "$PWD/lastgasp.db" --redact --out case-redacted.gasp
sudo chown "$(id -u):$(id -g)" case.gasp case-redacted.gasp
chmod 600 case.gasp case-redacted.gasp
```

These exports are saved in the private validation directory outside the tracked repository. The final two commands restrict read and write access to your test-user account so it can attempt offline replay. Keep the full bundle private.

### Inspect and compare the artifacts

```sh
unzip -l case.gasp
"$lastgasp_bin" open case.gasp --at 5s --packets
"$lastgasp_bin" open case.gasp --html report.html
"$lastgasp_bin" open case-redacted.gasp --html redacted-report.html
unzip -p case.gasp capture.pcapng > original.pcapng
unzip -p case-redacted.gasp capture.pcapng > redacted.pcapng
```

Open each capture in Wireshark on a desktop. Useful display filters include `arp`, `dns`, `icmp || icmpv6`, and `tcp.flags.syn == 1`. TShark provides a command-line packet view if installed.

```sh
tshark -r original.pcapng -c 20
tshark -r redacted.pcapng -c 20
```

Confirm all of the following.

- [ ] Wireshark opens the pcapng files without corruption warnings.
- [ ] During the recorded failure interval, packets and probe events support the verdict.
- [ ] Pre-incident traffic is visible when the ring retained it.
- [ ] The offline HTML report, CLI replay and dashboard agree about the failure and confidence.
- [ ] The redacted bundle retains useful timings and packet lengths without original identifying values.
- [ ] On a real IPv6 LAN, IPv6 addresses, prefixes and DHCPv6 identifiers are pseudonymized in the capture and report.
- [ ] A long-incident capture whose window exceeds its retained limit exposes its cut note rather than implying complete evidence.
- [ ] Rootless replay and lab work on a separate stock host without access to the original database or network.

Review the redacted report, manifest, event data and capture for the original hostname, Wi-Fi names, MAC and IP addresses and DNS queries. Redaction is pseudonymization, and timing and traffic patterns remain sensitive. Use the [capture ethics](capture-ethics.md) guide before sharing any artifact.

If a real verdict is wrong, preserve a sanitized reproduction and add a golden scenario to `internal/diagnose/testdata/scenarios/` before modifying the diagnosis rules. Follow [CONTRIBUTING.md](../CONTRIBUTING.md).

### Power-loss recovery as a release gate

The current implementation commits queued observations to SQLite approximately once per second in WAL mode with `synchronous=NORMAL`. Recent committed transactions can be lost on power failure. Startup uses the last stored sample or event to close a dangling watching interval. The optional disk writer recovers complete packet blocks.

Prioritize recovery work before the formal public release:

- Measure SQLite durability and performance with full transaction synchronization.
- Verify the reconstructed coverage gap against the last reliably recorded observation.
- Test the bounded disk-backed capture ring and atomic publication of frozen incident files, including cleanup and reconciliation of partial files.
- Verify retention and quota enforcement without breaking incident evidence and replay.
- Add failure-injection tests for abrupt process termination, recovery of the existing database, interrupted capture-file writes and ring rollover.
- Validate power-loss behavior separately using a disposable virtual machine or controlled test device with backed-up data. Record observed data loss and check database integrity after recovery.

Define a measurable loss bound before claiming power-loss durability, and document the storage and filesystem assumptions. Normal process termination tests and seven-day monitoring are useful prerequisites; controlled sudden-shutdown validation remains necessary for the power-loss claim. See the [README recovery behavior](../README.md#storage-and-power-loss-recovery).

## 5. Finish ABYSSAL visual and interaction QA

The current UI has been previewed on Windows, and the automated state and renderer lifecycle tests passed. The full browser test matrix remains open in the [redesign log](ui-redesign-log.md).

### Run frontend checks

From the repository root on a development system with Node.js installed:

```sh
cd web
npm ci
npm test
npm run build
cd ..
go test ./web
```

The current checkout includes `web/visual-test.cjs`. It uses Playwright Core, an installed Chromium and a Go fixture derived from the deterministic sample bundle. The harness simulates incident data and labels its screenshots DEMO. To run it, make Playwright Core resolvable by Node and install the corresponding Chromium build in the test environment. Keep these optional browser dependencies outside the tracked runtime package unless you deliberately decide to add them.

```sh
node web/visual-test.cjs
```

It is intended to test four viewport sizes and stores screenshots under `dist/visual/`. Review any harness failures against actual UI behavior, fix broken assertions when appropriate, and keep the automated tests reproducible.

### Manual review matrix

Start a Linux recorder on loopback or use the fixture harness. Inspect the actual application with the recorder running, an active incident, recorded historical incidents, a disconnected stream and an empty database.

| Viewport | What to examine |
| --- | --- |
| 1440 × 900 | Verdict readability, MEDUSA silhouette, navigation and evidence layout |
| 1024 × 768 | Grid transitions, chart legibility and recorder information |
| 768 × 1024 | Tablet layout, tabs and touch controls |
| 390 × 844 | Stacked panels, readable labels, accessible buttons and horizontal overflow |
| Desktop at 200% zoom | Keyboard access, reflow and content visibility |

For every size, inspect the Now, Timeline and Incident pages.

#### Now

- [ ] The verdict remains readable with a long message and hostname.
- [ ] Each filament follows its observed layer state, including unknown and failed probes.
- [ ] Recording status changes when the stream is interrupted or the recorder stops.
- [ ] A missing observation cannot appear as a healthy judgment.
- [ ] Pause motion and OS/browser reduced-motion settings work.

#### Timeline

- [ ] On Linux hardware, verify automatic outage and recovery updates in all four ranges and check that **Resume live** catches up after historical inspection. [Live Timeline test](desktop-roadmap.md#live-timeline)
- [ ] All range buttons work and alignment is consistent across layers.
- [ ] Keyboard time selection works and the selected moment is understandable.
- [ ] Incident markers open the right incident.
- [ ] Hatched gaps are visible and missing values remain unknown.

#### Incident

- [ ] Scrubbing updates the layer states and the selected packet/latency context.
- [ ] Rapid scrubbing cannot present stale replay responses as the current selection.
- [ ] Missing capture files show an understandable message.
- [ ] Pagination works with a large packet list, and truncation is identified.
- [ ] Both export actions work and saved bundles replay correctly.
- [ ] The embedded report prints legibly.

#### Accessibility and performance

- [ ] Navigate every meaningful action with Tab, Enter, Escape or the relevant native keyboard control.
- [ ] Focus is visible and status communicates meaning through text or shape as well as color.
- [ ] Inspect the browser console for errors and the Network panel for unexpected external requests.
- [ ] Resize and navigate repeatedly. Check that inactive renderer work is suspended and that memory does not continuously increase.
- [ ] Measure frame time and CPU in a normal desktop browser and on lower-power hardware. Record device and conditions with any claims.

Use these results to obtain new high-resolution, credential-free screenshots for Now, Timeline and Incident. Use the fixture data for public documentation so no private device details are exposed. Keep the existing animated CLI demo and use the screenshot assets that best communicate actual operation.

## 6. Recruit independent testers

The existing Phase 5 goal is ten outside testers. Aim for a mix of networking enthusiasts, Linux users, a Raspberry Pi user and at least one person who has no previous experience with the project.

Provide a link to the repository and a tested snapshot or release candidate, the example bundle and a short task list. Ask the tester to attempt these steps before you assist them:

1. Download or build LastGasp and verify the provided checksum.
2. Run `lastgasp doctor --no-icmp`.
3. Replay `examples/demo.gasp` and open the offline report.
4. Start the recorder and access the dashboard using its printed local URL.
5. Find the cause of the sample outage and explain the likely next step.
6. If using their own authorized test network, collect an incident and export a redacted bundle.

For the non-technical tester, provide only the sample HTML report. Ask them to explain what failed, where the problem probably was, and what they would try next. Note their explanation before supplying clarification.

### Feedback template

Create one GitHub issue per reproducible bug, using sanitized evidence only.

```markdown
## Environment
- LastGasp version/commit:
- Linux distribution and architecture:
- Hardware / memory:
- Browser (if relevant):

## Task attempted

## Expected outcome

## Actual outcome

## Steps to reproduce

## Logs or screenshots
Attach only reviewed, sanitized material. Keep tokens and raw captures private.

## Was the verdict understandable?
What broke? Where? What would you try next?
```

Track each anonymous tester as completed, blocked or still pending. Fix installation blockers, confusing instructions, incorrect verdicts and evidence problems before polishing cosmetic feedback.

## 7. Prepare releasable packages

GitHub Actions already builds GoReleaser snapshots for AMD64 and ARM64. The files are tar.gz archives, Debian packages, RPM packages and `checksums.txt`. The snapshot artifact is named `lastgasp-snapshot` in the CI workflow.

Download an artifact from a successful run for the exact commit you have tested. In a terminal with GitHub CLI:

```sh
gh run list --repo THRABDOU/lastgasp --workflow ci.yml
gh run download RUN_ID --repo THRABDOU/lastgasp \
  --name lastgasp-snapshot --dir "$HOME/lastgasp-validation/packages"
```

Replace `RUN_ID` with the selected workflow run ID. If the artifact expired, use a new passing run. Extract and test the package or tarball appropriate for each stock Linux test host. From the directory containing all downloaded assets:

```sh
sha256sum -c checksums.txt
```

For package tests, use a disposable Linux install or VM with the matching distribution and architecture. On Debian-based systems, install an exact downloaded package with `sudo apt install ./PACKAGE.deb`. On Fedora-based systems, use `sudo dnf install ./PACKAGE.rpm`. Replace these placeholders with the actual package names.

Confirm the binary reports its version, the dashboard is embedded, the sample file is present, and rootless offline replay works. Also test the tarball on a system without Go or Node installed.

### Packaging checks

The [GoReleaser configuration](../.goreleaser.yaml) includes the banner, dashboard screenshot, MEDUSA GIF, font licenses and desktop handoff. CI checks those assets in the archive and Debian package and replays the sample bundle from the extracted archive.

Validate the final GoReleaser snapshot in a fresh Linux checkout. The `--clean` flag clears the configured release build output directory, so use an isolated checkout for this step.

### Release readiness checklist

- [ ] The release commit and CI run are recorded.
- [ ] AMD64 and ARM64 artifacts download and pass checksum verification.
- [ ] Tarball, deb and rpm install/replay checks have passed on applicable systems.
- [ ] The embedded UI serves correctly without installing Node.js.
- [ ] The sample bundle and documentation assets are included.
- [ ] Font and third-party licenses are included where required.
- [ ] The service install, update and uninstall workflow has been validated on Linux.
- [ ] The public README accurately describes supported platforms and remaining limitations.
- [ ] The release notes document changes, known limitations, download instructions and the privacy model.

## 8. Publish the first release

Do this only when the preceding release checks have been reviewed and you have chosen a version. The existing [release workflow](../.github/workflows/release.yml) runs GoReleaser when a tag beginning with `v` is pushed. It can publish GitHub release artifacts using GitHub Actions.

For an initial public version, `v0.1.0` is a practical milestone. If you want a release candidate instead, decide on the pre-release version and review the GoReleaser pre-release settings before pushing a tag.

Update and commit any required package fixes, documentation and release notes. Make sure the current release commit is on GitHub and its CI run is green. Then, for the selected initial public version, the publication commands are:

```sh
git checkout main
git pull --ff-only
git status
git log -1 --oneline
git tag -a v0.1.0 -m "LastGasp v0.1.0"
git push origin v0.1.0
```

Watch the release workflow and inspect the published release:

```sh
gh run list --repo THRABDOU/lastgasp --workflow release.yml
gh release view v0.1.0 --repo THRABDOU/lastgasp
```

Download the published artifacts, verify `checksums.txt`, and re-run the installation and example replay smoke tests. Then add verified download links to the README. Report release failures through the workflow logs and fix them before promoting the version.

### Suggested release notes structure

- Summary of what LastGasp captures and diagnoses.
- Linux AMD64 and ARM64 support, installation instructions and checksum verification.
- Core features, ABYSSAL dashboard, MEDUSA and offline evidence bundles.
- Real hardware test results and links to the verification records.
- Known limitations, including in-memory capture behavior during a crash, supported platforms and single-recorder observation limits.
- Link to the issue tracker, example bundle and contribution guide.

## 9. Plan after the first release

Reassess priorities using real field results. Recommended follow-up candidates include:

| Improvement | Why it matters | When to prioritize |
| --- | --- | --- |
| Golden scenarios for real failures | Prevents a previously incorrect verdict from recurring | Immediately when a reproducible failure is reported |
| Further durable capture tuning | Measure memory, disk write rate and rotation behavior of the planned crash-safe ring | After satisfying the release durability gate |
| Better public demo screenshots | Improves the first impression and demonstrates the actual UI states | After browser QA |
| Faster onboarding | Reduces confusion around capability requirements and tokens | When outside testers identify friction |
| Performance improvements | Makes long-running use on a Pi more practical | When measured soak or rendering results identify a bottleneck |
| Broader platform support | Expands potential users | Once Linux reliability and the evidence contract are established |

Keep a small number of active tasks. Prefer improvements that strengthen the accuracy, reliability or usability of the recorder based on real incidents.

## 10. Personal progress checklist

| Milestone | Evidence to retain | Status |
| --- | --- | --- |
| Green baseline CI | GitHub Actions run URL | Passed |
| Linux smoke test | report.txt and commit SHA | Pending |
| Seven-day Pi capture soak | Report, private CSV and reviewed status summaries | Pending |
| Seven-day laptop capture soak | Report, private CSV and reviewed status summaries | Pending |
| Physical network and systemd tests | Scenario outcomes and sanitized logs | Pending |
| Power-loss recovery and storage limits | Failure-injection results, measured recovery bounds and storage-budget tests | Pending |
| Real Wireshark and redaction review | Sanitized results and replay comparison | Pending |
| Windows Npcap parity | Installed-driver tests, hardware capture, PCAPNG inspection and redacted replay | Pending |
| ABYSSAL visual/accessibility QA | Screenshot matrix and findings | Pending |
| Ten external tester attempts | Feedback summaries and issue links | Pending |
| Package and rootless replay validation | Checksum output and installation records | Pending |
| Tagged release | Release workflow run and GitHub release URL | Pending |

**Best next action:** build the current commit on both Linux machines and run the 60-second smoke test. Once each passes, start the seven-day capture runs and move on to the evidence and browser review.

### Existing project references

- [README](../README.md) and [FAQ](faq.md)
- [Phase 2 recorder verification](phase-2.md)
- [Phase 3 diagnosis verification](phase-3.md)
- [Phase 4 packet capture verification](phase-4.md)
- [Phase 5 release and user acceptance gates](phase-5.md)
- [ABYSSAL redesign and verification log](ui-redesign-log.md)
- [Troubleshooting](troubleshooting.md), [capture ethics](capture-ethics.md) and [threat model](threat-model.md)
- [Contributing guide](../CONTRIBUTING.md), [soak script](../scripts/soak.sh) and [CI workflow](../.github/workflows/ci.yml)
