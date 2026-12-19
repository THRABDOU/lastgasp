> Historical engineering notes from before the ABYSSAL redesign. See the [current quick start](../README.md) for build and access instructions.

# LastGasp (`lastgasp`)

A small always-on program that watches the network path from one machine and, when it breaks,
says **what broke, where, and when** — with the packets to prove it.

> "Your internet dropped at 03:12 for 94 seconds. The Wi-Fi link and router stayed up.
> Everything beyond the router stopped answering. The problem was most likely upstream
> (ISP or modem WAN side)."

The verdict is the product. Graphs, captures and bundles are the evidence behind it.

![LastGasp demo: lastgasp open examples/demo.gasp, scrubbed through the incident with the matching packets beside the timeline](demo.gif)

*30-second demo: `lastgasp open examples/demo.gasp` scrubbed through the incident, with
the packets that match each moment. No root, no network, one file.* Try it yourself:
[`examples/demo.gasp`](../examples/demo.gasp) · `lastgasp open examples/demo.gasp`
(see [`examples/README.md`](../examples/README.md)).

This file is the working context for the build: what the plan says, what I changed after
reviewing it, the invariants that must not drift, and the five delivery phases.
The original source plan is copied at [`docs/build-plan.md`](build-plan.md).
Per-phase build logs live in `docs/` (start with [`docs/phase-1.md`](phase-1.md), then
[`docs/phase-2.md`](phase-2.md), [`docs/phase-3.md`](phase-3.md),
[`docs/phase-4.md`](phase-4.md), then [`docs/phase-5.md`](phase-5.md)).

**Using it:** [Open the UI](#open-the-ui) · [Practise with `lab`](#practise-with-lab) ·
[Install](#install) · [Troubleshooting](troubleshooting.md) ·
[FAQ](faq.md) · [Capture ethics](capture-ethics.md) ·
[Threat model](threat-model.md) · [Contributing](../CONTRIBUTING.md) ·
[Dependencies](dependencies.md)

- **Project name:** LastGasp · CLI binary `lastgasp` · incident bundle `.gasp`
- **Target:** Linux (x86-64, ARM64, Raspberry Pi), single host, single binary
- **Language:** Go (latest stable), no CGO, no Docker, no database server
- **License:** Apache-2.0
- **Budget:** ~10 h/week, 24 weeks to v1.0

### Status

| Phase | State | Log |
| --- | --- | --- |
| 1. Foundations & `lastgasp doctor` | **Verified** — code, tests, CI, cross-builds, and the five-fault Linux netns lab all green | [`docs/phase-1.md`](phase-1.md) |
| 2. Always-on core | **Implemented, CI-verified** — race tests, real-daemon Linux netns lab, and 60 s live soak green; 7-day Pi/laptop soak on real hardware open | [`docs/phase-2.md`](phase-2.md) |
| 3. Detection & diagnosis | **Implemented, CI-verified** — per-layer state machines, baselines, 23 golden fixtures, replay parity, incident lab; one-week zero-false-incident soak on real hardware open | [`docs/phase-3.md`](phase-3.md) |
| 4. Flight recorder & evidence | **Implemented, CI-verified** — AF_PACKET capture behind a minimised profile, rolling ring with freeze windows, pcapng evidence with SHA-256, `.gasp` bundles with guarded import, redaction leak test, unprivileged replay and offline HTML report; a real Wireshark open, 7-day capture soak and outsider diagnosis remain real-hardware items | [`docs/phase-4.md`](phase-4.md) |
| 5. Product, UI & trust | **Implemented, CI-verified** — embedded web UI (Now, Timeline, Incident) with token + loopback `Host`/`Origin` checks, read-only timeline/replay/bundle/SSE endpoints, rootless `lastgasp lab`, GoReleaser deb/rpm/tar.gz with `AF_PACKET` + `--capture`, fuzz smoke, license audit, AST egress assertion, threat model and docs. The formal tagged v1.0 release and the outside-tester/hardware items remain open — see [`docs/phase-5.md`](phase-5.md) | [`docs/phase-5.md`](phase-5.md) |

---

## Quick start

### Try it without installing anything

```sh
git clone https://github.com/lanpus/lastgasp && cd lastgasp
go run ./cmd/lastgasp lab --list                     # five guided failures to diagnose
go run ./cmd/lastgasp lab dead-resolver --answer 2   # answer before the verdict is revealed
go run ./cmd/lastgasp open examples/demo.gasp        # replay a real bundle, no root
```

### <a id="open-the-ui"></a>Open the UI

A release binary (`v1.0.0` and later, or a `goreleaser` snapshot build) has the web UI
embedded; the JSON-only API and CLI work in every build.

```sh
sudo lastgasp serve --capture --db /var/lib/lastgasp/lastgasp.db
# stderr: lastgasp serve v1.0.0: api http://127.0.0.1:8787, ui http://127.0.0.1:8787/?token=<hex>, db …
#         token stored in /var/lib/lastgasp/lastgasp.db.token (mode 0600)
```

Open the printed `ui` URL in a browser **on that machine** (or through an SSH tunnel to
`127.0.0.1:8787`). The UI has three screens:

- **Now** — the current verdict in one sentence and the six-rung layer ladder
  (link → address → gateway → internet → DNS → app), updating live over SSE.
- **Timeline** — 1 h / 6 h / 24 h / 7 d of per-layer colored bands, incident markers and
  hatched "not watching" gaps. Click an incident to open it.
- **Incident** — verdict, confidence, evidence with refs, ruled-out layers, next step,
  latency charts, the summarized packet list, and **Download bundle** / **Redacted bundle**
  buttons.

The UI and the token-protected routes (`/v1/timeline`, `/v1/stream`,
`/v1/incidents/<id>/replay`, `/v1/incidents/<id>/bundle`, `/`) require the token from
`<db>.token` (or `--ui-token`); the server also rejects any request whose `Host` is not
loopback and any cross-origin `Origin`. Legacy `/v1/status|samples|events|…` endpoints and
`/healthz` stay token-free on loopback for the CLI. Use `--no-ui` to serve JSON only.
Nothing is fetched from the internet: scripts, styles and fonts are embedded and the CSP is
`default-src 'self'`.

Want to hack on the UI? `cd web && npm ci && npm run dev` starts Vite with a proxy from
`/v1` and `/healthz` to `http://127.0.0.1:8787`; `npm run build` rewrites `web/dist`,
which is committed and embedded with `go:embed`.

### <a id="practise-with-lab"></a>Practise with `lab`

```sh
lastgasp lab --list                     # rogue-dhcp, flapping-link, upstream-blackhole, dead-resolver, dns-hijack
lastgasp lab rogue-dhcp                 # interactive: read the story, pick the broken layer, then see the verdict
lastgasp lab dns-hijack --answer 2      # non-interactive; prints the question and choices, then the result
lastgasp lab dead-resolver --answer 1 --json
```

Each scenario is a fixed event stream that is run through the same pure
`diagnose.Evaluate` the daemon uses, so the verdict you see is the real one. No root, no
network: it works over SSH on a laptop or in a classroom. Exit codes: `0` correct (or
`--list`), `1` wrong answer, `3` usage error. The root-required network-namespace lab
(`sudo go test ./lab/...`) remains for contributors and CI.

### <a id="install"></a>Install

Releases ship `linux/amd64` and `linux/arm64`:

- `lastgasp_<version>_linux_<arch>.tar.gz` — static binary, `README.md`, `LICENSE`, `docs/`
  and the `examples/` (try `lastgasp open examples/demo.gasp` straight from the tarball);
- `lastgasp_<version>_linux_<arch>.deb` and `.rpm` — binary in `/usr/bin/lastgasp`, docs
  under `/usr/share/doc/lastgasp/`;
- `checksums.txt` — verify with `sha256sum -c checksums.txt --ignore-missing`.

Then install the hardened systemd service (it needs root; the unit keeps only
`CAP_NET_RAW`, adds `AF_PACKET` for capture, and runs as a dynamic user with a private
state directory):

```sh
sudo lastgasp install --dry-run            # print the exact unit first
sudo lastgasp install                      # recorder without packet capture
sudo lastgasp install --capture            # + rolling packet capture for incident replay
systemctl status lastgasp
```

`lastgasp install` writes `/etc/systemd/system/lastgasp.service` with the database at
`/var/lib/lastgasp/lastgasp.db`, reloads systemd, and enables + starts it. The UI token is
in `/var/lib/lastgasp/lastgasp.db.token`. `lastgasp uninstall` removes the unit and keeps
your data. Building from source is `go build -trimpath -o lastgasp ./cmd/lastgasp` (the
committed `web/dist` is embedded; Go 1.27+, no CGO).

---

## 1. How to read this document

| Section | Use it for |
| --- | --- |
| [Quick start](#quick-start) | Lab, UI, install; where the token lives |
| [Plan review](#2-plan-review) | Why the phases look the way they do; known gaps to close |
| [Invariants](#3-invariants-non-negotiable) | Rules that any change must not violate |
| [Architecture](#4-architecture) | Component boundaries and data flow |
| [Contracts](#5-contracts-lock-these-early) | Event, verdict, bundle, scenario shapes |
| [Phases](#6-the-five-phases) | What gets built, in what order, and the exit gate |
| [Storage, security, testing](#7-defaults) | Defaults that shape design decisions |
| [Risks](#10-risks) | What is most likely to sink this |
| [Glossary](#12-glossary) | Shared vocabulary |

---

## 2. Plan review

### 2.1 What the plan gets right

- **Verdict-first, evidence-second.** Most tools ship graphs and leave interpretation to the user.
  This one ships a sentence plus proof, which is the actual differentiator.
- **`doctor` before the daemon.** A one-shot path check is the cheapest way to validate the
  diagnosis model, and it gives a usable artifact in week 3.
- **Events as the only currency.** "Detector and diagnosis read only events" is what makes
  live mode and replay mode the same code, and makes golden tests possible.
- **Honest limits.** Recording gaps, one viewpoint, "most likely" phrasing, no decryption.
  Stating these up front is what keeps trust when a verdict is wrong.
- **Sane defaults.** Minimal capture profile, no promiscuous mode, no telemetry, 1 GB quota.
- **Boring stack.** Go + SQLite + embedded React is the correct amount of technology for a
  single-binary, single-host tool.

### 2.2 Gaps I found (and where they land in the phases)

| # | Gap | Why it matters | Fix / phase |
| --- | --- | --- | --- |
| 1 | **No verdict schema** | UI, HTML report and replay all need one shape; retrofitting it after three consumers exist is expensive | Define `verdict.json` in P1, freeze at P3 |
| 2 | **Coverage is a table, not a rule** | If the daemon was down, "no incident" is a lie. A gap must produce *unknown*, never *healthy* | Coverage first-class in P2; enforced as a verdict rule in P3 |
| 3 | **Clock handling is one bullet** | Suspend, reboot, NTP steps and monotonic drift break state machines and baseline math silently | Single clock abstraction in P1; suspend tests in P2/P3 |
| 4 | **No baseline cold-start policy** | Baselines per gateway MAC are right, but a fresh network has no baseline — degradation detection would fire immediately | Cold-start + reset rules in P3 |
| 5 | **No multi-interface policy** | "Several interfaces" is in scope but the plan never says which one is probed vs. watched | Default-route interface is active; others passive-only (P2) |
| 6 | **Redaction is under-specified** | Redacting a report is easy; redacting pcapng payloads, DNS names and hostnames is where leaks happen | Leak test in CI + fuzz in P4 |
| 7 | **Replay privilege not enforced** | "`lastgasp open` needs no admin rights" is a promise, so the replay path must not link raw-socket code at all | Split privileged/non-privileged packages; gate test in P4 |
| 8 | **No schema/bundle versioning story** | Upgrades will break old DBs and old `.gasp` files; users keep bundles for months | `schema_version` + migrations from P2; bundle `format` field from P4 |
| 9 | **Rule conflict resolution missing** | Real failures break several layers at once (router down ⇒ gateway + DNS + internet all red) | Precedence spec: report the *lowest* broken layer, list the rest as ruled-out (P3) |
| 10 | **Probe budget not bounded** | "Probe every second when something looks wrong" across 6 layers × N targets can hammer a resolver or a Pi | Per-layer concurrency caps, jitter, exponential backoff, global budget (P2) |
| 11 | **Doctor has no machine contract** | No exit codes or `--json` means it cannot be scripted or used in CI | Exit codes 0/1/2 + `--json` from P1 |
| 12 | **No measurement harness** | CPU/RSS/drop targets are "to measure, not assume" — but nothing measures them | Stats endpoint + soak script in P2, nightly CI from P3 |
| 13 | **Default profile captures DNS in clear** | DNS queries are browsing history. Necessary for diagnosis, but privacy docs and redaction must say so | Documented in P4 privacy notes + redaction covers queries |
| 14 | **Lab needs root** | netns scenarios cannot run unprivileged, which blocks contributors and students | Root-required netns lab + a rootless "scenario replay" path (P5) |

### 2.3 Scope adjustments

- **v1.0 is Linux only** (amd64 + arm64). Raspberry Pi is the soak target, not a third platform
  to support. Windows/macOS stay "later" — Npcap redistribution alone is a project.
- **Web UI is last, on purpose.** Verdicts must be trustworthy before they get a pretty face;
  otherwise polish hides wrong answers.
- **Bundles + replay ship before the UI.** A technician reading a `.gasp` file proves the
  evidence model faster than any dashboard.
- **Cut list if the schedule slips:** disk ring, `--full` capture profile, non-core lab
  scenarios, UI polish, IPv6-specific rules. Never cut: coverage honesty, redaction leak test,
  golden replay tests.

---

## 3. Invariants (non-negotiable)

1. **Never lie.** Unknown is a valid answer. A recording gap yields `unknown`, not `healthy`.
2. **One viewpoint, stated plainly.** "Most likely" wherever the machine cannot prove the cause.
3. **Capture never blocks on disk.** Overflow drops packets and increments a visible counter.
4. **One `Event` type, one bus.** Every component emits events; the detector and diagnosis read
   nothing else. Live and replay run the same code.
5. **No AI in the core.** Ordered, testable rules that walk up the layers and stop at the
   lowest broken one.
6. **Never trust one signal.** A failed ping with a working TCP handshake is not an outage.
7. **Bounded everything.** Every goroutine has a `context`, every channel has a cap, every
   buffer has a size, every query has a timeout.
8. **Root only where required.** `CAP_NET_RAW` for capture/probes; `CAP_NET_ADMIN` only if a
   feature truly needs it; the replay path takes no privileges at all.
9. **No promiscuous mode by default. No telemetry. Nothing leaves the machine** unless the
   user exports it.
10. **Treat packets and bundles as hostile input.** Fuzz every parser; validate every zip entry.
11. **The UI is local-only.** Bind `127.0.0.1`, require a token, check `Host` against
    DNS rebinding.
12. **A verdict must be reproducible** from its events alone — that is the replay parity test.

---

## 4. Architecture

```
 Probes (ARP, ICMP, DNS, TCP, HTTP) ─┐
 Netlink + Wi-Fi + sleep events ─────┼─> Event bus ─> SQLite (history)
 Passive capture ─> Decoders ────────┘       │
         │                                    v
         v                             Incident detector
    Ring buffer ──── freeze window ─────> Evidence collector
                                              │
                                              v
                                   Diagnosis rules ─> Bundle + report
                                              │
                                   Local API ─> CLI and web UI
```

Component rules:

- Every source implements `Run(ctx, out chan<- Event) error` and owns its own timers.
- The bus fans out to consumers with bounded buffers; slow consumers drop and count.
- The capture path is isolated: decoders hand off parsed summaries, never raw slices into the ring.
- The detector is a pure state machine over events, driven by the clock abstraction.
- The diagnoser is a pure function `[]Event -> Verdict` — no I/O, no time.Now().

```go
type Event struct {
    At    time.Time
    Iface string
    Layer Layer // Link, Address, Gateway, Internet, DNS, App
    Kind  string // "probe.fail", "dhcp.nak", "route.removed"
    Data  map[string]any
}

type Source interface {
    Run(ctx context.Context, out chan<- Event) error
}
```

---

## 5. Contracts (lock these early)

These four shapes are referenced by everything downstream. Changing them after P4 is a rewrite.

### 5.1 Verdict

```json
{
  "incident_id": "2026-12-16T03:12:07Z-7f3a",
  "started_at": "2026-12-16T03:12:07Z",
  "ended_at": "2026-12-16T03:13:41Z",
  "duration_s": 94,
  "broken_layer": "internet",
  "confidence": "high",
  "verdict": "Everything beyond the router stopped answering. The problem was most likely upstream (ISP or modem WAN side).",
  "evidence": [{ "at": "...", "layer": "internet", "kind": "probe.fail", "ref": "samples:8812" }],
  "ruled_out": ["link", "address", "gateway", "dns"],
  "next_step": "Check the router's WAN light or log at 03:12.",
  "coverage_gap": false
}
```

### 5.2 Bundle (`.gasp`, a zip)

```
manifest.json    format version, host, file hashes, redaction flag
incident.json    verdict and evidence
events.jsonl     full timeline (replayable)
capture.pcapng   opens in Wireshark
report.html      offline, self-contained, verdict first
```

### 5.3 Scenario fixture (golden tests)

`{ id, faults[], clock[], events[], expect: { broken_layer, confidence, ruled_out[] } }` —
shared by unit tests, replay tests and the lab, so every real-world wrong verdict becomes one
more fixture.

### 5.4 CLI exit codes

`0` healthy · `1` degraded or unknown · `2` broken · `3` usage/privilege error.
Every command that matters gets `--json`.

---

## 6. The five phases

24 weeks, ~10 h/week. Each phase ends with something a stranger can run.

| Phase | Weeks | Release | Usable artifact | Exit gate (one line) |
| --- | --- | --- | --- | --- |
| **1. Foundations & `doctor`** | 1–4 | v0.1 | `lastgasp doctor` names the broken layer | Correct layer in 5/5 lab faults |
| **2. Always-on core** | 5–9 | v0.2 | Service that records for a week | 7-day soak, no restart, no leak |
| **3. Detection & diagnosis** | 10–13 | v0.3 | Trustworthy incidents and verdicts | Zero false incidents in a live week |
| **4. Flight recorder & evidence** | 14–18 | v0.4–v0.5 | `.gasp` bundle + replay + report | A stranger diagnoses from the file alone |
| **5. Product, UI & trust** | 19–24 | v0.6–v1.0 | Installable, documented, testable v1.0 | 10 outside testers succeed unaided |

---

### Phase 1 — Foundations & `lastgasp doctor` (weeks 1–4, v0.1)

**Goal:** prove the diagnosis model on one machine, once, with no daemon.

**Build**
- Repo, Apache-2.0, Go module, CI (build + test + lint, linux/amd64 + linux/arm64),
  GoReleaser skeleton, cobra CLI skeleton.
- `internal/event`: `Event`, `Layer`, bus with bounded channels, **clock abstraction**
  (wall + monotonic, injectable for tests).
- `internal/watch` (read-only): interfaces, addresses, default route, gateway MAC via neighbor table.
- `internal/probe`: ICMP echo (gateway + public target), TCP 443 connect, DNS (configured
  resolver vs. one public), gateway neighbour resolution (kernel neighbour entry read after the
  gateway ping; an active ARP request moves to P2 with the capture sockets). Each probe returns
  a sample plus a classified error (timeout, refused, unreachable, nxdomain…).
- `internal/diagnose`: rule skeleton + the first four rules — link down, gateway unreachable at
  ARP, gateway fine + all external fail (upstream), IP fine + resolver fail (your DNS).
- `lastgasp doctor`: layer ladder (Link → Address → Gateway → Internet → DNS → App), one-sentence
  verdict, `--json`, exit codes 0/1/2.
- Scenario fixture format v1 + fake clock, so faults are testable without netns.
- Privileged code isolated behind one package boundary (`internal/priv`), everything else pure.

**Exit gate:** in the namespace lab, `doctor` names the broken layer correctly in five faults
(cable down, no DHCP lease, dead gateway ARP, upstream blackhole, dead resolver), finishes in
under 5 s, and `--json` validates against the verdict schema. **Met** — `lab/` runs on
`ubuntu-latest` in CI; all six cases pass in ~1 s each (see `docs/phase-1.md`).

**Guardrails:** no daemon, no SQLite, no capture, no UI. If a feature needs a database, it waits.

---

### Phase 2 — Always-on core (weeks 5–9, v0.2)

**Goal:** the process can run for a week and remember what happened.

**Build**
- `lastgasp install` / `uninstall` (hardened systemd unit), `lastgasp status`, `lastgasp serve` (localhost API
  skeleton, JSON only).
- Probe scheduler: per-layer intervals (2 s gateway, 5 s internet, 10 s DNS, 30 s app), jitter,
  per-layer concurrency caps, exponential backoff on failure, global probe budget, adaptive fast
  mode hook for P3.
- Interface policy: default-route interface is active; other interfaces are watched passively.
- `internal/watch`: netlink change events (link, address, route, neighbor), Wi-Fi signal and AP
  changes, suspend/resume detection.
- SQLite (modernc, WAL): `schema_version` + migrations, batched writes once per second,
  tables `samples`, `rollups`, `events`, `networks`, `coverage`.
- **Coverage as first-class data**: start/stop/gap rows, so "we were not watching" is provable.
- Internal stats: CPU, RSS, goroutines, bus drops, capture drops (later), DB lag; soak script.

**Exit gate:** 7-day soak on a Pi and a laptop — no restart, stable RSS, idle CPU < 1 %,
RSS < 50 MB excluding the ring, no write stall over 1 s, and every hour accounted for in
`coverage`. A suspend/resume cycle creates a gap, not an outage.

**Status:** implemented and verified in Linux CI (race tests, real `lastgasp serve` in the
network-namespace lab, and a 60 s live soak) — see [`docs/phase-2.md`](phase-2.md). The
formal 7-day Pi + laptop soak and `install` on a real systemd host remain open hardware items.

**Guardrails:** no incidents, no verdicts, no capture, no UI. `status` is a JSON snapshot.

---

### Phase 3 — Detection & diagnosis (weeks 10–13, v0.3)

**Goal:** turn samples into incidents and verdicts that hold up under scrutiny.

**Build**
- Per-layer state machine `Healthy → Suspect → Incident → Recovering → Healthy`; 3-of-5
  incident threshold, fast probing while Suspect, 30 s stability before Healthy, 2-minute flap
  merge into one incident with several drops.
- Baselines per gateway MAC (latency p50/p95, loss), cold-start policy (no degradation verdict
  until enough samples), reset on network identity change.
- Degradation detection separate from hard outage, always relative to that network's baseline.
- Clock and lifecycle handling: suspend, reboot, NTP step → close open incidents as `unknown`,
  never as recovered.
- Full rule table (the nine observations), **precedence spec** for multi-layer failures
  (report lowest broken layer, list the rest as ruled out), confidence levels, evidence refs,
  next step, "most likely" wording rules.
- `lastgasp incidents`, `lastgasp show <id>` (text + `--json`), incident lifecycle persisted.
- Golden replay suite: one fixture per fault, plus every real wrong verdict becomes a fixture.
- **Replay parity test:** verdict computed from stored events must equal the live verdict.

**Exit gate:** one live week with zero false incidents; every injected lab fault yields the
correct layer, confidence and ruled-out list; a stopped daemon window yields `unknown`;
replay parity holds for all fixtures.

**Status:** implemented and verified in Linux CI — the detector is a pure state machine per
layer, the daemon subscribes to it before any producer starts, incidents are persisted with
their verdict, `lastgasp incidents` / `lastgasp show <id>` read them (live API or read-only
database), 23 golden fixtures pass, and the live verdict equals the verdict recomputed from the
stored events. The real Linux lab opens a link incident when the cable is pulled and closes it
as `unknown` after a killed daemon; the 60-second live soak recorded **zero** incidents.
The formal one-week live soak with zero false incidents on a Pi and a laptop remains open
hardware items — see [`docs/phase-3.md`](phase-3.md).

**Guardrails:** no capture, no bundles, no web UI. If the verdict cannot be recomputed from
events, it is not done.

---

### Phase 4 — Flight recorder & evidence (weeks 14–18, v0.4 + v0.5)

**Goal:** the packets that prove it, and a file anyone can replay.

**Build**
- Capture: raw socket (mdlayher/packet) + BPF, default profile — ARP/DHCP/DNS/ICMP/ICMPv6 full
  packet, TCP SYN/FIN/RST headers only, everything else dropped. `--full` profile behind a
  warning. No promiscuous mode by default.
- Ring buffer: 64 MB or 10 minutes (whichever first), segment accounting, per-incident
  **freeze window** from 2 minutes before the first failure to 2 minutes after recovery,
  long-incident capping (keep head and tail, record what was cut), drop counters surfaced in
  `status`.
- pcapng writer (pcapgo `NgWriter`), evidence files + SHA-256, optional disk ring for
  crash/power-cut survival.
- Bundle: `.gasp` zip with `format` version, manifest hashes, `events.jsonl`, `capture.pcapng`,
  `report.html`. Import validates zip paths, sizes and hashes (zip-slip and zip-bomb guards).
- Redaction: MACs, internal IPs, hostnames, SSID, DNS query names — applied to the report **and**
  the pcapng. CI leak test greps the redacted bundle for known secrets.
- `lastgasp export <id> [--redact]`, `lastgasp open case.gasp` — replay with a time scrubber, per-layer
  colors, matching packets beside the timeline. Replay path is unprivileged by construction.
- Offline, self-contained HTML report, verdict first, evidence one click away.

**Exit gate:** Wireshark opens the pcapng and shows pre-incident traffic; a redacted bundle
passes the leak test; `lastgasp open` runs as an unprivileged user; an outsider diagnoses a real
incident from the bundle alone.

**Status:** implemented and verified in Linux CI — see [`docs/phase-4.md`](phase-4.md).
The capture socket (`internal/priv`), profile, ring, freeze window, pcapng writer, redactor and
bundle are built; `lastgasp serve --capture …` freezes each closed incident into a pcapng with
its SHA-256 recorded; `lastgasp export <id> [--redact]` writes a `.gasp` bundle and
`lastgasp open <file>` replays it unprivileged (`--at`, `--window`, `--json`, `--html`). The
Linux netns lab captures real frames on `lgc0`, freezes a link incident's window, verifies the
pcapng opens and has packets from before the incident, replays the export and checks that the
redacted bundle contains none of the lab's addresses or names. Opening the file in Wireshark on
a desktop, the 7-day capture soak and an outsider reading a real incident remain open items.

**Guardrails:** no web server UI, no lab mode. Capture stays on the minimal profile.

---

### Phase 5 — Product, UI & trust (weeks 19–24, v0.6 + v1.0)

**Goal:** a stranger can install it, use it, and believe it.

**Build**
- Web UI (React, Vite, TypeScript, uPlot, `go:embed`): **Now** (layer ladder + one sentence),
  **Timeline** (colored bands per layer, incidents marked, gaps hatched), **Incident**
  (verdict, evidence, latency charts, packet list, export). Live via SSE. Token + `127.0.0.1` +
  `Host` checks. Vite dev proxy for development, embedded build for release.
- Lab mode: netns scenarios — rogue DHCP, dead resolver, flapping link, upstream blackhole,
  DNS hijack — with questions before the answer; a rootless scenario-replay path for students.
- Packaging: GoReleaser, deb/rpm/tar.gz, checksums, systemd hardening
  (`ProtectSystem=strict`, `NoNewPrivileges=yes`, `CAP_NET_RAW` only), tested upgrade and DB
  migration path.
- Security pass: fuzz pcapng/bundle/DHCP/DNS decoders, dependency and license audit, threat
  model doc, an assertion test that no network egress exists without user action.
- Docs: README with a 30-second demo GIF, sample `.gasp`, contribution guide, capture-ethics
  statement, troubleshooting, FAQ.
- 10 outside testers; every wrong verdict becomes a golden fixture.

**Exit gate:** ten outside testers install and read a verdict unaided; a non-technical person
explains the verdict back correctly; CI green on amd64 and arm64 (unit, fuzz smoke, replay,
nightly soak); install takes under a minute.

**Guardrails:** no Windows/macOS, no central server, no SNMP/router APIs. Freeze features two
weeks before v1.0 and spend the time on wrong-verdict fixtures.

**Status:** implemented and verified in Linux CI — see [`docs/phase-5.md`](phase-5.md).
The embedded web UI is served by `lastgasp serve` at `http://127.0.0.1:<port>/?token=<token>`
with Now / Timeline / Incident screens and live SSE updates; the API adds read-only
`/v1/timeline`, `/v1/incidents/<id>/replay`, `/v1/incidents/<id>/bundle` and `/v1/stream`
with loopback `Host`, `Origin` and token checks; `lastgasp lab` replays five scenarios
without root; GoReleaser builds tarballs, deb, rpm and checksums, and the systemd unit keeps
`CAP_NET_RAW` only while allowing `AF_PACKET` (and `--capture`); native fuzz targets,
the license audit (`docs/dependencies.md`), the AST egress assertion
(`internal/audit`) and [`docs/threat-model.md`](threat-model.md) cover the security
pass. The ten outside testers, the non-technical read-back, the real tagged release publish
and the hardware items in `docs/phase-5.md` remain open.

---

## 7. Defaults

**Probe intervals** — Link 5 s (and on change), Address on change, Gateway 2 s, Internet 5 s
(two or three independent targets, ICMP + TCP 443), DNS 10 s (configured vs. public, UDP + TCP),
App 30 s (user URLs: connect, TLS, first byte). Faster with jitter while suspect; every target
user-editable.

**Capture profile** — ARP, DHCP, DNS, ICMP, ICMPv6 full; TCP SYN/FIN/RST headers; rest dropped.
64 MB / 10 min ring. Freeze −2 min … +2 min. Disk ring opt-in.

**Retention** — raw samples 48 h, rollups 90 days, incidents 90 days, hard quota 1 GB,
writes batched once per second.

**Performance targets** — idle CPU < 1 %, RSS < 50 MB excluding ring, capture drops reported
and near zero under normal load.

---

## 8. Security & privacy baseline

- Dedicated user, `CAP_NET_RAW` only; `CAP_NET_ADMIN` only if unavoidable.
- No promiscuous mode by default; minimal capture profile; no decryption, ever.
- UI on `127.0.0.1`, token auth, `Host` header checks.
- No telemetry, no phone-home; export is the only egress.
- Packets and imported bundles are hostile input: fuzz decoders, validate zip entries.
- Hardened systemd unit; least privilege in the service definition.
- README states plainly: capture only on machines and networks you are allowed to monitor.
- Redaction covers the capture too — MACs, internal IPs, hostnames, SSID, DNS names.

---

## 9. Testing strategy

| Layer | How |
| --- | --- |
| Unit | Rules, state machines, decoders, redaction, clock edge cases |
| Fuzz | pcapng reader, bundle reader, DHCP/DNS decode, redaction |
| Lab | netns client/router/DHCP/DNS + `tc netem` loss and delay; kill services to inject faults |
| Golden replay | One fixture per fault; CI asserts the verdict never regresses |
| Replay parity | Verdict from stored events must equal the live verdict |
| Soak | 7 days on a Pi: RSS, goroutines, disk, drop counters, DB lag |
| Leak | Redacted bundle grepped for known secrets before it can be exported in CI |

---

## 10. Risks

| Risk | Mitigation |
| --- | --- |
| Confident but wrong verdicts | Confidence levels, visible evidence, ruled-out list, replay tests, outside testers |
| Scope too large | `doctor` first, UI last, explicit cut list, Linux-only v1.0 |
| Capture privacy concerns | Minimal default profile, redaction in report *and* capture, clear docs |
| Silent data loss (drops, gaps) | Counters surfaced, coverage table, `unknown` verdicts |
| Windows port is harder | Deferred; Npcap redistribution license checked before any work |
| Missed short outages | Kernel events + passive capture, not polling alone |
| Library abandonment | License/maintenance check before P1 commit; thin wrappers so swaps stay local |
| Solo-builder burnout | Every phase ships something usable; 10 h/week is the budget, not the target |

---

## 11. Repository layout (mapped to phases)

```
cmd/lastgasp/            CLI entry point                      P1
internal/event/     types, bus, clock                    P1
internal/watch/     netlink, wifi, sleep                 P1 (read) → P2 (events)
internal/probe/     ARP, ICMP, DNS, TCP, HTTP            P1
internal/priv/      the only package allowed to need root P1
internal/diagnose/  rules, precedence, confidence         P1 (4 rules) → P3 (full)
internal/store/     SQLite, migrations, retention         P2
internal/detect/    state machines, baselines             P3
internal/capture/   sockets, filters, ring, pcapng        P4
internal/bundle/    export, import, redaction, report     P4
internal/academy/   rootless lab scenarios                P5
internal/audit/     license audit + AST egress assertion  P5
internal/api/       HTTP, SSE, token/Host/Origin checks   P2 (json) → P5 (UI)
web/                React app + committed dist            P5
tools/demogif/      renders docs/demo.gif from the CLI    P5
examples/           demo.gasp + README                    P5
lab/                netns fault scenarios                 P1 (5 faults) → P5 (mode)
docs/               build plan, phase logs, threat model, ethics, FAQ, troubleshooting  P1 → P5
```

---

## 12. Glossary

- **Layer** — one rung of the ladder: Link, Address, Gateway, Internet, DNS, App.
- **Sample** — one probe result (timestamp, target, latency, outcome).
- **Event** — anything notable: probe result, netlink change, DHCP message, state transition.
- **Suspect** — first failure; probing speeds up, nothing is announced yet.
- **Incident** — sustained failure (3 of last 5) promoted from Suspect.
- **Recovering** — successes returned, waiting for 30 stable seconds.
- **Degradation** — latency or loss far above this network's own rolling baseline.
- **Freeze window** — the capture slice attached to an incident (2 min before, 2 min after).
- **Coverage gap** — a period when recording was not running; forces `unknown`, never `healthy`.
- **Verdict** — broken layer + confidence + evidence + ruled out + next step.
- **Bundle** — one `.gasp` file: manifest, incident, events, pcapng, HTML report.
- **Baseline** — rolling latency/loss reference per gateway MAC, so home and campus never mix.

---

## 13. Start here (first week)

1. Create the repo, CI and GoReleaser skeleton.
2. Read the default gateway and interface state with netlink.
3. Ping the gateway, ping a public IP, query DNS — emit events, not prints.
4. Print the layer ladder with a one-line verdict.
5. Record the first five lab faults as scenario fixtures before writing more rules.
