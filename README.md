<p align="center">
  <img src="docs/banner.svg" alt="LastGasp — network flight recorder" width="100%">
</p>

# LastGasp

**Even silence leaves evidence.**

[![CI](https://github.com/THRABDOU/lastgasp/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/THRABDOU/lastgasp/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-8B00FF.svg)](LICENSE)

LastGasp is a local network flight recorder for Linux. It continuously observes six layers of connectivity, identifies likely causes of outages, and preserves the evidence needed to investigate them later. An optional rolling packet capture retains traffic around incidents, while a self-contained `.gasp` bundle makes an incident portable and replayable offline.

[Quick start](#quick-start) · [Dashboard](#dashboard) · [Installation](#installation) · [Architecture](#architecture) · [Privacy](#privacy) · [Project status](#project-status)

## Why LastGasp?

An intermittent outage can disappear before anyone has time to investigate. LastGasp records the lead-up to the failure, the affected layers and the recovery, then produces a verdict grounded in the observations available from that machine.

> Everything beyond the router stopped answering. The problem was most likely upstream (ISP or modem WAN side).

In the included [sample incident](examples/demo.gasp), the gateway continued responding while two external TCP targets failed. LastGasp ruled out the link, address and gateway and identified the likely next step: inspect the router's WAN light or log around 03:12 UTC.

## Dashboard

![The LastGasp ABYSSAL dashboard with the live MEDUSA visualization, network layers and recorder status](docs/interface.png)

**ABYSSAL** is the embedded investigation interface. Its signature visualization, **MEDUSA**, maps six filaments to the six monitored network layers. Each filament reflects its recorded layer state. Dashed strands represent unknown states, and the drifting particles provide ambient motion.

| View | What it shows |
| --- | --- |
| **Now** | Live recorder status, current diagnosis, layer evidence, next steps and recent incidents. |
| **Timeline** | Six aligned tracks across one hour to seven days, incident markers and hatched recording gaps. |
| **Incident** | Time-based replay, latency charts, packet summaries and full or redacted bundle exports. |

The web UI comes embedded in the executable, including its fonts, scripts and assets. It supports keyboard navigation, reduced motion and a responsive layout.

[See MEDUSA in motion](docs/medusa.gif), using the recorded layer states from the sample incident.

## Features

- **Continuous monitoring** of link, address, gateway, Internet, DNS and application connectivity, with bounded probe budgets and configurable targets.
- **Explainable incident diagnosis** using deterministic rules, confidence levels, evidence references and practical next steps.
- **Persistent history** in SQLite with explicit coverage gaps for stopped, disconnected or suspended recording.
- **Optional packet capture** with a bounded memory ring and incident-specific pcapng evidence.
- **Portable evidence** in versioned, integrity-checked `.gasp` archives, including a printable offline HTML report.
- **Rootless training and replay** using sample scenarios and the same diagnosis engine as the recorder.

## Quick start

### Replay a recorded outage

Install Go 1.27.5 or newer and make the module dependencies available. From a local checkout, try the bundled demonstration without root privileges or live network probes.

```sh
git clone https://github.com/THRABDOU/lastgasp.git
cd lastgasp
go run ./cmd/lastgasp open examples/demo.gasp
go run ./cmd/lastgasp open examples/demo.gasp --at 2026-12-01T03:12:05Z
```

![Terminal replay of the sample .gasp bundle, including the verdict, packet evidence and six network layers](docs/demo.gif)

Explore the available commands for working with recordings and learning to diagnose failures.

```sh
# Inspect packets around a recorded moment
go run ./cmd/lastgasp open examples/demo.gasp --at 5s --window 2s --packets

# Extract a standalone HTML report
go run ./cmd/lastgasp open examples/demo.gasp --html report.html

# Practice with a deterministic diagnostic scenario
go run ./cmd/lastgasp lab --list
go run ./cmd/lastgasp lab dead-resolver
```

The demonstration bundle is generated from deterministic fixture data. See the [examples documentation](examples/README.md).

## Installation

LastGasp targets Linux on AMD64 and ARM64. The recorder uses Linux networking facilities, and the service installer requires systemd. Build from source to use the current development version.

### Build the executable

```sh
CGO_ENABLED=0 go build -trimpath -o lastgasp ./cmd/lastgasp
./lastgasp doctor --no-icmp
```

The resulting binary includes the dashboard. Node.js is only needed when developing or rebuilding the frontend.

### Run the recorder

```sh
./lastgasp serve --db ./lastgasp.db --no-icmp
```

Open the URL printed by the interactive terminal at startup. The default address is `http://127.0.0.1:8787/`, and the access token is stored in `lastgasp.db.token`. Keep the token private.

### Install as a system service

```sh
sudo install -m 0755 lastgasp /usr/local/bin/lastgasp
sudo /usr/local/bin/lastgasp install --dry-run
sudo /usr/local/bin/lastgasp install
```

For optional packet collection, use `sudo /usr/local/bin/lastgasp install --capture` when installing the service on a machine and network you are authorized to monitor. The hardened service grants `CAP_NET_RAW` for raw sockets.

The service stores its database and UI token under `/var/lib/lastgasp/`. Use the contents of `lastgasp.db.token` as the `token` query parameter in the local dashboard URL.

## Incident workflow

1. Start the recorder and allow it to collect observations during normal operation.
2. When connectivity fails, review the verdict, confidence and affected layers in the dashboard.
3. Inspect the timeline and scrub the incident replay to correlate probes with any available capture.
4. Export a redacted evidence bundle for further investigation or sharing.

For a recorder started with `--db ./lastgasp.db`:

```sh
./lastgasp incidents --db ./lastgasp.db
./lastgasp show <incident-id> --db ./lastgasp.db
./lastgasp export <incident-id> --db ./lastgasp.db --redact --out case.gasp
./lastgasp open case.gasp
```

For the system service, use the installed `lastgasp` command and `/var/lib/lastgasp/lastgasp.db` as the database path.

Review redacted bundles before sharing. They preserve timing, sizes and traffic patterns that may still be sensitive.

## Architecture

```mermaid
flowchart TD
    A[Linux watchers and scheduled probes] --> B[Bounded event bus]
    B --> C[SQLite WAL]
    B --> D[Incident detection and diagnosis]
    E[Optional packet capture] --> F[Rolling memory ring]
    D --> G[Incident record]
    F --> G
    C --> H[Local API]
    G --> H
    H --> I[ABYSSAL dashboard]
    G --> J[.gasp bundle]
    J --> K[Offline CLI replay and HTML report]
```

| Component | Implementation |
| --- | --- |
| Recorder | Go, Linux netlink and scheduled network probes |
| Diagnosis | Rule-based, event-driven evaluation across six connectivity layers |
| Storage | SQLite in WAL mode with migrations, retention and coverage tracking |
| Capture | Optional AF_PACKET capture and a bounded memory ring |
| Interface | React, TypeScript, Vite, uPlot and a procedural Canvas 2D renderer |
| Evidence | Versioned `.gasp` bundle with event records, hashes, report and optional pcapng |

The diagnosis engine consumes recorded observations, so replay uses the same evidence as the original verdict. The default capture ring is bounded to 64 MiB or ten minutes, whichever comes first.

For details, consult the [engineering history](docs/engineering.md), [build plan](docs/build-plan.md) and [phase 5 implementation log](docs/phase-5.md).

## Privacy

LastGasp keeps its history and evidence on the machine. It requires no cloud account and sends no telemetry. Active probes contact configured diagnostic targets at a bounded cadence. The web API binds to loopback and the protected UI and investigation endpoints require a local access token.

Packet capture is optional. Redacted exports pseudonymize addresses, MACs, hostnames and DNS names. A recording gap produces unknown network state, and every verdict is limited to the observations made by one recorder. Bundle hashes establish file integrity.

[Threat model](docs/threat-model.md) · [Capture ethics](docs/capture-ethics.md) · [Frequently asked questions](docs/faq.md)

## Development

From the repository root, run the Go tests and static checks.

```sh
go test ./...
go vet ./...
```

To rebuild the embedded frontend, use Node.js 22 or newer.

```sh
cd web
npm ci
npm test
npm run build
```

Commit the updated `web/dist` assets with frontend changes. The CI workflow checks their consistency and runs Go tests, Linux cross-builds, network namespace labs, a short live soak, packaging and fuzz smoke tests.

## Project status

The recorder, diagnosis engine, evidence bundles and ABYSSAL UI are implemented. The [redesign CI run](https://github.com/THRABDOU/lastgasp/actions/runs/50484926984) passed, including the Linux verification jobs.

The seven-day Pi and laptop soaks, desktop Wireshark validation, outside-tester evaluation and formal tagged release remain open. See the [verification log](docs/ui-redesign-log.md) for the current design and test coverage.

## Documentation

| Resource | Purpose |
| --- | --- |
| [Examples](examples/README.md) | Sample bundle, offline replay and export commands |
| [Troubleshooting](docs/troubleshooting.md) | Installation, access tokens and recorder troubleshooting |
| [FAQ](docs/faq.md) | Support, data limits and common questions |
| [Engineering history](docs/engineering.md) | Original design decisions and engineering context |
| [Threat model](docs/threat-model.md) | Security boundaries and local API |
| [Capture ethics](docs/capture-ethics.md) | Safe use and responsible evidence sharing |
| [Dependencies](docs/dependencies.md) | Third-party Go dependencies and license audit |
| [Contributing](CONTRIBUTING.md) | Development and fixture contributions |

## License

LastGasp is licensed under the [Apache License, Version 2.0](LICENSE). Embedded fonts are distributed under the SIL Open Font License 1.1. See the [Space Grotesk](docs/space-grotesk-LICENSE.txt) and [JetBrains Mono](docs/jetbrains-mono-LICENSE.txt) licenses.
