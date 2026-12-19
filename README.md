![LastGasp network flight recorder](docs/banner.svg)

# LastGasp

**Even silence leaves evidence.**

LastGasp watches the network path from one Linux machine. When connectivity drops, it records the incident, explains the likely cause and preserves the observations behind that conclusion.

> Everything beyond the router stopped answering. The problem was most likely upstream (ISP or modem WAN side).

In the [sample incident](examples/demo.gasp), the gateway kept answering while two external TCP targets failed. The recorder ruled out the link, address and gateway. The next step is to check the router’s WAN light or its log around 03:12 UTC.

## Replay the incident

From a checkout with Go 1.27.5 and the module dependencies available, run these commands without root. Replay and training work offline.

```sh
go run ./cmd/lastgasp open examples/demo.gasp --at 2026-12-01T03:12:05Z
go run ./cmd/lastgasp lab --list
go run ./cmd/lastgasp lab dead-resolver
```

![CLI replay of the sample outage with six layers, 13 events and eight packets](docs/demo.gif)

Use `--at` and `--window` to inspect the packets around a moment. The HTML report inside each bundle also opens offline.

## Record on Linux

Build the single executable on amd64 or arm64. The checkout includes the embedded web application.

```sh
CGO_ENABLED=0 go build -trimpath -o lastgasp ./cmd/lastgasp
./lastgasp doctor
sudo install -m 0755 lastgasp /usr/local/bin/lastgasp
sudo /usr/local/bin/lastgasp install --dry-run
sudo /usr/local/bin/lastgasp install
```

The systemd service stores its token in `/var/lib/lastgasp/lastgasp.db.token`. Open `http://127.0.0.1:8787/?token=<token>` on the recorder, substituting that private value. An interactive `lastgasp serve` prints the local access URL. Keep it private.

Use `sudo /usr/local/bin/lastgasp install --capture` to enable packet collection on a machine and network you are authorized to monitor. The service uses `CAP_NET_RAW` for raw sockets. [Capture ethics](docs/capture-ethics.md) · [Troubleshooting](docs/troubleshooting.md)

## Investigate with ABYSSAL

![MEDUSA animated with the sample’s recorded layer states at 03:12:05 UTC](docs/medusa.gif)

The sample at 03:12:05 UTC shows three responding layers, failed Internet and DNS probes, and an unobserved App layer. This animation holds those observations fixed while the bell and strands move.

- **Now** shows the current incident, evidence and next step. MEDUSA’s bell reflects recorder availability. Its six filaments follow Link, Address, Gateway, Internet, DNS and App in order. Dashed filaments mark unknown state. The drifting symbols are ambient.
- **Timeline** aligns six tracks over one hour to seven days. Move the time selector with the arrow keys. Hatching marks recording gaps.
- **Incident** lets you scrub the preserved evidence, inspect packet summaries and download a full or redacted bundle. Check the redacted copy before sharing.

## Architecture and privacy

Linux watchers and scheduled probes publish events to bounded queues. Deterministic Go rules evaluate those events. SQLite in WAL mode stores history. Optional capture keeps a rolling 64 MB or ten minutes, whichever comes first. A versioned `.gasp` archive packages the incident, events, report and available pcapng evidence.

The React, TypeScript and uPlot interface runs on loopback with embedded fonts and assets. Active diagnostic probes contact configured targets. LastGasp sends no telemetry. A recording gap leaves the network state unknown. A single machine can only establish what it observed. Bundle hashes check integrity and cannot establish who created a file.

[Threat model](docs/threat-model.md) · [Engineering history](docs/engineering.md) · [Design and verification](docs/ui-redesign-log.md) · [CI workflow](.github/workflows/ci.yml)

## Project status

The seven-day Pi and laptop soaks, desktop Wireshark validation, outside testing and formal tagged release remain open. [Phase 5](docs/phase-5.md) · [Contributing](CONTRIBUTING.md) · [Apache 2.0](LICENSE)
