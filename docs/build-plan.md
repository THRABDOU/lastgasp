# Network Flight Recorder — Build Plan

Lanpus · December 16, 2026

## The product in one sentence

A single small program that runs all the time and, when the network breaks, tells you **what broke, where, and when**, with the packets to prove it.

The promise to the user: *“Your internet dropped at 03:12 for 94 seconds. The Wi-Fi link and router stayed up. Everything beyond the router stopped answering. The problem was most likely upstream (ISP or modem WAN side).”*

That verdict is the product. Graphs and captures are the evidence behind it.

## What makes people adopt it

Perfection here means trust: it never lies, never slows the machine, and says “I don’t know” when it doesn’t.

1. **Install in under a minute.** One binary, no database server, no Docker required.
2. **Useful in the first 30 seconds.** `nfr doctor` checks the whole network path right away, before any incident happens.
3. **Plain-language verdicts** with the raw evidence one click away.
4. **Portable incident bundles.** A user sends one file and the technician replays it on their own laptop.
5. **A learning mode** that lets students break a virtual network and watch the diagnosis.

Existing tools each cover a slice: dumpcap can keep a ring of captures, Smokeping graphs latency, Uptime Kuma watches services. Your angle is correlation, verdict and evidence in one tool.

## Scope and honest limits

| In v1.0 | Later | Never |
| --- | --- | --- |
| Linux (x86-64, ARM64, Raspberry Pi) | Windows, macOS | Decrypting traffic |
| One host, several interfaces | Multiple probes and a central server | Intrusion detection |
| Probes, passive capture, incidents, reports, replay | SNMP, router APIs, alerts | Capturing other people’s traffic by default |

The tool sees the network **from where it runs**. On a switched network it cannot see other devices’ unicast traffic, and a laptop that was asleep at 03:00 recorded nothing. For “someone complained” cases, run it on the affected machine, or on a small wired Raspberry Pi as a second viewpoint. The timeline must show recording gaps clearly.

## Stack

Go is the right choice: static binaries, cheap concurrency, easy cross-compiling and good networking libraries.

| Need | Choice | Why |
| --- | --- | --- |
| Language | Go, latest stable | One binary, fast, readable |
| Capture | `mdlayher/packet` plus BPF filters first; TPACKET\_V3 later if drops appear | Start simple and pure Go |
| Packet parsing | `gopacket/gopacket`, `pcapgo` for pcapng | Mature decoding, Wireshark-compatible output |
| Kernel events | `vishvananda/netlink` | Instant link, address, route and neighbor changes |
| Wi-Fi | `mdlayher/wifi` (nl80211) | Signal, access point changes |
| DNS probes | `miekg/dns` | Full control of resolver, type and timing |
| ICMP | `golang.org/x/net/icmp` | Standard |
| DHCP | `insomniacslk/dhcp` | Parse observed leases and messages |
| Storage | SQLite via `modernc.org/sqlite`, WAL mode | No CGO, one file |
| CLI | `cobra` | Familiar commands |
| API | `net/http` and Server-Sent Events | No framework needed |
| Web UI | React, Vite, TypeScript, uPlot, embedded with `go:embed` | Fast charts, still one binary |
| Releases | GoReleaser and GitHub Actions | deb, rpm, tarballs, checksums |

Check each library’s maintenance status and license before you commit to it.

## Architecture

```
 Probes (ARP, ICMP, DNS, TCP, HTTP) ─┐
 Netlink + Wi-Fi events ─────────────┼─> Event bus ─> SQLite (history)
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

Rules that keep it solid:

- Every component is a goroutine with a `context.Context` and bounded channels.
- Capture never blocks on disk. If it falls behind, it drops packets and **counts the drops**.
- Everything becomes one `Event` type with a timestamp, interface, layer, kind and data.
- The detector and diagnosis code read only events. Live mode and replay then run the same code.

```go
type Event struct {
    At    time.Time
    Iface string
    Layer Layer // Link, IP, Gateway, Internet, DNS, App
    Kind  string // "probe.fail", "dhcp.nak", "route.removed"
    Data  map[string]any
}

type Source interface {
    Run(ctx context.Context, out chan<- Event) error
}
```

## What it measures

| Layer | Signal | Method | Default interval |
| --- | --- | --- | --- |
| Link | carrier, errors, Wi-Fi signal and access point | netlink, nl80211 | on change, and 5 s |
| Address | IPv4/IPv6 address, lease, default route | netlink, DHCP packets | on change |
| Gateway | ARP or neighbor reply, ping latency | ARP, ICMP | 2 s |
| Internet | two or three independent public IPs | ICMP and TCP 443 | 5 s |
| DNS | configured resolver compared with a public one | UDP and TCP queries | 10 s |
| Application | user-chosen URLs: connect, TLS, first byte | HTTP | 30 s |

Probe faster (every second or less) as soon as something looks wrong. Add small random jitter, and let users change every target.

Never trust one signal. Many routers and hosts ignore or rate-limit ping, so a failed ping with a working TCP connection is not an outage.

## Incident detection

Use a state machine per layer, so one lost packet never creates an incident:

`Healthy → Suspect → Incident → Recovering → Healthy`

- **Suspect:** the first failure. Probe faster.
- **Incident:** for example 3 failures out of the last 5.
- **Recovering:** successes return, but wait for 30 stable seconds.
- **Merge:** flapping within 2 minutes is one incident with several drops.

Also detect **degradation**: latency or loss far above the machine’s own rolling baseline for that network. Keep a separate baseline per gateway MAC, so home and university are not mixed.

Handle suspend, reboot and clock jumps explicitly. A laptop waking up is not an outage. Compare wall time with monotonic time and listen for system sleep signals.

## Diagnosis engine

No AI in the core. Ordered, testable rules that walk up the layers and stop at the lowest broken one.

| Observation | Verdict |
| --- | --- |
| Carrier lost, or Wi-Fi disassociated | Cable, port, adapter or Wi-Fi |
| Link up, no lease, DHCP requests unanswered | DHCP server not answering |
| DHCP NAK, or address changed just before the failure | Lease problem |
| Self-assigned 169.254.x.x address | DHCP failed |
| Gateway MAC changed unexpectedly | Possible IP conflict, failover or ARP spoofing |
| Gateway unreachable at ARP level | Local network or router down |
| Gateway fine, all external targets fail | Upstream: modem, ISP or routing |
| External IPs fine, configured resolver fails, public one works | Your DNS resolver |
| IP and DNS fine, one URL fails | That remote service |
| IPv4 works, IPv6 fails (or the reverse) | Single-stack fault |

Each verdict carries:

- a **confidence** (high, medium, low),
- the **evidence** for it, with timestamps,
- what was **ruled out**,
- a **next step** (“check the router’s WAN light or log at 03:12”).

Write “most likely” wherever one viewpoint cannot prove the cause.

## The rolling capture buffer

This is the flight recorder itself.

- Keep packets in a memory ring of short segments. Default: 64 MB or 10 minutes, whichever fills first.
- On an incident, freeze from **2 minutes before** to **2 minutes after** recovery, then write pcapng.
- Cap long incidents: keep the start and the end, and note what was cut.
- Offer an optional disk ring for users who must survive a crash or power cut.

Default capture profile:

| Traffic | Kept |
| --- | --- |
| ARP, DHCP, DNS, ICMP, ICMPv6 | Full packet |
| TCP SYN, FIN, RST | Headers only |
| Everything else | Not captured |

A `--full` profile can exist for experts, with a clear warning. Passive capture cannot read DNS over HTTPS or TLS, which is one reason active DNS probes matter.

## Storage and retention

Tables: `samples` (probe results), `rollups` (per minute: min, median, p95, loss), `events`, `incidents`, `evidence` (file paths and hashes), `networks` (gateway MAC, name, baseline), `coverage` (when recording was actually running).

Defaults: raw samples for 48 hours, rollups for 90 days, incidents for 90 days, and a hard disk quota of 1 GB. Batch writes once per second to spare SD cards.

## Incident bundles and replay

One incident exports to one `.nfr` file, which is a zip:

```
manifest.json    version, host, hashes
incident.json    verdict and evidence
events.jsonl     the full timeline
capture.pcapng   opens in Wireshark
report.html      readable by anyone, works offline
```

`nfr open case.nfr` needs no admin rights and shows the timeline with a scrubber: move through time and watch each layer turn green or red, with the matching packets beside it.

`--redact` removes or replaces MAC addresses, internal IPs, hostnames, Wi-Fi names and DNS queries. Redact the capture too, not only the report.

## Interface

```
nfr doctor              one-shot health check
nfr install             set up the background service
nfr status              current state of each layer
nfr incidents           list incidents
nfr show 14             verdict and evidence
nfr export 14 --redact  create a bundle
nfr open case.nfr       replay a bundle
nfr lab                 break a virtual network and learn
```

The web UI has three screens:

1. **Now:** a layer ladder (Link, Address, Gateway, Internet, DNS, App) with one sentence on top.
2. **Timeline:** colored bands per layer, incidents marked, recording gaps hatched.
3. **Incident:** verdict, evidence, latency charts, packet list, export button.

## Security and privacy

This tool reads network traffic, so one careless bug can ruin its reputation.

- Run as a dedicated user with only `CAP_NET_RAW` (and `CAP_NET_ADMIN` only if a feature truly needs it).
- No promiscuous mode by default.
- UI bound to `127.0.0.1`, protected by a token, with `Host` header checks against DNS rebinding.
- No telemetry. Nothing leaves the machine unless the user exports it.
- Treat packets and imported bundles as hostile input. Fuzz every parser and guard against zip path tricks.
- Harden the systemd unit (`ProtectSystem=strict`, `NoNewPrivileges=yes`).
- State in the README that users may only capture on machines and networks they are allowed to monitor.

## Testing

- **Network namespace lab:** virtual client, router, DHCP server and DNS server on one Linux box. Use `tc netem` for loss and delay, and kill services to create faults.
- **Golden replay tests:** every fault is recorded once, and CI checks that the verdict stays correct.
- **Unit and fuzz tests** for rules, state machines and decoders.
- **Soak test:** 7 days on a Raspberry Pi, watching memory, goroutines and disk.

Performance targets (to measure, not assume): under 1% average CPU when idle, under 50 MB of memory excluding the ring, and reported capture drops under normal load.

## Repository layout

```
cmd/nfr/            CLI entry point
internal/probe/     ARP, ICMP, DNS, TCP, HTTP
internal/watch/     netlink, Wi-Fi, sleep
internal/capture/   sockets, filters, ring
internal/event/     types and bus
internal/detect/    state machines, baselines
internal/diagnose/  rules
internal/store/     SQLite and migrations
internal/bundle/    export, import, redaction
internal/api/       HTTP and SSE
web/                React app
lab/                fault scenarios
```

## Roadmap

Rough estimate for you working alone, about 10 hours a week. Each phase ends with something usable.

| Weeks | Release | Deliverable | Done when |
| --- | --- | --- | --- |
| 1–3 | v0.1 | `nfr doctor` | It names the broken layer in five lab faults |
| 4–6 | v0.2 | Service, probes, SQLite, netlink | Runs a week without a restart |
| 7–9 | v0.3 | Incident detection and rules | No false incidents over that week |
| 10–12 | v0.4 | Capture ring and pcapng | The pre-incident packets open in Wireshark |
| 13–15 | v0.5 | Bundles, HTML report, redaction, replay | A friend diagnoses your incident from the file |
| 16–19 | v0.6 | Web UI | A non-technical person understands the verdict |
| 20–24 | v1.0 | Lab mode, packages, docs, security pass | Ten outside testers have used it |

**Start this week:**

1. Create the repository and CI.
2. Read the default gateway and interface state with netlink.
3. Ping the gateway, ping a public IP, query DNS.
4. Print the layer ladder with a one-line verdict.

## Getting students to use it

- A 30-second demo GIF at the top of the README: unplug, replug, read the verdict.
- Lab scenarios such as “rogue DHCP server”, “dead resolver” and “flapping link”, with questions before the answer.
- A sample `.nfr` file so people can try replay without installing the service.
- Apache-2.0 license, a contribution guide, and rules as small self-contained files that others can add.
- Test with classmates and local IT technicians early. Every wrong verdict they find becomes a new replay test.

## The main risks

| Risk | Answer |
| --- | --- |
| Confident but wrong verdicts | Confidence levels, shown evidence, replay tests |
| Scope too large | Ship `doctor` first; no Windows before v1.0 |
| Capture privacy concerns | Minimal default profile and redaction |
| Windows port is harder | Plan for Npcap and check its redistribution license |
| Missed short outages | Kernel events plus passive capture, not only polling |
