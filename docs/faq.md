# Frequently asked questions

### Is LastGasp a VPN, firewall or IDS?

No. It does not filter, block, route or "protect" traffic, and it does not try to
detect attacks. It watches the path from one machine, notices when a layer
stops working, and explains what broke with the packets that prove it. It never
decrypts anything and never modifies packets.

### Does it phone home? Is there a cloud or an account?

No. There is no central server, no account, no telemetry, no analytics, no
update check and no crash reporting. The only network traffic LastGasp itself
makes is its probes (gateway, public targets, DNS, optional app targets) and the
local API on loopback. Everything leaves the machine only when you export a
bundle. `internal/audit/egress_test.go` fails the build if a source file grows a
hidden outbound call.

### Will it slow down my network or my Pi?

The probe budget is bounded (default 240 probes per minute, 2 concurrent probes
per layer cycle) and the cadence is gentle: gateway every 2 s, internet every
5 s, DNS every 10 s, app every 30 s only if you configure a target. Capture is
bounded by memory (64 MiB ring) and only touches the minimal set of packets.
The performance targets are idle CPU under 1 % and RSS under 50 MB excluding the
ring; a 60-second live soak runs in CI. The formal 7-day soak on a Pi is still
listed as an open hardware item in `docs/phase-4.md` / `docs/phase-5.md`.

### How much disk does it use?

The build plan targets 48 hours of raw samples, 90 days of rollups and
incidents, and a 1 GB database quota. The current database stores these
records without automatic retention or quota enforcement, so disk usage can
grow over time. Captures live in a bounded memory ring. The recorder writes
the available packet window around a closed incident, subject to a default
16 MiB retained-frame limit plus pcapng container overhead. A redacted or
plain `.gasp` bundle typically ranges from a few hundred kilobytes to a few
megabytes depending on its evidence.

### What happens if the machine suddenly loses power?

The recorder writes samples, events and incidents to SQLite during operation.
Previously persisted history is available when the database is reopened,
subject to the integrity of storage. Current SQLite WAL mode with
`synchronous=NORMAL` may lose recent committed transactions after a power
failure, in addition to observations still queued in memory.

Finished capture files and exported bundles normally remain on disk. The
rolling packet ring lives in RAM, so its unfrozen contents are lost. A
persisted open incident becomes unknown on the next restart. An abrupt
restart can currently overstate the observation coverage of the previous
open interval. See the [storage and power-loss recovery section](../README.md#storage-and-power-loss-recovery)
for file locations, backup instructions, recovery behavior and outstanding
durability improvements.

### Can I run it without root?

Yes for everything that does not touch a raw socket: `lastgasp open <bundle>`,
`lastgasp lab`, `lastgasp export`, `lastgasp incidents`, `lastgasp show`, the
web UI, and `lastgasp doctor --no-icmp`. Capture and ICMP/TCP probes need
`CAP_NET_RAW` only (the packaged systemd unit grants exactly that capability and
nothing else; the binary itself is static and unprivileged). The replay path
links no raw-socket code at all, so `open` works as an ordinary user by
construction.

### Why Linux only?

The daemon depends on netlink, `AF_PACKET` capture, systemd hardening and Linux
namespace labs. Windows would need Npcap (with its own redistribution licence)
and macOS would need a different capture and service story; both are "later",
not "never". `lastgasp open`, `export` and `lab` happen to build on other
systems because they are pure Go, but they are not supported targets.

### How do I share a bundle safely?

Export with redaction:

```sh
lastgasp export <id> --db /var/lib/lastgasp/lastgasp.db --out case-redacted.gasp --redact
```

MACs, IP addresses, DNS names and the hostname are replaced with deterministic
pseudonyms in the report, the timeline and the pcapng itself. Review it with
`lastgasp open case-redacted.gasp` before sending. See
[`docs/capture-ethics.md`](capture-ethics.md) for what redaction does and does
not hide (timings, packet sizes, traffic patterns remain).

### How do I reset the database?

Stop the service (`systemctl stop lastgasp`), move or delete
`/var/lib/lastgasp/lastgasp.db*` (including the `.token` file if you want a new
UI token; the evidence directory holds frozen pcapng files), then start it again.
`lastgasp` recreates and migrates the schema on start. `lastgasp uninstall`
keeps data on purpose and never deletes it. On a manual run, do the same with
the path passed to `--db`.

### The schema changed after an upgrade — will my old database and bundles still open?

Yes. The database migrations are additive and tested from v1 → v4 and v2 → v4
preserving rows; a database written by a *newer* binary is refused rather than
misread. Bundles carry `format: lastgasp.bundle.v1` and are refused if the
format is unknown, never guessed. Old bundles keep replaying with new binaries.

### How do I add a golden scenario for a wrong verdict?

Create `internal/diagnose/testdata/scenarios/<id>.json` with
`format: "lastgasp.scenario.v1"`, the incident's events (the same kinds and
`data` fields the daemon emits — you can take them from the bundle's
`events.jsonl`) and the expected `broken_layer`, `status`, `confidence` and
`ruled_out`. The golden test picks up every file in that directory and runs the
replay parity check against it. Change the rules only after the fixture
reproduces the wrong answer. More in [`CONTRIBUTING.md`](../CONTRIBUTING.md).

### Why does a verdict say "most likely" or "unknown"?

Because one machine has one viewpoint. If link, address and gateway are proven
healthy and everything beyond the router is silent, the machine cannot see the
modem's WAN light or the ISP's edge — it can only say the fault is upstream with
high confidence, and "most likely" is the honest wording. `unknown` appears when
the recorder was not watching (a coverage gap), when signals disagree, or when
the clock/lifecycle interrupted the incident. Honest uncertainty is a feature.

### How do I practise without breaking my real network?

`lastgasp lab` replays five realistic failures (rogue DHCP, dead resolver,
flapping link, upstream blackhole, DNS hijack) from recorded event streams,
asks you to name the broken layer before showing the verdict, and needs no root
and no network. `lastgasp lab --list` shows the scenarios. The root-required
netns lab under `lab/` is for contributors and CI.
