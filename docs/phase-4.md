# Phase 4 build log — Flight recorder & evidence (v0.4 + v0.5)

Status: **implemented and verified on Linux CI** — the capture profile, rolling ring, freeze
window, pcapng writer, redaction, `.gasp` bundle, offline report and unprivileged replay are
covered by unit tests, the redaction leak test, and a real Linux network-namespace lab that
captures frames through an `AF_PACKET` socket on a kernel interface. The formal **7-day soak**
with capture, opening a real incident capture in **Wireshark** on a desktop, and an **outside
tester** diagnosing an incident from a bundle alone remain real-hardware items; see "Open
items".

## What shipped

| Deliverable | Where | Notes |
| --- | --- | --- |
| Packet parser | `internal/capture/frame.go` | Pure-Go Ethernet/VLAN/ARP/IPv4/IPv6/TCP/UDP/DNS parser with payload offsets; malformed frames are rejected, never half-read |
| Capture profile | `internal/capture/profile.go` | `minimal` (default): ARP, DHCP, DHCPv6, DNS, ICMP and ICMPv6 kept in full, TCP SYN/FIN/RST headers only, the rest dropped. `full` keeps every packet in full and is opt-in with a warning |
| Rolling ring | `internal/capture/ring.go` | Segmented in-memory ring: 64 MiB or 10 minutes by default, whichever comes first; per-packet age eviction and per-segment byte eviction; counters for seen, kept, filtered, evicted, bytes, packets |
| Freeze window | `internal/capture/window.go` | Window from first failure − 2 min to recovery + 2 min; a long incident keeps head and tail and records the cut (`Note()`), plus whether the ring still held the start |
| pcapng writer/reader | `internal/capture/pcapng.go` | `github.com/google/gopacket/pcapgo` `NgWriter`/`NgReader`; interface name, comment and filter recorded in the section; round-trip tested |
| Redaction | `internal/capture/redact.go` | Deterministic pseudonyms for MACs (`02:…`), IPv4 (`10.…`), IPv6 (`fd00:…`), DNS names and host/Wi-Fi names (`host-…`); rewrites frames on the wire (DNS label by label, same length) and text (known secrets plus MAC/IPv4 patterns) |
| Privileged socket | `internal/priv/capture_linux.go` | The only privileged code: one `AF_PACKET` socket, `SO_TIMESTAMPNS`, conservative classic-BPF filter (ARP/IPv4/IPv6), promiscuous mode opt-in only; `capture_other.go` stub keeps non-Linux builds working |
| Evidence rows | `internal/store/evidence.go`, schema v3 | `evidence` table keyed by `(incident_id, kind)`; records path, SHA-256, bytes, window, packet count, truncation flag and cut note |
| Daemon wiring | `internal/daemon/capture.go`, `daemon.go`, `detect.go`, `status.go` | Capture source, ring, profile, freeze-on-close when an incident leaves `open`; evidence file written then hashed; counters in `status` under `capture` |
| Serve flags | `internal/cli/serve.go` | `--capture`, `--capture-iface`, `--capture-profile`, `--capture-promiscuous`, `--capture-dir`, `--capture-ring-bytes`, `--capture-ring-age` |
| Bundle writer | `internal/bundle/bundle.go` | `.gasp` zip, format `lastgasp.bundle.v1`, manifest with per-file SHA-256 and sizes, entries `manifest.json`, `incident.json`, `events.jsonl`, `capture.pcapng`, `report.html` |
| Guarded reader | `internal/bundle/read.go` | Entry allowlist, path clean check, per-file/total/compression-ratio limits, manifest/incident id agreement, every hash verified |
| Redacted bundle | `internal/bundle/redact.go` | Packets are redacted first so their DNS names and addresses are known, then the manifest, incident, timeline and pre-rendered report; hostname removed |
| Offline report | `internal/bundle/report.go` | One self-contained HTML file (`html/template`, no scripts, no external URLs): verdict first, then evidence, layer ladder, timeline, packet list |
| Replay | `internal/bundle/replay.go`, `internal/cli/open.go` | Pure replay model (no sockets, no store): timeline steps, per-layer state at any moment, matching packets around it |
| New commands | `internal/cli/export.go`, `internal/cli/open.go` | `lastgasp export <id> [--redact] [--out] [--db]`, `lastgasp open <bundle.gasp> [--at] [--window] [--packets] [--json] [--html] [--color]` |
| Tests | `internal/capture/capture_test.go`, `internal/bundle/bundle_test.go`, `internal/daemon/capture_test.go`, `internal/cli/phase4_test.go` | Profile, parser, ring, freeze/capping, pcapng round-trip, redaction, bundle guards, zip-slip/zip-bomb/hash-mismatch rejection, redaction leak test, daemon freeze end to end, export/open commands |
| Capture lab | `lab/capture_test.go` | Real `lastgasp serve --capture` in a netns: captures frames on `lgc0`, freezes a link incident, checks the hash and pre-incident packets, exports, replays, and greps the redacted bundle for the lab's addresses and names |

## Contracts and decisions

- **Privilege is one file.** Only `internal/priv` touches a raw socket. The profile, ring,
  window, pcapng, redaction, bundle, report and replay are pure Go with no reference to the
  privileged package, which is what makes `lastgasp open` unprivileged by construction rather
  than by policy. `internal/bundle` and the `open` command never call into `internal/priv`.
- **The kernel filter is an optimisation; the profile is the authority.** The classic BPF program
  attached to the socket only drops frames whose ethertype is not ARP, IPv4 or IPv6. Keeping
  it deliberately conservative means a filter bug can never hide a packet the user-space profile
  would have kept. What is stored is decided in pure Go (`Profile.Decide`) and can be unit-tested
  without privileges.
- **Capture is off until asked for.** `serve` captures only with `--capture`. Promiscuous mode
  is a separate opt-in flag (`--capture-promiscuous`) that prints a warning; the `full` profile
  prints its own warning. The default profile is `minimal`.
- **The ring is bounded twice.** By bytes (default 64 MiB) and by age (default 10 minutes). Age
  is enforced per packet, bytes per segment. Eviction is normal ring turnover and is counted as
  `evicted`, separately from `filtered` (frames the profile dropped).
- **The freeze window is honest about its edges.** Incident window = `[StartedAt − 2 min,
  ClosedAt + 2 min]` (configurable). If the ring no longer reaches back to the start, the
  evidence note says so. If the window is larger than the per-window cap (default 16 MiB), the
  freeze keeps the first and last half of the budget and records exactly how many bytes and
  packets were cut and between which timestamps; `truncated` and `cut_note` are stored on the
  evidence row and repeated in the bundle notes.
- **Evidence is content-addressed.** Every frozen pcapng is written to the evidence directory,
  hashed with SHA-256, and the hash, size, window and packet count are stored with the incident
  (schema v3 `evidence` table, one row per `(incident_id, kind)`). Export re-reads the file and
  the bundle manifest repeats the hash, so a changed capture is detectable.
- **The bundle is a zip with five known entries.** `manifest.json` (format, created time, tool,
  incident id, redacted flag, host facts, per-entry SHA-256 and size), `incident.json`
  (incident plus verdict), `events.jsonl` (the whole timeline, one JSON event per line),
  `capture.pcapng` (when there is a capture), `report.html`. Reading treats the file as hostile
  input: path names are cleaned and only the allowlisted entries are read (unknown entries are
  ignored and never written to disk), each entry is capped at 64 MiB, the whole bundle at 256
  MiB, a compression ratio above 1000 is refused as a zip bomb, the manifest must name the same
  incident as `incident.json`, and every listed hash must match. An unknown `format` is refused
  rather than guessed.
- **Redaction is deterministic and shared.** One `Redactor` table is used for the capture and
  the text, so the same MAC, IP, host name or DNS name becomes the same pseudonym everywhere
  and a reader can still tell "two hosts talked" without learning who they are. MACs become
  locally administered unicast `02:…` addresses (the multicast bit is preserved so broadcasts
  stay broadcasts); IPv4 becomes `10.x.y.z`; IPv6 becomes `fd00::…`; names become
  `host-<hash>`. DNS names are rewritten label by label in the wire format, so the packet keeps
  its length and stays a valid DNS message. Text redaction also recognises MACs and dotted-quad
  IPv4 addresses it has never seen before. `--redact` drops the hostname from the manifest and
  renders the report from the redacted data, after the capture has been redacted.
- **The report is offline and self-contained.** One HTML file, no scripts, no external links,
  no fonts or images fetched: verdict, confidence, evidence with refs, ruled-out layers, next
  step, coverage gap, layer ladder, timeline and packet list.
- **Replay is scriptable.** `lastgasp open` prints the bundle header, the verdict, and the
  timeline; `--at <RFC 3339 | seconds after start>` scrubs to a moment and prints the state of
  every layer and the packets within `--window` of it; `--json` prints one
  `lastgasp.replay.v1` document; `--html <file>` extracts the embedded report. ANSI colors are
  auto-detected and can be forced with `--color always|never`. `export` and `open` exit 3 on
  usage or environment errors.

## The run: what the lab proves on a real kernel

`lab/capture_test.go` (`TestLabCaptureFlightRecorder`) runs the real binary in the client
namespace of the client → router → internet lab:

1. `lastgasp serve --capture --capture-iface lgc0 …` opens the `AF_PACKET` socket and the
   `status` capture block reports `enabled`, `running`, interface `lgc0`, profile `minimal`,
   a growing ring (`kept ≥ 5`), zero capture errors, and real oldest/newest timestamps.
2. Pulling the cable opens a link incident. Bringing it back closes it as `recovered`, which
   freezes the window: the evidence file exists, its SHA-256 and size equal the evidence row,
   the file parses as pcapng, and it has packets from **before the incident started**.
3. `lastgasp export <id>` writes a bundle whose entries include the capture and the report;
   `lastgasp open` replays it in text and `--json` prints `lastgasp.replay.v1` with packets;
   `--html` extracts a self-contained HTML report.
4. `lastgasp export <id> --redact` writes a second bundle. The lab greps **every** entry for
   the gateway MAC observed in the network identity, the client and gateway addresses, the
   public/configured resolver addresses, and the DNS name `lab.test`: none may appear. The
   redacted capture still parses and still has packets, and `open` still replays it.

## How to run

```sh
go test ./...
go test -race ./...
go build -o bin/lastgasp ./cmd/lastgasp

# Record with the flight recorder on (needs CAP_NET_RAW or root)
sudo ./bin/lastgasp serve --capture --capture-iface eth0 --db /tmp/lastgasp.db --addr 127.0.0.1:8787
./bin/lastgasp status --addr 127.0.0.1:8787 --json      # look at the "capture" block

# After an incident, export it (no privileges needed for export)
./bin/lastgasp export <incident-id> --db /tmp/lastgasp.db --out case.gasp
./bin/lastgasp export <incident-id> --db /tmp/lastgasp.db --out case-redacted.gasp --redact

# Replay the bundle — as an ordinary user, with no database and no privileges
./bin/lastgasp open case.gasp
./bin/lastgasp open case.gasp --at 2026-01-02T15:04:05Z --window 30s --packets
./bin/lastgasp open case.gasp --json
./bin/lastgasp open case.gasp --html report.html

# Inspect the capture in Wireshark or tshark
unzip -o case.gasp capture.pcapng
wireshark capture.pcapng
```

## Linux CI verification

Run [`50273670599`](https://github.com/THRABDOU/lastgasp/actions/runs/50273670599) on
`ubuntu-latest` (Go 1.27.5): all three jobs green - vet/test/build in 58 s, the netns lab in
2 m 10 s, the 60-second live soak in 1 m 50 s.

- **vet, test, build**: `go test -race -count=1 ./...` is green, including the new
  `internal/capture`, `internal/bundle`, `internal/daemon` capture tests and `internal/cli`
  Phase 4 tests (the redaction leak test included). Both Linux builds (amd64/arm64) and the
  Linux test-binary compilation of `bundle`, `capture` and `priv` pass.
- **linux network-namespace lab**: all Phase 1-3 labs still pass and the new
  `TestLabCaptureFlightRecorder` passes in 31.43 s on a real kernel. In that run the capture
  ring held `seen=30 kept=24 filtered=6` frames on `lgc0`; pulling the link opened a link
  incident, restoring it recovered the incident, and the frozen capture was
  **1546 packets in 157480 bytes, 24 of them before the incident started**. The test verified
  the evidence row's SHA-256 and size against the file, parsed it back with `capture.ReadPcapng`,
  exported it, replayed it with `open`, `open --json` and `open --html`, then exported with
  `--redact` and confirmed that none of the gateway MAC, the client/gateway/resolver addresses
  or `lab.test` appear in any bundle entry, while the redacted pcapng still parses and still
  replays.
- **short soak (60 s live daemon)**: unchanged and green.

## Open items (need real hardware, not just CI)

- [ ] Run the formal **7-day soak with `--capture` on** on a Raspberry Pi and a laptop: watch
      RSS with the 64 MiB ring budget, confirm capture drops stay near zero under real traffic,
      and confirm the ring rotates without write stalls.
- [ ] Open a pcapng frozen by a real incident in **Wireshark** on a desktop and confirm the
      pre-incident traffic is legible there, including a truncated long-incident capture whose
      cut note is visible in the report and the evidence row.
- [ ] Have an **outsider** read only a redacted bundle (report + `lastgasp open`) and diagnose
      the incident unaided; every confusion becomes a wording fix or a fixture.
- [ ] Run `lastgasp open` as an unprivileged user on a stock system (not root, no
      `CAP_NET_RAW`) and confirm the binary needs no capabilities for export/open.
- [ ] Check the IPv6 redaction and DHCPv6 capture paths against a real IPv6 LAN, not a fixture.
- [ ] The disk-backed crash/power-cut ring mentioned in the build plan is not implemented yet;
      today the ring is in memory and an incident is frozen when it closes. A daemon killed
      mid-incident loses the ring (the next start closes the incident as `unknown`).
