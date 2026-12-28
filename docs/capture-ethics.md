# Capture ethics

LastGasp can record packets. That is what makes its verdicts provable, and it is
also the part that needs care. This page says plainly what is captured, what is
kept, and what you should think about before running it on a network.

**Short version:** capture only on machines and networks you are allowed to
monitor, prefer the minimal profile, turn on redaction before sharing, and
remember that the database and evidence files are unencrypted on disk.

## What is captured

Capture is **off** until you ask for it (`lastgasp serve --capture` or
`lastgasp install --capture` on Linux, or explicit consent in desktop settings).
Windows requires a separate [Npcap installation](../README.md#windows-packet-capture).
When capture is on, the default `minimal` profile
keeps:

| Traffic | What is kept |
| --- | --- |
| ARP | full frame |
| DHCP / DHCPv6 | full frame |
| DNS | full frame — **including query names and answers** |
| ICMP / ICMPv6 | full frame |
| TCP | SYN / FIN / RST headers only (no payload) |
| everything else | dropped |

The `--capture-profile full` option keeps every frame in full. It prints a
warning at startup and is meant for short, deliberate diagnostic sessions on a
network you control.

DNS queries are browsing history in disguise. That is why the default is the
minimal profile, why the ring is small, and why redaction covers DNS names.

### Promiscuous mode

By default the capture socket only sees traffic to or from this machine.
`--capture-promiscuous` asks the kernel for every frame on the wire (on a
switched network that is usually broadcasts plus the machine's own traffic, but
on a hub, a mirror port or Wi-Fi in monitor-like setups it can be much more). It
prints a warning. Do not use it on a network you do not own or administer.

## What is kept, and for how long

- **Rolling ring:** in memory, default 64 MiB or 10 minutes, whichever comes
  first. Older packets are evicted continuously; overflow is counted and never
  blocks the network path.
- **Optional rolling disk capture:** enabling a disk budget saves filtered frames
  continuously, including normal traffic between incidents. The private
  `rolling/` directory under the evidence directory contains unredacted pcapng
  files. Rotation keeps segments needed by incidents until evidence is saved.
  Turning disk capture off stops new writes. Existing files remain on disk.
- **Freeze windows:** when an incident closes, the packets from 2 minutes before
  the first failure to 2 minutes after recovery are written to a pcapng file
  under the evidence directory next to the database (default:
  `<db dir>/evidence/`). The incident capture is
  content-addressed (SHA-256 recorded with the incident).
- **Database:** samples, events, coverage and incidents live in the SQLite
  database (default `/var/lib/lastgasp/lastgasp.db` for the systemd service).
  The database and evidence files are **not encrypted**; they are protected by
  file permissions and by the service's `DynamicUser`/state-directory setup.
- **Nothing is uploaded.** There is no telemetry, no crash reporting, no update
  check. The only way data leaves the machine is a bundle you export yourself.

## Redaction

`lastgasp export <id> --redact` (or the **Redacted bundle** button in the UI)
builds the bundle from redacted data:

- MAC addresses become locally administered pseudonyms (`02:…`);
- IPv4 becomes `10.x.y.z`, IPv6 becomes `fd00::…`;
- DNS names, the hostname and Wi-Fi names become `host-<hash>`-style pseudonyms;
- DHCP and DHCPv6 payloads are zeroed to remove client identifiers, options and delegated prefixes. The original packet length and transport headers remain;
- the capture is rewritten label by label in the DNS wire format, so packet
  lengths and protocol validity are preserved;
- the report is rendered *after* redaction, so it never contained a secret in the
  first place; the hostname is dropped from the manifest.

A leak test in CI greps redacted bundles for the known secrets (addresses, MACs,
resolver addresses, hostname, DNS names) and fails the build if any appear.

Redaction is pseudonymisation, not anonymisation. Traffic patterns, timings,
packet sizes, vendor lookups by OUI of *unredacted* bundles and metadata such as
the incident time remain. An unredacted bundle contains your real addresses,
MACs, DNS queries and the host facts in `manifest.json`; share it only with
people you would give that information to anyway.

## Consent and shared networks

- **Your home:** you are the admin; tell the people who share it that an
  always-on recorder is running and what it keeps.
- **Office, campus, shared housing, a client's site:** ask the network owner and
  check the applicable policy before capturing. A machine that records other
  people's DNS queries and DHCP exchanges is monitoring the network, even if it
  is only trying to diagnose it.
- **Public networks / conferences:** do not use promiscuous mode or the `full`
  profile. The minimal profile still records your own DNS traffic.
- **Lab and CI:** the netns lab and examples use documentation addresses and
  throwaway namespaces (`lab.test`), so nothing real is captured.

## Legal note

Network monitoring and interception laws differ by jurisdiction (for example
computer-misuse, wiretap and data-protection rules depending on where you are).
LastGasp is a diagnostic tool, not a lawful-intercept tool. What is legal on
your own machine for your own connectivity can be unlawful on a network or for
devices you do not own. When in doubt, ask before capturing, prefer the minimal
profile, prefer not capturing at all when the user-facing `doctor` or the
recorder without `--capture` is enough, and share only redacted bundles.
