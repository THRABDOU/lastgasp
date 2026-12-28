# Threat model

LastGasp runs on one Linux or Windows host, records what it sees about the local network
path, and serves a read-only view of that record on loopback. It has no central
server and uploads nothing. This document lists what it protects, who might
attack it, where the trust boundaries are, and which code and tests hold each
mitigation in place.

## Assets

Windows packet capture calls a separately installed Npcap library from the
Windows system directory. The installer ships no driver or capture DLL.
The service account must have access to the selected device. Packet capture
is opt-in and shares the Linux recorder's filtering, storage and export path.

| Asset | Where it lives | Why it matters |
| --- | --- | --- |
| Incident database | `<db>` (default `/var/lib/lastgasp/lastgasp.db` for the service), SQLite in WAL mode | Samples, events, coverage, verdicts. Contains internal addresses, gateway MACs, resolver addresses, probe targets, app targets. Unencrypted. |
| Frozen capture evidence | `<db dir>/evidence/*.pcapng` | Real packets in the incident window: ARP, DHCP, DNS queries and answers, ICMP, TCP flags. The most sensitive artifact on disk. |
| UI / API token | `<db>.token` (mode 0600) or `--ui-token` | Grants access to the UI, the SSE stream, timeline, replay and bundle export. |
| Incident bundle (`.gasp`) | Wherever the user exports it | A portable copy of the above, plus an HTML report and manifest. Often shared with other people. |
| The host's network path | The machine LastGasp runs on | LastGasp measures it; it must not become a way to attack it. |
| The binary and its build | Releases, packages | A compromised dependency or build step would reach every install. |

## Actors

- **A local unprivileged user** on the same machine: can open the loopback port,
  read world-readable files, try to reach the database or escape the web UI.
- **A malicious web page in the user's browser**: can issue cross-origin
  requests to `127.0.0.1`, including forms and `fetch`/EventSource, and can try
  DNS rebinding to make its own hostname resolve to loopback.
- **A malicious bundle sender**: sends a crafted `.gasp` (zip) to someone who
  opens it with `lastgasp open` or imports it into the UI.
- **A malicious LAN peer / DHCP server / DNS resolver**: controls the replies
  LastGasp's probes, DHCP decoder and DNS decoder parse. This is the normal
  hostile-input source for `internal/capture` and `internal/probe`.
- **A local network eavesdropper**: can see the probe traffic and the capture
  socket's traffic. LastGasp adds no new plaintext except what it already
  observes.
- **A supply-chain attacker**: a compromised Go module or npm package.

## Trust boundaries and mitigations

### 1. Loopback HTTP API and embedded UI (`internal/api`, `internal/cli/serve.go`, `web/`)

The API is read-only (`GET`/`HEAD`); there is no write endpoint, no incident
acknowledgement, no config mutation, no capture control from the UI.

| Threat | Mitigation | Where enforced |
| --- | --- | --- |
| Listening on a routable interface | `--addr` defaults to `127.0.0.1:8787`; serve fails closed if the address is not loopback | `internal/cli/serve.go`, tests |
| Another local user or process reads incidents / triggers export | Token required on `/`, any non-`/assets/` UI route, `/v1/stream`, `/v1/timeline`, `/v1/incidents/<id>/replay`, `/v1/incidents/<id>/bundle`; accepted as `Authorization: Bearer`, `X-LastGasp-Token` or `?token=`; compared with `subtle.ConstantTimeCompare`; missing/wrong → 401 | `internal/api/api.go`, `internal/api/phase5_test.go` |
| Token guessed | Generated from 32 bytes of `crypto/rand` (64 hex chars); file created with mode 0600; never logged except the single startup URL | `internal/cli/serve.go`, `ensureUIToken` tests |
| Token leaked via file system | `<db>.token` mode 0600 next to the DB; under the systemd unit the DB lives in the service's private `StateDirectory=lastgasp` (`/var/lib/lastgasp`) | `writeTokenFile`, systemd unit tests |
| DNS rebinding (evil domain resolves to 127.0.0.1) | Every request in UI mode must carry a loopback `Host` header (`127.0.0.1`, any `127.x`, `localhost`, `[::1]`, port ignored) or gets 403 | `internal/api/api.go`, `phase5_test.go` |
| CSRF from a malicious page | Any request with a non-empty `Origin` must be `http://` + loopback host, else 403; the token is also required and is not sent automatically by the browser (it is kept in local storage / query, not in a cookie) | `internal/api/api.go`, `phase5_test.go` |
| Token exfiltration through the UI | CSP `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'`; `X-Content-Type-Options: nosniff`; `Referrer-Policy: no-referrer`; `Cache-Control: no-store` on HTML/API; no external scripts, fonts, CDNs or images are referenced (`TestWebHasNoExternalRuntimeURLs`) | `internal/api/api.go`, `internal/audit/egress_test.go`, `phase5_test.go` |
| Path traversal through `/assets/` or the SPA fallback | Asset names containing `..`, `/` or `\` are rejected; assets are read from the embedded `fs.FS` allowlisted by name; unknown non-API paths serve embedded `index.html` only after the token/Host checks | `internal/api/api.go`, `phase5_test.go` (`TestAssets...`) |
| Browser history / shoulder-surfing of the token in the URL | `?token=` appears once in the startup URL the user copies; the UI stores it in local storage and appends it to XHR/SSE URLs. It is local-only; do not paste the URL into a public ticket | documented in `docs/troubleshooting.md` |
| Backward compatibility vs. security | `api.Handler(src)` (no UI, no token) keeps the Phase 2–4 behaviour: token-free `/v1/*`, no Host/Origin check. Host/Origin/token are only active when `Options.UI != nil || Options.Token != ""`, which is how `serve` runs and how tests call it | `internal/api/api_test.go` (unchanged), `phase5_test.go` |
| Long-lived SSE connection blocking shutdown or a stuck client | Server clears the write deadline for SSE via `http.ResponseController`, emits an initial event immediately and then one per interval, and exits on request-context cancellation; the CLI's own HTTP clients set short explicit timeouts | `internal/api/api.go`, `internal/audit/egress_test.go` (`TestCLINetworkRules`) |
| Expensive replay/timeline queries from an authenticated client | Timeline rejects `since >= until` and spans over 31 days; ≤ 720 buckets; replay caps packets at 2000 unless `packets=all`; bundle export is bounded by bundle limits | `internal/api/api.go`, `phase5_test.go` |

Residual risk: the token is a bearer secret kept in the browser's local storage
and passed in query strings to the local API; a local process that can read the
browser profile or the token file, or a root process reading process memory, can
recover it. Any process that can read `<db>.token` or attach to the browser can
already read the database directly. The token is CSRF/other-user protection, not
a defence against local root.

### 2. Bundles (`.gasp`) as hostile input (`internal/bundle`)

A bundle is a zip file someone mailed you. `bundle.Read` (`internal/bundle/read.go`)
enforces:

- only the allowlisted entries `manifest.json`, `incident.json`,
  `events.jsonl`, optionally `capture.pcapng`, `report.html` are read; unknown
  entries are ignored and never written to disk;
- **path traversal / zip slip:** entry names are cleaned and never used as
  filesystem paths; nothing is extracted to disk;
- **zip bombs:** per-file limit (64 MiB default), total limit (256 MiB default)
  and a compression-ratio limit (1000) reject oversized or highly compressed
  entries before decompressing them into memory;
- **format confusion:** an unknown `format` is refused, never guessed;
- **tampering:** the manifest must name the same incident as `incident.json`, and
  every entry's listed SHA-256 and size must match the bytes read;
- **declared-size lies:** reads are bounded by the reader's limits, not by
  header claims.

The pcapng inside is then parsed by `capture.ReadPcapng` (gopacket's `pcapgo`
reader, which we fuzz) and rendered events are decoded from JSON. The report is
plain HTML with no scripts, rendered by `html/template` from data, and is never
executed by LastGasp.

Fuzzing: `FuzzRead` in `internal/bundle/fuzz_test.go` throws arbitrary bytes at
the reader with tight limits and then exercises `ReportHTML`, `NewReplay`,
`Steps`, `StatesAt` and `PacketsAround` on whatever parsed.

### 3. Packet capture and decoders (`internal/capture`, `internal/priv`)

| Threat | Mitigation | Where |
| --- | --- | --- |
| Malformed or adversarial frames crashing or hanging the daemon | Pure-Go parser validates lengths and offsets and rejects malformed frames instead of half-reading them; fuzzed by `FuzzParseFrame` (Ethernet/VLAN/ARP/IPv4/IPv6/TCP/UDP/DHCP/DNS), `FuzzReadPcapng` and `FuzzRedactorFrame`; `FuzzEvaluate` fuzzes event decoding into the rules | `internal/capture/fuzz_test.go`, `internal/diagnose/fuzz_test.go` |
| Kernel BPF filter hiding something the profile would keep | The BPF filter is deliberately conservative (only drops non-ARP/IPv4/IPv6 ethertypes); the user-space `Profile.Decide` is the authority and is unit-tested | `internal/priv/capture_linux.go`, `internal/capture/profile.go` |
| Capture capturing too much | Capture is off by default; `minimal` profile keeps only ARP/DHCP/DNS/ICMP in full and TCP SYN/FIN/RST headers; promiscuous mode and the `full` profile are explicit opt-ins that print warnings | `internal/capture/profile.go`, `internal/cli/serve.go` |
| Capture blocking the network path or growing without bound | In-memory ring bounded by bytes (64 MiB) and age (10 min); overflow drops packets and increments a visible counter; only closed-incident freeze windows are written to disk, capped at 16 MiB per incident with an honest cut note | `internal/capture/ring.go`, `window.go` |
| Privilege creep | The only privileged code is `internal/priv` (one `AF_PACKET` socket, `SO_TIMESTAMPNS`). The systemd unit bounds capabilities to `CAP_NET_RAW` only, ambient `CAP_NET_RAW` only, `RestrictAddressFamilies` includes `AF_PACKET` (and `AF_UNIX`/`AF_INET`/`AF_INET6`/`AF_NETLINK` as needed by probes), `NoNewPrivileges=true`, `ProtectSystem=strict`, `DynamicUser=yes`, `StateDirectory=lastgasp`. `open`, `export` and `lab` link no raw-socket code | `internal/service/systemd.go`, `systemd_test.go`, `TestRenderSystemdUnitHardeningContract` |

Residual risk: a process with `CAP_NET_RAW` or root can capture and alter
traffic on the host regardless of LastGasp. LastGasp's capture socket is
read-only, but the kernel does not give the daemon a way to prove that to a
sceptical auditor. Audit what is on your network; you already trust root.

### 4. Redaction (`internal/capture/redact.go`, `internal/bundle/redact.go`)

The promise: a redacted bundle contains none of the known secrets — MACs,
internal IPs, IPv6 addresses, DNS names, SSID/host/Wi-Fi names, and the hostname
from the manifest.

- One `Redactor` table is shared by capture and text so the same secret gets the
  same pseudonym everywhere, and the table is seeded with every address, MAC,
  DNS name and host fact found in the incident and its packets.
- **Redact first, render later:** packets are redacted and re-parsed so their
  DNS names are known; then the manifest, incident, timeline and finally the
  report are rendered from redacted data. The report is never "cleaned" after
  the fact.
- MACs become locally administered unicast `02:…` addresses with the multicast
  bit preserved; IPv4 becomes `10.x.y.z`, IPv6 `fd00::…`, names `host-<hash>`.
  DNS names are rewritten label by label in wire format, keeping packet lengths
  and protocol validity.
- Text redaction detects MAC, IPv4 and IPv6 addresses. Redacted DHCP and DHCPv6 frames retain headers and length with zeroed payloads.
- The existing leak test (in `internal/bundle` and the Linux capture lab) greps
  every entry of a redacted bundle for the known secrets and fails if any
  survive. `TestDemoBundleRedactsCleanly` does the same on the shipped example.

Residual risk: redaction is pseudonymisation. Timings, packet sizes, traffic
patterns, unredacted OUI lookups from other sources, and the incident time remain
and can be correlatable. An unredacted bundle is not safe to share with anyone
you would not give your DNS history. Documented in
[`docs/capture-ethics.md`](capture-ethics.md).

### 5. No hidden egress (`internal/audit/egress_test.go`)

LastGasp has no telemetry and no central server. The only traffic it generates
is the probes the user asked for, the loopback API and the CLI talking to that
loopback API.

- **Pure/offline packages** (`diagnose`, `bundle`, `academy`, `web`, `event`,
  `store`, `capture`, `service`, `stats`, `detect`, `schedule`) may not import
  `net`, `net/http`, `net/rpc`, `net/smtp`, `net/ssh`, `os/exec`, `plugin` or
  `syscall`, and may not call dial/request helpers. `net/netip` and `net/url`
  are value types and stay allowed.
- **`internal/cli`** may not use `http.Get/Post/Head/DefaultClient/NewRequest`
  or `net.Dial*`; every `&http.Client{}` it builds must set a `Timeout`; the API
  client targets the loopback `--addr` only. `install`/`uninstall` use
  `os/exec` for `systemctl` only.
- **`open` and `lab`** command files import no network or process-spawning
  package at all.
- **`doctor`** measures only through `internal/doctor` → `internal/probe`; the
  command file itself imports no `net`, `net/http` or `os/exec`.
- **`daemon`, `probe`, `priv`, `doctor`, `watch`** may not import `net/http`;
  `internal/api` (the server) may use `net/http` but may not call out or dial.
- A source scan forbids telemetry/analytics/update-check hosts in Go and web
  sources; a scan of `web/src` forbids external runtime URLs (`http://`,
  `https://`, CDN hosts).

Residual risk: the probe packages legitimately contact the gateway, the
configured and public resolvers, the built-in public TCP targets (`1.1.1.1:443`,
`8.8.8.8:443`) and any `--target`/`--app-target` the user supplies — that is the
measurement, not egress of collected data. A future change could hide data in
probe payloads; the AST rules cannot detect steganography, so probe code is
reviewed with that in mind.

### 6. Supply chain (`internal/audit/deps_test.go`, `docs/dependencies.md`)

- Every Go module in the build list (`go list -m all`) is audited, including test-only
  modules of dependencies: if the module cache lacks any of them the test runs
  `go mod download all` first, and a module still missing is a failure rather than a
  skip. The module's own license file is read and classified by text, and the detected
  license must be on the allowlist (Apache-2.0, MIT, BSD-2-Clause, BSD-3-Clause, ISC,
  MPL-2.0, Unlicense, CC0-1.0). Missing, unknown or non-allowlisted licenses fail the
  test.
- `docs/dependencies.md` is generated from `go list -m -json all` (48 modules) and a test
  fails if the committed table drifts.
- The frontend has a committed lockfile (`web/package-lock.json`), `npm ci` in
  CI, is built and embedded at release time, and serves no third-party runtime
  code from the network (React and uPlot are MIT, bundled into `web/dist`).
- Fuzz smoke runs in CI on every push so parser regressions surface early.

Residual risk: license classification is a text heuristic on the module's
primary license file; a module with a non-standard file name or a dual-license
text could be misread, and transitive non-Go assets (e.g. embedded data files)
are not covered. New or upgraded dependencies still need a human eye on their
provenance.

### 7. Local data at rest (`internal/store`, `internal/service`)

- The database and evidence files are **not encrypted**. They are protected by
  filesystem permissions: the packaged service runs with `DynamicUser=yes`,
  `StateDirectory=lastgasp` (mode 0750, owned by the dynamic user) and
  `ProtectSystem=strict`, so the data lives under `/var/lib/lastgasp` and is not
  writable elsewhere. A manual run stores data wherever `--db` points, with the
  token file at mode 0600.
- The database is opened read-only for `status`/`incidents`/`show`/`export`
  fallbacks; a database written by a newer schema is refused rather than
  misread.
- Logs: the daemon logs to stderr/journal. The only place the token is printed is
  the single startup URL line.

Residual risk: anyone with root (or the service user's files) can read the
database, the frozen pcaps and the token. Disk encryption and file ACLs are the
user's responsibility. A backup or crash dump of the host includes them.

### 8. Lab and examples (`internal/academy`, `examples/`, `docs/demo.gif`)

`lastgasp lab` is pure: it evaluates embedded event slices with
`diagnose.Evaluate`, needs no root and touches no network. `examples/demo.gasp`
uses only documentation addresses/names (RFC 5737, RFC 2606, locally
administered MACs) and is regenerated deterministically by a test.

## Out of scope

- Protecting against a local root attacker or a compromised kernel.
- Encrypting the database or evidence at rest.
- Authenticating the network (ARP spoofing, rogue DHCP) — LastGasp *diagnoses*
  those conditions, it does not prevent them.
- Multi-user access control or remote access to the UI; the API is loopback-only
  by design.
- Legal compliance in the user's jurisdiction; see
  [`docs/capture-ethics.md`](capture-ethics.md).
