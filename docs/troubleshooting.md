# Troubleshooting

Problems people actually hit, and what to do about each.

## The UI says 401 or asks for a token

The web UI and the JSON routes `/v1/timeline`, `/v1/stream`,
`/v1/incidents/<id>/replay` and `/v1/incidents/<id>/bundle` require a token.
`lastgasp serve` prints the ready URL, token included, once at startup on an interactive terminal. Redirected logs show the base URL and token file location. For a service, append `?token=` and the contents of that file to the local URL in your browser.

```
lastgasp serve v1.0.0: api http://127.0.0.1:8787, ui http://127.0.0.1:8787/?token=…, db /var/lib/lastgasp/lastgasp.db
token stored in /var/lib/lastgasp/lastgasp.db.token (mode 0600)
```

- **Where is the token?** In `<db>.token`, next to the database file, mode 0600.
  For the systemd service the database is `/var/lib/lastgasp/lastgasp.db`, so
  the token is `/var/lib/lastgasp/lastgasp.db.token`.
- **What does the UI do with it?** If you open `/?token=…` it remembers the token
  in the browser's local storage for this origin and uses a bearer header for requests and exports. EventSource uses the token in the SSE query string. If a screen shows a "paste your token" form, paste the hex token from
  the file.
- **Fixed token:** `lastgasp serve --ui-token <value>` or `--ui-token` in the
  unit. The effective token is always written to `<db>.token` so a reload still
  works.
- **CLI commands** (`status`, `incidents`, `show`) talk to the legacy `/v1/*`
  JSON endpoints, which stay token-free on loopback.
- **Use `curl`?** Either `-H "Authorization: Bearer <token>"`, or
  `-H "X-LastGasp-Token: <token>"`, or `?token=<token>`.

## The browser gets 403

In UI mode the server rejects requests whose `Host` header is not loopback
(`127.0.0.1`, `localhost`, `[::1]`, any `127.x`) and requests that carry an
`Origin` header from a non-loopback origin. This is the DNS-rebinding and CSRF
defence, not a bug. Open `http://127.0.0.1:<port>/…` (or `localhost` /
`[::1]`) — not a LAN IP, not a hostname, not through a reverse proxy that
rewrites `Host`.

## `serve`: address already in use

Default is `127.0.0.1:8787`. Another copy of `lastgasp serve` (or something
else) is bound there. Check:

```sh
ss -ltnp 'sport = :8787'
systemctl status lastgasp
```

Either stop the other process or start with `--addr 127.0.0.1:8788` (and use
the same `--addr` for `status` / `incidents` / `show`, or pass `--db`).

## `lastgasp status` cannot reach the daemon

`status` tries the live API at `--addr` (default `http://127.0.0.1:8787`) and
falls back to a read-only open of `--db` when the API is not running. If both
fail you get a `serve is not running` style error and exit 3. Pass the same
`--db` the service uses (default `/var/lib/lastgasp/lastgasp.db` for the
packaged unit; `~/.local/share/lastgasp/lastgasp.db`-style per-user path when
run by hand), or check the service with `systemctl status lastgasp`.

## Capture permission denied / `operation not permitted`

Capture and ICMP probes need `CAP_NET_RAW` (root in a terminal has it).

- **Running by hand:** `sudo lastgasp serve --capture …`, or give the binary only
  that capability:
  ```sh
  sudo setcap cap_net_raw+ep /usr/local/bin/lastgasp
  ```
  (A `setcap` binary loses it on every upgrade; re-apply, or use the systemd
  service, which gets the capability from the unit.)
- **Installed service:** `lastgasp install` writes a unit with
  `AmbientCapabilities=CAP_NET_RAW` and
  `CapabilityBoundingSet=CAP_NET_RAW`, `RestrictAddressFamilies` includes
  `AF_PACKET`, and `--capture` adds the flag to `ExecStart`. Without root you
  can still run `lastgasp doctor --no-icmp`, `lastgasp open`, and
  `lastgasp lab`.

## "No packets captured" / the capture block is disabled

- Capture is off unless `--capture` was passed to `serve` (or
  `install --capture`). `lastgasp status --json` shows a `capture` block with
  `enabled: true/false`.
- If it is enabled but `kept` stays zero, the profile or the interface may be
  wrong: `--capture-iface` defaults to the default-route interface; the
  `minimal` profile drops everything except ARP, DHCP, DNS, ICMP/ICMPv6 and
  TCP SYN/FIN/RST. Idle machines may genuinely have none of those; try
  `ping -c1 <gateway>` or `dig example.com`.
- Evidence is written **when an incident closes and freezes its window**, not
  before. A running incident has no pcapng file yet.
- If the ring no longer reaches back to `StartedAt`, the evidence note says so;
  a long incident whose window exceeds the per-window cap keeps head and tail
  and records the cut (`truncated`, `cut_note`).

## "Coverage gap" in a verdict or on the timeline

A coverage gap means the recorder has no proof it was watching for some stretch
of the incident window: the service was stopped, crashed, was suspended, the
clock jumped, or watch rows show `Watching=false` or an `EndedAt` before the
window ends. The rules then refuse to claim `healthy` or a clean recovery and
return `unknown` / `coverage_gap: true` instead. It is honest, not a
malfunction. Check `journalctl -u lastgasp` around the gap for restarts,
suspend/resume or OOM kills.

## `lastgasp open` refuses a bundle

The reader treats bundles as hostile input and refuses anything malformed:

- `not a LastGasp bundle` / unknown `format`: the zip is not a
  `lastgasp.bundle.v1` bundle.
- `entry ... too large` / `compression ratio`: the per-file limit (64 MiB), the
  total limit (256 MiB) or the ratio limit (1000) tripped — a zip bomb guard.
- `hash mismatch` / `manifest ...`: an entry was modified after export or the
  manifest names a different incident.
- `no such file`: check the path; `.gasp` bundles are zip files and can be
  inspected with `unzip -l`.

Exit code is 3 for every usage or environment error. If the bundle genuinely
came from `lastgasp export` and still fails, keep the file and report it — a
bundle failing the reader is a bug.

## The web UI is blank or the old version after an upgrade

The release binary embeds `web/dist`; there is no separate static directory to
deploy and nothing is fetched from the internet (CSP `default-src 'self'`). A
blank page with `--no-ui` is expected: that flag serves the JSON API only. After
upgrading the binary, hard-refresh the page (assets are cache-busted by content
hash in their filenames, `index.html` is `no-store`). Check the browser console
and the server's stderr for 401/403 responses.

## systemd service problems

```sh
systemctl status lastgasp
journalctl -u lastgasp -n 100 --no-pager
lastgasp install --dry-run --capture      # see the exact unit before writing it
```

- The unit runs with `DynamicUser=yes`, `StateDirectory=lastgasp`,
  `ProtectSystem=strict`, `NoNewPrivileges=true`,
  `CapabilityBoundingSet=CAP_NET_RAW`, `AmbientCapabilities=CAP_NET_RAW`. The
  database lives in `/var/lib/lastgasp/` and the token in
  `/var/lib/lastgasp/lastgasp.db.token`.
- `lastgasp uninstall` stops and removes the unit but keeps recorded data. Use
  `--dry-run` first.
- If the service starts but the UI asks for a token, read
  `/var/lib/lastgasp/lastgasp.db.token` (it is owned by the dynamic service
  user; root can read it).

## Windows and macOS

On Windows check `lastgasp status` and `Get-Service npcap`. If capture is
enabled but stopped, read `capture.last_error` and check the selected adapter,
the driver and the permissions of the recorder account. The service uses
`NT SERVICE\LastGasp`. A desktop user who can capture may have different
permissions. See the [Windows capture setup](../README.md#windows-packet-capture).
Health probes and offline replay work without the driver. macOS supports
offline replay and training. Netlink and systemd are Linux features.

## Raspberry Pi / arm64

Release tarballs and packages are built for `linux/arm64` as well as
`linux/amd64`; the binary is static (`CGO_ENABLED=0`) and the SQLite driver is
pure Go, so there is nothing to install on the Pi. If `status` shows slow
writes on an SD card, keep the database and evidence on the fastest storage you
have and remember the 64 MiB ring is in memory, so plan RAM accordingly
(1 GB Pi is fine; use `--capture-ring-bytes` to shrink it if needed).
