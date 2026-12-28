<p align="center">
  <img src="docs/banner.svg" alt="LastGasp — network flight recorder" width="100%">
</p>

# LastGasp

**Even silence leaves evidence.**

[![CI](https://github.com/THRABDOU/lastgasp/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/THRABDOU/lastgasp/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-8B00FF.svg)](LICENSE)

LastGasp is a local network flight recorder for Linux and Windows. It continuously observes six layers of connectivity, identifies likely causes of outages, and preserves the evidence needed to investigate them later. An optional rolling packet capture retains traffic around incidents, while a self-contained `.gasp` bundle makes an incident portable and replayable offline.

[Live quick start](#quick-start) · [Offline demo](#replay-a-recorded-outage) · [Dashboard](#dashboard) · [Installation](#installation) · [Recording and configuration](#recording-and-configuration) · [Storage and power-loss recovery](#storage-and-power-loss-recovery) · [Incident workflow](#incident-workflow) · [Command reference](#command-reference) · [Project status](#project-status)

## Quick start

Monitor your own Linux machine and verify that LastGasp records a real outage. You need [Go 1.27.5 or newer](#requirements). The dashboard is built in. You don't need Node.js, a demo file or a timestamp.

### 1. Build LastGasp

If the repository is already in `~/Documents/lastgasp`, skip the clone.

```sh
git clone https://github.com/THRABDOU/lastgasp.git ~/Documents/lastgasp
```

```sh
cd ~/Documents/lastgasp
go build -o lastgasp ./cmd/lastgasp
```

### 2. Check your current network health

```sh
sudo ./lastgasp doctor
```

This runs a one-time check. Start the recorder next to keep a history.

### 3. Start live monitoring

Use packet capture only on a machine and network you're authorized to monitor. For [monitoring without root or packet capture](#run-the-recorder-in-a-terminal), use `--no-icmp` and omit `--capture`.

```sh
sudo ./lastgasp serve \
  --db ./lastgasp.db \
  --capture \
  --app-target example.com:443
```

Leave this terminal running. LastGasp checks six layers on your machine.

| Layer | What LastGasp checks |
| --- | --- |
| Link | Is the network interface connected? |
| Address | Does it have an IP address? |
| Gateway | Can it reach the local router? |
| Internet | Can it connect to external TCP targets? |
| DNS | Can it resolve domain names? |
| Application | Can it open a TCP connection to the host and port you chose? |

**Choose an application endpoint you rely on.** Replace `example.com:443` with its host and port. LastGasp tries that connection every 30 seconds by default. Repeat `--app-target` for more endpoints. A successful connection doesn't verify a page load or login.

**Packet capture runs independently.** The app target never filters the capture. By default, `--capture` saves selected diagnostic traffic such as DNS, DHCP and TCP connection headers. See [exactly which packets are kept](#enable-packet-evidence).

To capture complete packets on the default-route interface without probing a specific app, use this command **instead**. The application layer will show as unknown. Full packets can contain sensitive data, so keep the session short.

```sh
sudo ./lastgasp serve \
  --db ./lastgasp.db \
  --capture \
  --capture-profile full
```

Neither profile identifies which process owns a connection, tracks bandwidth per app or decrypts HTTPS. The rolling buffer holds up to 64 MiB or 10 minutes of traffic, whichever limit comes first. When an incident closes, LastGasp saves available packets around it under `./evidence/`.

### 4. Open the dashboard

Open the **UI link** printed in the first terminal. It starts with `http://127.0.0.1:8787/?token=`. Keep the link private. If you lose it, retrieve the token from the repository directory and append it after `?token=`.

```sh
sudo cat ./lastgasp.db.token
```

On **Now**, check the recorder status, last update and layer results.

Keep `lastgasp.db*` (including the dashboard token) and `evidence/` out of Git. The repository does not ignore these files automatically.

### 5. Verify recording in a second terminal

```sh
cd ~/Documents/lastgasp
./lastgasp status
./lastgasp incidents
```

Watch the counters update every three seconds.

```sh
watch -n 3 './lastgasp status'
```

Look for `"source": "daemon"`, `"daemon_running": true` and increasing probe counts. An empty incident list is normal before a failure. If the source is `db`, you're reading stored history. Check that the first terminal is still running.

Press **Ctrl+C** in the second terminal to stop watching. The recorder keeps running.

### 6. Test a real outage

Only do this locally when it's safe to interrupt connectivity. Disconnecting Wi-Fi can drop an SSH session or interrupt a transfer.

1. Record for two minutes with Wi-Fi connected.
2. Disconnect Wi-Fi for 30 seconds, then reconnect.
3. Wait for **Now** to show recovery.
4. Open **Timeline** and look for the interruption. Select the incident, if detected, to inspect the diagnosis and packet evidence in **Incident**.

Press **Ctrl+C** in the first terminal to stop recording cleanly. LastGasp timestamps observations automatically and saves history in `./lastgasp.db`. Repeat the same recorder command to continue that history. Because you ran it with `sudo`, you may need `sudo` to read the files offline.

```sh
sudo ./lastgasp status --offline --db ./lastgasp.db
sudo ./lastgasp incidents --offline --db ./lastgasp.db
```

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

### Using the dashboard

1. On **Now**, check the recorder status and last update before interpreting the verdict. Inspect the six layer rows, the evidence available for each layer and the recent incident list.
2. Select **Timeline** to follow the last 1 hour, 6 hours, 24 hours or 7 days. The ladder updates automatically while the tab is visible. Hover over a track for details. Click a moment or use the keyboard time selector to hold the view there. Select **Resume live** to catch up. Hatched areas identify unavailable coverage.
3. Select an incident marker or entry to open its saved diagnosis. Compare the confidence, evidence and next step with the incident timeline.
4. In **Incident**, use the time slider to inspect layer states and packets around a chosen moment. Select the full or redacted bundle button when you want to keep a standalone copy.

MEDUSA uses solid purple filaments for responding layers, amber for suspect or degraded layers, interrupted red filaments for failures and dim dashed filaments for unknown observations. Read the textual layer states and the verdict for the precise interpretation. The moving particles are decorative. Use **Pause motion** to stop the animation manually.

## Features

- **Continuous monitoring** of link, address, gateway, Internet, DNS and application connectivity, with bounded probe budgets and configurable targets.
- **Explainable incident diagnosis** using deterministic rules, confidence levels, evidence references and practical next steps.
- **Persistent history** in SQLite with coverage tracking. Graceful shutdown and suspend/resume record coverage gaps. Abrupt power loss has additional [recovery limitations](#storage-and-power-loss-recovery).
- **Optional packet capture** with a bounded memory ring and incident-specific pcapng evidence.
- **Portable evidence** in versioned, integrity-checked `.gasp` archives, including a printable offline HTML report.
- **Rootless training and replay** using sample scenarios and the same diagnosis engine as the recorder.

## Installation

### Requirements

| Requirement | Details |
| --- | --- |
| Operating system | Linux AMD64 or ARM64 for the recorder. Desktop preview on Linux AMD64 and Windows x64. |
| Go | 1.27.5 or newer, to build from source |
| Node.js | 22 or newer for rebuilding the dashboard only |
| systemd | Required for service installation and automatic startup; foreground recording works without it |
| Privileges | Ordinary user for offline replay, training and TCP/DNS probes. Raw packet capture and ICMP may require `CAP_NET_RAW` or root. |
| Storage | A writable local directory with room for history, evidence files and the SQLite write-ahead log |

The Linux recorder supports netlink, systemd and optional AF_PACKET capture. The Windows preview uses IP Helper polling, a Windows Service and optional Npcap capture. Health monitoring and offline replay work without Npcap. Build from source while the public release checks are in progress.

### Desktop preview

The [desktop build and service instructions](handoff.md#desktop-shell-v05) cover WebView2 on Windows and GTK 3 with WebKitGTK 4.1 on Linux. Run the recorder with `serve --control` under the same account, then open the desktop. Settings includes a review step before saving machine-wide changes. Restart the recorder to load them. Closing the window leaves recording active.

For service deployment, see the [Linux package instructions](handoff.md#linux-packaging-v07) and [Windows service instructions](handoff.md#windows-recorder-v08). The [release checklist](docs/desktop-roadmap.md#release-checks) tracks hardware validation and signing.

### Build the executable

```sh
CGO_ENABLED=0 go build -trimpath -o lastgasp ./cmd/lastgasp
./lastgasp version
./lastgasp doctor --no-icmp
```

The resulting binary includes the dashboard. Node.js is only needed when developing or rebuilding the frontend.

### Run the recorder in a terminal

For a session without root privileges, choose a writable database path. If you ran the quick start with `sudo`, use a separate file such as `./lastgasp-user.db` and stop the first recorder before reusing its port.

```sh
./lastgasp serve --db ./lastgasp.db --no-icmp
```

Open the URL printed by the interactive terminal at startup. The default address is `http://127.0.0.1:8787/`, and the access token is stored in `lastgasp.db.token`. Keep the token private.

The recorder continuously writes observations to the specified database, even when nobody has the dashboard open. Press Ctrl+C for an orderly shutdown. Run the same command again with the same database path to continue using the recorded history.

If port 8787 is already occupied, choose a different loopback port:

```sh
./lastgasp serve --db ./lastgasp.db --addr 127.0.0.1:8788 --no-icmp
```

Use the matching address with `status`, `incidents` and `show`. These commands prefer the live API before falling back to the supplied database.

### Install as an always-on system service

```sh
sudo install -m 0755 lastgasp /usr/local/bin/lastgasp
sudo /usr/local/bin/lastgasp install --dry-run
sudo /usr/local/bin/lastgasp install
```

The service installer enables automatic startup at boot and starts the recorder. The unit uses a dynamic service user, automatic restart after failure, a dedicated state directory and restricted capabilities.

To enable optional packet collection at installation time, use the following command on a machine and network you are authorized to monitor. The service grants `CAP_NET_RAW` for raw sockets.

```sh
sudo /usr/local/bin/lastgasp install --capture
```

Use either the normal installation command or the capture-enabled command when setting up the service. If you regenerate the unit of an already-running service, restart it to apply the updated capture setting.

```sh
sudo systemctl restart lastgasp
systemctl status lastgasp
sudo journalctl -u lastgasp -n 50 --no-pager
```

The service stores its database and UI token under `/var/lib/lastgasp/`. Retrieve the private token locally with `sudo cat /var/lib/lastgasp/lastgasp.db.token`. Open `http://127.0.0.1:8787/?token=YOUR_TOKEN` in your browser, substituting the value.

For a headless Linux machine you already administer over SSH, forward the recorder's loopback port to your own computer:

```sh
ssh -N -L 127.0.0.1:18787:127.0.0.1:8787 user@your-linux-host
```

While that SSH connection is open, use `http://127.0.0.1:18787/?token=YOUR_TOKEN` in your local browser. Obtain the token from the recorder host through your authorized SSH session.

### Stop, start and remove the service

```sh
sudo systemctl stop lastgasp
sudo systemctl start lastgasp
sudo systemctl restart lastgasp
```

To remove the service and its automatic startup:

```sh
sudo lastgasp uninstall --dry-run
sudo lastgasp uninstall
```

Uninstall preserves the database and recorded evidence. If you later reinstall with the same data path, LastGasp can reopen the existing database.

## Recording and configuration

### What the recorder observes

The recorder watches changes to the local network and performs scheduled probes. The diagnosis engine evaluates the available observations across these layers.

| Layer | Observation | Default cadence |
| --- | --- | --- |
| Link | Interface state and carrier | Host snapshots every 2 seconds and Linux watcher events |
| Address | Local address configuration | Host snapshots and watcher events |
| Gateway | Local router reachability | ICMP every 2 seconds when available |
| Internet | TCP connectivity to external targets | Every 5 seconds |
| DNS | Resolution through configured and public resolvers | Every 10 seconds |
| App | TCP reachability of an explicitly configured application target | Every 30 seconds, when configured |

The default Internet targets are `1.1.1.1:443` and `8.8.8.8:443`. The public DNS resolver is `1.1.1.1` and the default probe name is `example.com`. These are actual diagnostic network requests. Active probes are bounded by a default budget of 240 probes per minute and two concurrent probes per layer cycle. Probe cadence can change in response to recorded conditions.

Application monitoring is opt-in. An unobserved layer stays unknown. A TCP connection to an application port tests reachability, while HTTP status, response content and authenticated workflows require other evidence.

### Customize the recorder

For a foreground recorder, choose your own interface, target addresses, DNS resolver and application endpoint:

```sh
./lastgasp serve --db ./lastgasp.db \
  --target 1.1.1.1:443 --target 8.8.8.8:443 \
  --public-dns 1.1.1.1 --dns-name example.com \
  --app-target example.com:443 --no-icmp
```

Replace the targets with endpoints that make sense for the network you are troubleshooting. Use `--iface` with your interface name, such as `eth0`, to pin observations to that interface. By default the recorder follows the default-route interface.

| `serve` option | Default | Purpose |
| --- | --- | --- |
| `--config` | `/etc/lastgasp/config.toml` on Linux | Optional saved settings |
| `--db` | `/var/lib/lastgasp/lastgasp.db` on Linux, unless `LASTGASP_DB` is set | Persistent database path |
| `--addr` | `127.0.0.1:8787` | Loopback HTTP API and dashboard |
| `--iface` | Default-route interface | Interface to diagnose |
| `--target` | Two public TCP targets | Internet probe destination, repeatable |
| `--app-target` | Unset | Application TCP target, repeatable |
| `--public-dns` / `--dns-name` | `1.1.1.1` / `example.com` | Comparison resolver and DNS query |
| `--timeout` | `1s` | Per-probe timeout |
| `--monitor-interval` | `2s` | Host state polling interval |
| `--gateway-interval` | `2s` | Gateway probe interval |
| `--internet-interval` | `5s` | Internet probe interval |
| `--dns-interval` | `10s` | DNS probe interval |
| `--app-interval` | `30s` | Application probe interval |
| `--budget` / `--parallel` | `240` / `2` | Probe budget per minute and layer concurrency |
| `--no-icmp` | Off | Skip raw ICMP echo probes |
| `--capture` | Off | Enable the optional flight recorder |
| `--capture-iface` | Monitored interface | Pin packet capture to one named adapter |
| `--capture-profile` | `minimal` | Select the capture profile |
| `--capture-ring-bytes` | `67108864` (64 MiB) | Packet ring byte limit |
| `--capture-ring-age` | `10m` | Maximum RAM ring age |
| `--capture-after` | `2m` | Follow-up period after incident closure before saving evidence |
| `--control` | Off | Allow the local desktop client to discover the dashboard through a private socket or named pipe. Requires the UI. |
| `--capture-disk-bytes` | `0` (off) | Optional rolling pcapng budget in bytes |
| `--capture-segment-bytes` | Up to 16 MiB | Maximum size of one rolling segment in bytes |
| `--capture-dir` | `evidence/` next to the DB | Location of frozen pcapng files |
| `--capture-promiscuous` | Off | Optional promiscuous capture for an authorized test network |
| `--ui-token` | Generate or reuse token file | Custom private access token |
| `--no-ui` | Off | Serve the legacy read-only JSON API without the dashboard |

Use `lastgasp serve --help` for the current option list.

### Save and check recorder settings

LastGasp reads `/etc/lastgasp/config.toml` on Linux and `%ProgramData%\LastGasp\config.toml` on Windows. A missing default file leaves the built-in settings in effect. Use `--config` to select a specific file. If that file is missing or malformed, the command fails before opening the database.

For example, save this as `recorder.toml` to set the probe timeout and a packet buffer limit while keeping capture off.

```toml
preset = "balanced"
timeout = "1500ms"
capture_ring_bytes = "96 MiB"
capture = false
```

```sh
./lastgasp config validate --config ./recorder.toml
./lastgasp config show --config ./recorder.toml
./lastgasp serve --config ./recorder.toml
```

The two `config` commands check settings without starting the recorder. The display excludes dashboard tokens. Use the same `--config` path with `status`, `incidents`, `show` and `export` to find the configured database.

Settings apply in this order, with later values taking priority.

1. Built-in defaults, including a 64 MiB packet ring.
2. The optional preset. `lightweight`, `balanced` and `advanced` set the packet ring to 32, 128 and 256 MiB respectively. `custom` starts with the built-in limits.
3. Saved values such as `capture_ring_bytes`, which accepts an integer byte count or a quoted size in B, KiB, MiB or GiB. Use quoted durations such as `"10m"`.
4. `LASTGASP_DB` for the database path.
5. Explicit flags, including `--capture=false`. Repeated `--target` or `--app-target` flags replace the corresponding saved list.

Packet capture requires `capture = true` or `--capture`. Presets currently set only the RAM limit. The installed systemd unit passes explicit `--db` and `--addr` flags, so those values take priority over the file. The service must be able to read the default file at startup.

### Preview and apply configuration changes

Prepare a complete replacement file, including the settings you want to keep. Add the following optional section at the end to preview raw samples and events older than 48 hours and minute rollups older than 90 days.

```toml
[retention]
raw_age = "48h"
rollup_age = "2160h"
```

```sh
./lastgasp config edit --config ./recorder.toml --from ./proposed.toml
./lastgasp config edit --config ./recorder.toml --from ./proposed.toml --apply
./lastgasp storage cleanup --config ./recorder.toml --dry-run
```

The first command previews the proposed settings and counts eligible and protected rows. Use `--from -` to read TOML from standard input. The second command validates the file again, backs up the previous working version to `recorder.toml.bak` and replaces the configuration atomically. Restart the recorder to load the new settings.

The preview uses the proposed database path, subject to `LASTGASP_DB`. Pass `--db` to inspect a different database, such as the path in the systemd unit. With `config edit`, this override applies only to the preview. For a one-time comparison, use `storage cleanup --dry-run --raw-age 72h --rollup-age 2160h`.

### Limit stored history

Saved ages are advisory by default. To remove one batch, run `storage cleanup --config ./recorder.toml --apply` after reviewing the dry run. Each transaction removes up to 512 eligible rows from each configured table. Cleanup protects open and closed incident windows, skips incomplete minute buckets and leaves incident records, captures, coverage and exports untouched. Omit an age to keep that category indefinitely.

To enable automatic cleanup, add these settings to the same `[retention]` section and restart the recorder.

```toml
enforce = true
disk_bytes = "1 GiB"
reserve_bytes = "256 MiB"
```

The recorder runs one batch at startup and once per minute. Keep at least 10 minutes of raw history for detector context. The default thresholds shown above apply only with enforcement enabled. When live SQLite pages reach the database threshold or free space reaches the reserve, the recorder pauses sample and event writes and keeps probing. It retries on the next flush. The bounded queue holds up to 50,000 observations and counts drops when full. Cleanup waits for free space above the reserve. Packet freezes also check the reserve on the evidence volume.

Use `storage status --config ./recorder.toml` to compare live SQLite pages with physical database, WAL and SHM file sizes. The database threshold is checked before each batch, so a batch can cross it. SQLite can reuse freed pages without shrinking the file. `lastgasp status` reports the pause reason and cleanup totals in `store.storage` when enforcement is enabled.

### Check recorder health

The `status` command produces JSON. In a separate terminal:

```sh
./lastgasp status
./lastgasp incidents --limit 10
./lastgasp incidents --json
```

Important fields in the status response include:

| Field | Meaning |
| --- | --- |
| `source` / `daemon_running` | Whether the snapshot came from the active recorder or stored data |
| `started_at` / `uptime_s` | Current daemon session and uptime |
| `probes` | Per-layer success, failure and last-probe information |
| `coverage` | Recorded observation time and gaps, subject to the crash-recovery limitation below |
| `store.flush_errors` / `store.rows_dropped` | Storage health and lost queued observations |
| `bus.dropped` / `detector.errors` | Dropped events and incident persistence errors |
| `capture` | Capture status, ring size, frozen files, errors and kernel drops when enabled |
| `process` | CPU time, resident memory and process runtime counters when available |

The status command can read a stored database directly after the recorder is stopped:

```sh
./lastgasp status --offline --db ./lastgasp.db
./lastgasp incidents --offline --db ./lastgasp.db
```

When the recorder is installed as a service, use its actual database path and appropriate file-read permissions. The live status API is useful without opening the private database files directly.

## Storage and power-loss recovery

### Where is my history saved?

LastGasp persists network observations and incident records in SQLite throughout the recording session. This means several days of recorded history are stored on disk independently of the browser, and restarting the daemon using the same database preserves the history that reached durable storage.

| File or directory | Contents |
| --- | --- |
| `lastgasp.db` | Probe results, events, minute rollups, network identities, coverage, incident verdicts and evidence references |
| `lastgasp.db-wal` | SQLite write-ahead log, which can hold database commits awaiting checkpoint |
| `lastgasp.db-shm` | SQLite shared-memory coordination file, when present |
| `lastgasp.db.token` | Private dashboard access token |
| `evidence/*.pcapng` | Saved packet evidence from closed incidents, when capture is enabled |
| systemd journal | Operational service output, including startup and runtime errors |

The system service uses `/var/lib/lastgasp/`. A foreground recorder uses the path supplied with `--db` and the evidence directory next to it unless you set `--capture-dir`.

Probe and event writes are queued in memory and committed in database transactions approximately once per second. A failed database batch is retried within a bounded queue, and overflows are counted.

### What happens after four days of recording if the PC loses power?

**The previously persisted history remains available when the computer comes back online**, provided the underlying storage is intact. There are important distinctions between logs, finished incident files and data still held in memory.

| Data at the moment of power loss | Recovery behavior in the current version |
| --- | --- |
| Historical samples, state events and incident verdicts already on durable storage | Reopened from the same SQLite database after restart |
| Queued observations awaiting the next write | Lost with the in-memory queue |
| Recent committed SQLite transactions | Some may be rolled back following a power failure |
| Fully saved incident capture files and exported bundles | Usually remain available, subject to file durability and disk integrity |
| Capture currently being written | Can be incomplete or missing after an abrupt shutdown |
| Rolling packet buffer | RAM clears. With disk recording enabled, startup recovers complete packet blocks from interrupted segments. |
| Previously persisted incident still open at restart | Closed as `unknown`, with a restart reason and coverage-gap flag |
| Time when the computer had no power | Unobserved by the recorder |

The database uses SQLite WAL mode with `synchronous=NORMAL`. WAL provides consistency across crashes, but this configuration can lose recent committed transactions during sudden power loss. Although writes are batched every second, the current configuration gives no guaranteed one-second upper bound on data loss. See [SQLite's synchronous settings](https://sqlite.org/pragma.html#pragma_synchronous).

After an abrupt stop, startup closes the previous watching interval at its last stored sample or event. If the interval contains neither, it closes at its start. The recorder marks the time until restart as a coverage gap. This is a conservative estimate of downtime. The [rolling disk writer](#enable-rolling-disk-capture) still needs power-loss testing on hardware.

### Recover recording after a restart

The installed and enabled systemd service starts automatically when Linux boots. Check that it is running and has reopened the original database:

```sh
systemctl status lastgasp
sudo journalctl -u lastgasp -b -n 50 --no-pager
lastgasp status
lastgasp incidents
```

For manual recording, restart the process with the same `--db` and capture options. To inspect saved data before restarting a manually operated daemon:

```sh
./lastgasp status --offline --db ./lastgasp.db
./lastgasp incidents --offline --db ./lastgasp.db
```

Keep the database and its associated WAL files together. The database file alone may lack transactions that still reside in the WAL. Avoid manually deleting or moving SQLite sidecar files after a crash.

### How much disk space does LastGasp use?

The packet buffer is bounded in memory to 64 MiB or ten minutes by default. Closed-incident packet selections have a default 16 MiB cap on retained frame bytes, with pcapng container overhead in addition. Longer or older incident windows can have missing packets or a truncation note.

Probe history, minute rollups and incidents accumulate in SQLite. Optional [retention limits](#limit-stored-history) cover raw observations and rollups. Incident records and saved packet evidence remain protected, so monitor their growth separately.

```sh
sudo du -sh /var/lib/lastgasp
df -h /var/lib/lastgasp
```

For a manual session, inspect the actual database and evidence directory instead. The timeline UI supports views up to seven days, independently of the amount of history stored on disk.

### Back up recorded data

The simplest consistent backup is a copy of the entire data directory with the recorder stopped. This preserves history and associated evidence as a unit. For the installed Linux service:

```sh
backup="$HOME/lastgasp-backup-$(date +%Y%m%d-%H%M%S).tar.gz"
sudo systemctl stop lastgasp
sudo sh -c 'umask 077; tar -C /var/lib/lastgasp -czf "$1" .' sh "$backup"
sudo systemctl start lastgasp
sudo tar -tzf "$backup"
```

Check that the archive was created successfully before relying on it. The brief service stop produces a recording gap. For foreground recording, stop the process cleanly and back up its database and evidence files together. Include a separately configured capture directory if applicable.

Backups contain the private UI token and may contain original network identifiers and captured traffic. Store them with restricted access. For sharing a single incident, export and review a redacted bundle instead.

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

### Understand the verdict

The verdict identifies a likely failed layer using timestamped observations. It includes a confidence level, evidence references, the layers that can be ruled out, and a suggested next step.

| Verdict status | Interpretation |
| --- | --- |
| `healthy` | Available evidence supports a working network within the observed scope |
| `degraded` | Observations indicate degraded connectivity or performance |
| `broken` | The rules have sufficient evidence of a failed layer |
| `unknown` | The available observations are insufficient to make a reliable diagnosis |

One recorder has one network viewpoint. A silent upstream connection can have several causes. LastGasp explains the likely reason and the supporting facts, along with the confidence level and any limitations. For application reachability configure an app target, and for packet evidence enable capture before the outage occurs.

### Enable packet evidence

On Windows, see [Windows packet capture](#windows-packet-capture). The same profiles, rolling limits, evidence windows and export commands apply on both systems.

To run a temporary capture-enabled recorder, start it on Linux on a network you are authorized to monitor:

```sh
sudo ./lastgasp serve --capture --capture-profile minimal \
  --db ./lastgasp-capture.db --addr 127.0.0.1:8789
```

The capture buffer retains recent traffic in memory. After an incident closes, the recorder waits for the follow-up window before saving the pcapng file. The default window includes up to two minutes before the failure and two minutes after closure. A graceful stop saves available traffic and marks a shortened follow-up.

The minimal capture profile intentionally limits packet collection:

| Protocol | Data retained |
| --- | --- |
| ARP | Full frame |
| DHCP and DHCPv6 | Full frame |
| DNS | Full matching frames, including names and answers |
| ICMP and ICMPv6 | Full frame |
| TCP | SYN, FIN and RST headers |
| Other traffic | Filtered out by the minimal profile |

The opt-in `full` profile captures substantially more traffic, including payloads. Use it only for short, deliberately scoped sessions with authorization. See [capture ethics](docs/capture-ethics.md).

### Windows packet capture

Capture is off by default. Install a compatible x64 [Npcap](https://npcap.com/) separately if you have permission to use it. LastGasp does not ship, download or install the driver. The recorder checks the Windows system directory for an Npcap library and verifies its identity and required functions. A compatible DLL does not guarantee that the driver can open an adapter.

For a foreground session on an authorized network, use the friendly adapter name shown by `Get-NetAdapter`. Use a separate database and a free loopback port.

```powershell
.\lastgasp.exe serve --capture --capture-profile minimal --capture-iface "Ethernet" --no-icmp --db .\capture-test.db --addr 127.0.0.1:8789
```

For the service, open **Settings**, select **Diagnostic packets** or **Full packets**, choose the capture adapter, confirm consent and review the TOML. Save with permission to edit `%ProgramData%\LastGasp\config.toml`. From an elevated terminal restart with `lastgasp service stop` and `lastgasp service start`. The equivalent CLI preview is `lastgasp setup --mode minimal --consent`. Add `--apply` to save. The service runs as `NT SERVICE\LastGasp`, which needs capture access independently of the desktop account.

Check `lastgasp status` for `capture.running`, `capture.interface`, `capture.last_error` and `capture.ring`. Use `--addr 127.0.0.1:8789` for the foreground example. Missing Npcap, driver errors or denied access leave health monitoring active. A pinned adapter waits for that adapter to return. With no pin, capture follows the monitored interface. The recorder retries failed opens and reopens after a detected resume.

Windows capture accepts Ethernet-format frames from supported adapters, including ordinary Wi-Fi in Ethernet mode. Loopback, raw 802.11 monitor mode and non-Ethernet links are unsupported. Npcap timestamps use microseconds. Frames truncated by the 65,535-byte snapshot limit are rejected. Offloads and driver buffering can affect the observed frames. Verify live capture on your network before relying on packet evidence. [Windows verification checklist](docs/release-roadmap.md#windows-npcap-verification)

### Enable rolling disk capture

The RAM ring is the default. To retain filtered packets on disk between incidents, explicitly enable capture and set a separate disk budget. This example uses a 2 GiB budget and 16 MiB files.

```toml
capture = true
capture_profile = "minimal"
rolling_disk = "2 GiB"
segment_size = "16 MiB"
```

The equivalent flags are `--capture --capture-disk-bytes 2147483648 --capture-segment-bytes 16777216`. Segment sizes range from 64 KiB to 64 MiB and must fit the budget. A preset alone never starts capture. Set `rolling_disk = 0` and omit `segment_size` to return to RAM-only capture.

The worker writes pcapng files under `evidence/rolling/` next to the database, or under `rolling/` in the configured capture directory. It syncs dirty data every five seconds and seals segments on rotation or shutdown. Startup rebuilds the index and recovers complete packets from interrupted `.part` files. The sync interval is a target. A sudden power loss can still lose queued or unsynced packets.

The disk budget covers rolling files. Saved incident files and exports have separate storage needs. Rotation skips segments needed by open incidents or incidents awaiting saved evidence. If protected files fill the budget or the filesystem reserve is reached, the writer counts dropped packets while the RAM ring and health checks continue. Inspect `capture.disk` in `lastgasp status` for usage, drops, recovered segments, the last sync and errors.

### Export a full or redacted incident

In the Incident view, use the bundle download buttons to export evidence. From the terminal, list incident IDs first and substitute the ID of a recorded incident in the commands below:

```sh
./lastgasp incidents --addr 127.0.0.1:8789
incident_id='REPLACE_WITH_INCIDENT_ID'
sudo ./lastgasp export "$incident_id" --db ./lastgasp-capture.db --out case.gasp
sudo ./lastgasp export "$incident_id" --db ./lastgasp-capture.db --redact --out case-redacted.gasp
```

The export command reads the database and any saved capture files directly. On a root-owned capture directory, run it with appropriate read permissions. If root created the exported bundle, grant your own test-user account read access before opening a copy offline. A bundle can be exported without packet capture, in which case it contains the available event and verdict evidence.

### What's inside a .gasp bundle?

A `.gasp` file is a ZIP archive in the versioned `lastgasp.bundle.v1` format.

| Entry | Content |
| --- | --- |
| `manifest.json` | Bundle version, recorder information, redaction status and per-file SHA-256 hashes |
| `incident.json` | Incident timestamps, phase, verdict, confidence and evidence references |
| `events.jsonl` | Timestamped events and observations used for replay |
| `capture.pcapng` | Optional incident packet capture |
| `report.html` | Self-contained, printable incident report |

The reader checks format, entry names, sizes and hashes, and rejects malformed or oversized archives. A hash can establish consistency with the manifest, and authenticating the sender requires separate trust.

### Replay and inspect evidence offline

Copy an exported bundle to a machine with LastGasp available. The replay functions require neither the original database nor network connectivity.

```sh
./lastgasp open case-redacted.gasp
./lastgasp open case-redacted.gasp --at 5s --window 30s --packets
./lastgasp open case-redacted.gasp --json
./lastgasp open case-redacted.gasp --html report.html
```

The `--at` flag accepts seconds after the start of the evidence timeline or an RFC3339 timestamp, such as `2026-12-01T03:12:05Z`. When you specify a time, the output includes layer states and nearby packet summaries. Open the generated `report.html` in a browser or print it to PDF.

For a bundle that contains packet evidence, use Wireshark to inspect the pcapng file:

```sh
unzip -l case-redacted.gasp
unzip -p case-redacted.gasp capture.pcapng > case-redacted.pcapng
wireshark case-redacted.pcapng
```

ARP, DNS, ICMP and TCP handshake filters are useful for relating the capture to the verdict. Inspect the report and the capture together, using the actual incident timestamps.

## Command reference

Run `./lastgasp --help` from a local build or `lastgasp --help` after installing the binary.

| Command | Use |
| --- | --- |
| `doctor` | One-shot diagnosis of link, address, gateway, Internet and DNS |
| `serve` | Start continuous recording, optional capture and the local API/dashboard |
| `config show` / `config validate` | Inspect or check the effective recorder settings without starting it |
| `config edit --from FILE` | Preview a replacement TOML file and save it with `--apply` |
| `storage cleanup --dry-run` | Count history eligible for future cleanup and rows protected by incidents |
| `storage cleanup --apply` | Remove one bounded batch of eligible history |
| `storage status` | Measure SQLite usage, database files and free disk space |
| `status` | Inspect live recorder or stored database health as JSON |
| `incidents` | List recorded incidents |
| `show <incident-id>` | Read one incident and its verdict |
| `export <incident-id>` | Write a portable incident bundle, optionally redacted |
| `open <bundle.gasp>` | Replay a bundle and extract an offline report |
| `lab [scenario]` | Practice diagnosing deterministic network failures offline |
| `install` | Generate, enable and start the Linux systemd service |
| `uninstall` | Stop and remove the service while retaining history |
| `version` | Display version, commit and build date |

For details on any command, append `--help`.

```sh
./lastgasp doctor --no-icmp --json
./lastgasp status --offline --db ./lastgasp.db
./lastgasp incidents --offline --db ./lastgasp.db --limit 20 --json
./lastgasp serve --help
./lastgasp open --help
```

### Exit codes for scripts

The exit status is command-specific. In particular, `doctor` uses:

| Code | Meaning |
| --- | --- |
| 0 | Healthy |
| 1 | Degraded or unknown |
| 2 | Broken |
| 3 | Usage or environment error |

`lab` returns 0 for a correct answer or list operation, 1 for an incorrect answer and 3 for usage errors. Successful status, incident queries, replay and export return 0. Review the specific command's help for missing data and error codes.

### Local API and automation

The loopback API is read-only. Its endpoints support local diagnostics and front-end development.

```sh
curl -fsS http://127.0.0.1:8787/healthz
curl -fsS http://127.0.0.1:8787/v1/status
curl -fsS 'http://127.0.0.1:8787/v1/samples?limit=10'
curl -fsS 'http://127.0.0.1:8787/v1/incidents?limit=10'
```

The legacy local JSON routes and health endpoint remain token-free on loopback. The dashboard, timeline, stream, replay and bundle investigation routes require the local token in UI mode. Use a bearer header for protected requests:

```sh
read -rs -p 'LastGasp token: ' token
echo
curl -fsS -H "Authorization: Bearer $token" \
  http://127.0.0.1:8787/v1/timeline
unset token
```

| Route | Purpose |
| --- | --- |
| `/healthz` | API health |
| `/v1/status` | Daemon and database status |
| `/v1/samples`, `/v1/events`, `/v1/networks` | Recent recorder observations and networks |
| `/v1/coverage` | Coverage history |
| `/v1/incidents`, `/v1/incidents/<id>` | Recorded incidents and verdict |
| `/v1/timeline?since=...&until=...` | Per-layer time series and incident intervals |
| `/v1/stream` | Live server-sent status events |
| `/v1/incidents/<id>/replay?at=...` | Incident evidence at a selected timestamp |
| `/v1/incidents/<id>/bundle?redact=1` | Download of a redacted incident bundle |

The UI uses the same local API and stream. See [Phase 5](docs/phase-5.md) for endpoint schemas and constraints.

## Offline training

### Replay a recorded outage

To practice without live probes or root privileges, run the bundled demo from the repository root. The timestamp below belongs to the sample recording.

```sh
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

### Practice a diagnosis

The rootless lab mode presents a network failure scenario, the recorded evidence and a question. You can choose the likely failed layer before the diagnosis engine reveals its answer and explanation.

```sh
./lastgasp lab --list
./lastgasp lab
./lastgasp lab upstream-blackhole
```

| Scenario | Problem to investigate |
| --- | --- |
| `rogue-dhcp` | Address configuration disrupted by DHCP |
| `flapping-link` | Repeated link loss |
| `upstream-blackhole` | Gateway reachable while external paths fail |
| `dead-resolver` | DNS resolution failure |
| `dns-hijack` | Unexpected DNS responses |

The lab uses the same deterministic diagnosis rules as the recorder. It requires no live fault injection or raw-socket permissions.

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
| Recorder | Go, Linux netlink or Windows IP Helper, and scheduled network probes |
| Diagnosis | Rule-based, event-driven evaluation across six connectivity layers |
| Storage | SQLite in WAL mode with schema migrations, minute rollups and coverage tracking |
| Capture | Optional Linux AF_PACKET or Windows Npcap with shared bounded memory and disk buffers |
| Interface | React, TypeScript, Vite, uPlot and a procedural Canvas 2D renderer |
| Evidence | Versioned `.gasp` bundle with event records, hashes, report and optional pcapng |

The diagnosis engine evaluates recorded observations using pure rules, and regression fixtures verify the verdict and replay contract. The recorder stores network samples and incident evidence references, while the optional default capture ring is bounded to 64 MiB or ten minutes, whichever comes first.

For details, consult the [engineering history](docs/engineering.md), [build plan](docs/build-plan.md) and [phase 5 implementation log](docs/phase-5.md).

## Privacy

LastGasp keeps its history and evidence on the machine. It requires no cloud account and sends no telemetry. Active probes contact configured diagnostic targets at a bounded cadence. The web API binds to loopback and the protected UI and investigation endpoints require a local access token.

Packet capture is optional. Redacted exports pseudonymize addresses, MACs, hostnames and DNS names. Every verdict is limited to the observations made by one recorder, and interrupted recording leaves network history uncertain. See the [power-loss recovery limitations](#storage-and-power-loss-recovery). Bundle hashes establish file integrity against the manifest.

The database, token file and captured packet evidence reside on disk without application-level encryption. Protect the recorder's local account and files. The access token protects the UI and investigation endpoints, and local CLI-compatible routes remain accessible on loopback. The recorder provides network diagnosis from one machine; it does not decrypt packets or modify network traffic.

[Threat model](docs/threat-model.md) · [Capture ethics](docs/capture-ethics.md) · [Frequently asked questions](docs/faq.md)

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Dashboard returns 401 or requests a token | Retrieve the token from the matching database's `.token` file and use the local URL |
| Dashboard returns 403 | Use a loopback address, such as `127.0.0.1`, and confirm the browser origin |
| Address already in use | Check for a running LastGasp service or choose another loopback port with `--addr` |
| Recorder shows no packet evidence | Capture must be enabled before the outage. Check the capture interface, permissions and whether the incident has closed |
| Unknown layer | Required observations may be unavailable, a probe may be unconfigured, or recording may have been interrupted |
| Slow writes or growing disk use | Check `status` storage metrics, free space and the size of the database and capture folder |
| Old dashboard after a rebuild | Confirm the latest `web/dist` was embedded when building the executable, restart the correct binary and refresh the browser |
| Bundle hash or format error | Keep the file for investigation and obtain an intact export from the recorder |

For service errors, inspect `sudo journalctl -u lastgasp -n 50 --no-pager`. For more detailed recovery and configuration help, see [Troubleshooting](docs/troubleshooting.md).

## Development

From the repository root, run the Go tests and static checks.

```sh
go test ./...
go vet ./...
gofmt -l ./cmd ./internal ./lab ./web ./tools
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

The [v0.9 CI run](https://github.com/THRABDOU/lastgasp/actions/runs/52340303650) passed all eight jobs. It built both desktop apps, checked the Linux packages and exercised the Windows installer, service startup, upgrade and removal on a disposable runner.

The current development stage includes these outstanding limitations and release gates.

| Area | Status |
| --- | --- |
| Automated CI | Linux race tests, network lab, short soak, fuzzing, package builds and Windows installer tests passed at v0.9 |
| Full browser inspection | Visual and accessibility acceptance across all supported layouts remains open |
| Real hardware | Seven-day Pi and laptop soaks and physical network/service transitions remain open |
| Evidence validation | Windows Npcap live capture, real desktop Wireshark and real IPv6/DHCPv6 redaction validation remain open |
| Power-loss recovery | The disk writer recovers complete blocks and restart uses the last stored observation. Hardware power-loss tests and stronger transaction durability remain open. |
| Storage management | Opt-in age cleanup and low-space pauses are implemented. Hardware validation and evidence expiry remain open. |
| Independent testers | Outside-tester installation and diagnosis evaluation remains open |
| Publication | Final package contents and formal tagged release remain open |

See the [verification log](docs/ui-redesign-log.md) for actual checks and the [release roadmap](docs/release-roadmap.md) for validation steps and release priorities.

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
| [Desktop roadmap](docs/desktop-roadmap.md) | Proposed Windows and Linux apps, guided setup, storage profiles and milestones to v1.0 |
| [Engineering handoff](handoff.md) | Current implementation, next tasks and development checks |
| [Release roadmap](docs/release-roadmap.md) | Remaining acceptance gates, hardware test procedures and publication checklist |
| [Contributing](CONTRIBUTING.md) | Development and fixture contributions |

## License

LastGasp is licensed under the [Apache License, Version 2.0](LICENSE). Embedded fonts are distributed under the SIL Open Font License 1.1. See the [Space Grotesk](docs/space-grotesk-LICENSE.txt) and [JetBrains Mono](docs/jetbrains-mono-LICENSE.txt) licenses.
