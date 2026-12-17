# Phase 2 build log — Always-on core (v0.2)

Status: **implemented and verified on Linux CI** — race-enabled unit/integration tests, a real
`lastgasp serve` binary in the network-namespace lab, and a 60-second live-network soak all pass
in GitHub Actions. The formal **7-day soak on a Pi and a laptop** is a real-hardware item and has
not been run yet; see "Open items".

## What shipped

| Deliverable | Where | Notes |
| --- | --- | --- |
| Always-on daemon | `internal/daemon` | `Run` = watcher + host monitor + per-layer probe scheduler + store/lifecycle consumers; 1 s batched flush; clean SIGTERM shutdown |
| Probe scheduler | `internal/schedule` | Per-layer loops with ±20 % jitter, per-cycle concurrency cap, failure backoff (2× up to 8×), shared token-bucket budget, fast-mode hook (`SetSpeedup`) and `ResetBackoff` generation |
| Netlink + Wi-Fi watcher | `internal/watch` | Linux link/address/route/neighbour multicast, Wi-Fi station polling, event emission; re-armed by the daemon if it returns |
| Suspend / resume / clock steps | `internal/watch/lifecycle*.go` | Linux distinguishes suspend from wall-clock steps by comparing `CLOCK_BOOTTIME` with monotonic time; injectable for tests |
| SQLite store | `internal/store` | `modernc.org/sqlite`, WAL, `user_version` migrations, tables `samples`, `rollups`, `events`, `networks`, `coverage`; read-only open for `status --offline` |
| Coverage ledger | `internal/store/coverage.go` | Open watching interval per run; explicit `not running` gaps on restart; `Suspend(from, to)` closes watching at sleep, inserts a gap, reopens at resume |
| Process stats | `internal/stats` | Goroutines, cumulative CPU (Linux `getrusage`), RSS (Linux `/proc/self/statm`), heap/sys, GC pause |
| Loopback JSON API | `internal/api` | Read-only `GET`/`HEAD`: `/healthz`, `/v1/status`, `/v1/samples`, `/v1/events`, `/v1/networks`, `/v1/coverage`; `405` + `Allow` for writes |
| systemd unit rendering and install | `internal/service` | Hardened unit (DynamicUser, `ProtectSystem=strict`, `CapabilityBoundingSet=CAP_NET_RAW`, etc.); `lastgasp install` / `uninstall` with `--dry-run` |
| CLI | `internal/cli` | `serve`, `status` (live API or read-only DB fallback), `install`, `uninstall` |
| Soak harness | `scripts/soak.sh`, `Makefile` (`make soak`) | Polls live status to CSV, SIGTERMs, then enforces RSS/CPU/flush/drop/coverage gates from the offline DB |
| Linux daemon lab | `lab/daemon_test.go` | Real `lastgasp serve` in a netns: healthy probes, link-down detection, recovery, SIGTERM, offline DB audit, restart gap |

## Contracts and decisions

- **Event vocabulary:** Phase 1 events plus `link.up`, `link.down`, `address.change`,
  `route.added`, `route.removed`, `neigh.change`, `wifi.change`, `system.suspend`,
  `system.resume`, `clock.step`. Every event has `Layer` and `Kind`; state events are
  recorded in `events`. Probe results (`probe.ok`/`probe.fail`) are stored only in `samples`
  and rollups; they do not leak into `events`.
- **One bus, multiple consumers:** the daemon publishes onto `event.Bus`; store, live state
  and lifecycle consumers subscribe. Slow consumers drop and count.
- **Probe cadence defaults:** gateway ICMP 2 s, internet TCP 5 s (two targets), DNS 10 s
  (configured vs. public), app TCP 30 s (only when `--app-target` is given). Per-probe timeout
  1 s; global budget 240 probes/minute; per-layer max parallel 2. All are flags on `serve`.
- **Interface policy:** the default-route interface is active (probes + reachability); other
  interfaces are watched passively through netlink only.
- **Coverage is first class:** a clean SIGTERM closes the open coverage row. A later start
  closes any dangling row (crash) and records the unobserved window as a `not running` gap
  when it exceeds the threshold. `OfflineStatus` reports the window from the first recorded
  interval to the last recorded moment (not to the wall-clock read time); the unobserved time
  since shutdown is accounted for as a `not running` gap when the next daemon starts.
- **Suspend is a gap, not an outage:** `Suspend(from, to)` closes watching at `from`, inserts
  a `watching=false, reason="suspend"` gap `from..to`, opens a new watching row at `to`, and
  the scheduler resets failure backoff. A suspend/resume cycle is therefore provably
  unobserved time, never a network failure.
- **`lastgasp status`:** prints one JSON document (`lastgasp.status.v1`). It asks the live API
  first; if unreachable it opens the database read-only (`source:"db"`); if neither exists it
  prints a `source:"none"` snapshot. Exit `0` when a snapshot came from a daemon or DB, `1`
  when neither was found, `3` on usage/environment errors.
- **API exposure:** the API has no authentication yet, so `serve` and `install` refuse any
  `--addr` that is not loopback. All non-`GET`/`HEAD` requests return `405`.
- **Store batching:** rows accumulate in memory and flush once per second (configurable in
  `daemon.Options`); pending rows and drop counters are surfaced in `status`. Write failures
  never block the probe path.
- **Process stats:** Linux reads cumulative CPU from `getrusage(RUSAGE_SELF)` (process-wide,
  including all Go threads). Go's `/cpu/classes/total` metric was tested first and rejected for
  the soak CPU gate after it jumped from `0` to `80.032 s` in a live run.

## Linux CI verification

Run [`50111552343`](https://github.com/THRABDOU/lastgasp/actions/runs/50111552343) on
`ubuntu-latest` (Go 1.27.5): all three jobs green.

- **vet, test, build**: gofmt, `go vet`, `go test -race -count=1 ./...`, linux/amd64 and
  linux/arm64 builds, and Linux test-binary compilation for every package with platform files.
- **linux network-namespace lab**: `TestLabDaemon` passed in 4.90 s and the five Phase 1
  `TestLabFaults` cases passed in 3.13 s.
- **short soak (60 s live daemon)**: `scripts/soak.sh` passed its gates:

```
soak report
  samples collected     : 12 over 55s (planned 60s, warmup 15s)
  peak RSS              : 20.7 MB (limit 50)
  goroutines            : peak 41
  idle CPU              : 0.13% of one core (limit 1.00%)
  slowest DB flush      : 1 ms (limit 1000), errors 0, dropped rows 0
  bus drops             : 0, watcher restarts 0
  probes (last sample)  : ok 32, failed 0
  coverage (offline)    : watching 61s, gaps 0 (0s), covered 100.00%
  hours accounted for   : 1/1
  status samples with open coverage: 12/12
soak report: PASS
```

### What `TestLabDaemon` proves

The test starts the real `lastgasp serve` binary inside the client namespace with short probe
intervals, `--addr 127.0.0.1:0`, and a temporary database, then drives it over its real API:

1. **Healthy recording:** probes succeeded on gateway, internet, DNS and app; samples were
   flushed; the network identity included the gateway MAC resolved via ARP; coverage was open;
   scheduler cadence and budget counters were populated; zero bus/store drops; real netlink
   watcher running with zero restarts.
2. **API is read-only:** `POST /v1/status` returns `405`.
3. **Link down:** `ip link set lgc0 down` produced failed internet and app probes, a polled
   `link.state` event with `up:false`, and the netlink watcher's `link.down` event. Coverage
   stayed open with zero gaps — a network fault is not a coverage gap.
4. **Recovery:** after `ip link set lgc0 up` and restoring the kernel-flushed routes, internet
   probes succeeded again within ~0.3 s. Stored layer counts showed ok and failed probes for
   internet and app across the fault, plus gateway ICMP successes from before the fault.
5. **Clean shutdown:** SIGTERM exited `0` in ~4 ms and closed the coverage row.
6. **Offline audit:** `status --offline` reported `source:"db"`, no open coverage, no gaps,
   closed watching interval; stored timeline contained state events plus `link.down`, and did
   not contain probe kinds in `events`.
7. **Restart gap:** a second `serve` over the same database recorded exactly one gap with
   reason `not running` and a positive duration, reopened watching, was cleanly stopped, and
   left two closed watching rows and one closed gap row — every moment either watched or
   provably unwatched.

Kernel behavior worth remembering: `ip link set lgc0 down` flushes IPv4 routes on Linux, so
the lab restores the LAN and default routes after bringing the link back up (as a network
manager would) and gateway probes pause while no default route exists.

## Known bugs caught and fixed in CI

- `.gitignore`'s `coverage.*` pattern was hiding `internal/store/coverage.go`. Scoped to
  `/coverage.*` so the coverage ledger is tracked.
- Daemon lab invoked `netns` instead of `ip netns` when running `lastgasp status`.
- CPU gate initially used Go's runtime CPU metric, which produced an impossible 80 s jump in
  the 60 s soak. Switched Linux to `getrusage`.
- Offline coverage originally ended its window at status-read time, making watched + gap
  disagree with the window whenever the machine was slow between shutdown and status. It now
  ends at the last recorded coverage moment.

## How to run

```sh
go test ./...
go test -race ./...
go build -o bin/lastgasp ./cmd/lastgasp

# Live recorder on a Linux host (foreground)
sudo ./bin/lastgasp serve --db /tmp/lastgasp.db --addr 127.0.0.1:8787
./bin/lastgasp status --addr 127.0.0.1:8787
./bin/lastgasp status --offline --db /tmp/lastgasp.db

# Install a systemd service (Linux + root)
sudo ./bin/lastgasp install --binary /usr/local/bin/lastgasp
./bin/lastgasp install --dry-run          # print the unit without writing anything
sudo ./bin/lastgasp uninstall             # keeps the database

# Soak: 60 s smoke locally, 7 d for the formal gate
LASTGASP_BIN=./bin/lastgasp ./scripts/soak.sh --duration 60s --interval 5s --warmup 15s \
  --addr 127.0.0.1:18787 --out /tmp/soak-60s
LASTGASP_BIN=./bin/lastgasp ./scripts/soak.sh --duration 7d --out /tmp/soak-7d
LASTGASP_BIN=./bin/lastgasp ./scripts/soak.sh --duration 7d --allow-gaps --out /tmp/soak-7d-laptop
```

API endpoints (loopback only, read-only): `/healthz`, `/v1/status`, `/v1/samples?limit=`,
`/v1/events?limit=`, `/v1/networks?limit=`, `/v1/coverage?since=RFC3339`.

## Open items (need real hardware, not just CI)

- [ ] Run the formal **7-day soak** on a Raspberry Pi and on a laptop with the default network:
      no restart, stable RSS < 50 MB, idle CPU < 1 %, no write stall > 1 s, every hour accounted
      for in `coverage`. Laptops that suspend during the week must be run with `--allow-gaps`
      or against a suspend audit so the gap is expected, not hidden.
- [ ] Run `lastgasp install` / `lastgasp uninstall` on a real systemd host as root and verify
      the unit starts with `DynamicUser`, survives reboot, and can read `CAP_NET_RAW`.
- [ ] Exercise the Linux netlink watcher on physical interfaces (plug/unplug, Wi-Fi AP change)
      and the suspend/resume path on a real laptop lid close (CI validated the injectable path
      and link events, not physical suspend or Wi-Fi hardware).
- [ ] Confirm unprivileged ping-socket permissions (`net.ipv4.ping_group_range`) or the unit's
      ambient `CAP_NET_RAW` grant on a real distro; verify `serve --no-icmp` fallback.
- [ ] Validate disk usage/retention over a week (rollups query path and DB growth on a real
      filesystem).
