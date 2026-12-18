# Phase 3 build log — Detection & diagnosis (v0.3)

Status: **implemented and verified on Linux CI** — race-enabled unit and integration tests, a
golden replay suite, the real `lastgasp serve` binary in the network-namespace lab, and a
60-second live-network soak all pass in GitHub Actions. The formal **one-week live soak with
zero false incidents** is a real-hardware item and has not been run yet; see "Open items".

## What shipped

| Deliverable | Where | Notes |
| --- | --- | --- |
| Incident detector | `internal/detect/detect.go` | One state machine per layer: `Healthy → Suspect → Incident → Recovering → Healthy`; 3-of-5 threshold, fast probing while suspect, 30 s stability, 2-minute flap merge with a drop counter |
| Baselines | `internal/detect/baseline.go` | Rolling p50/p95/loss per (network identity, layer, role); 30-sample cold start; a ratchet that only learns while the network behaves |
| Incident store | `internal/store/incidents.go` | `incidents` table (schema v2): lifecycle phase, drop count, evidence window, stored verdict JSON; `IncidentEvidence` rebuilds the exact event stream a verdict was judged on |
| Lifecycle handling | `internal/detect`, `internal/daemon/detect.go` | Suspend, clock step, coverage gap and daemon restart close open incidents as `unknown` with `coverage_gap: true` — never as recovered |
| Daemon wiring | `internal/daemon/detect.go`, `internal/daemon/probes.go` | The detector subscribes to the bus before any producer starts; every probe round carries a cycle id; incidents are written immediately, not batched |
| New commands | `internal/cli/incidents.go` | `lastgasp incidents [--limit] [--json]`, `lastgasp show <id> [--json]`; live API first, read-only database fallback |
| API | `internal/api/api.go` | `GET /v1/incidents?limit=`, `GET /v1/incidents/<id>` (schemas `lastgasp.incidents.v1`, `lastgasp.incident.v1`) |
| Golden replay suite | `internal/diagnose/testdata/scenarios/*.json` | 23 fixtures: the Phase 1 faults plus DHCP NAK/unanswered, address-change, gateway MAC change, app faults, single-stack, Wi-Fi disassociation and the three `unknown` cases |
| Detector tests | `internal/detect/detect_test.go` | Thresholds, suspicion, fast mode, covered layers, recovery, flap merge, baselines, degradation, lifecycle closure, verdict recomputation |
| Replay parity | `internal/daemon/detect_test.go` | The live verdict and the verdict recomputed from the stored rows must be equal, field by field |
| Incident lab | `lab/incidents_test.go` | Real `lastgasp serve` in a netns: healthy run records zero incidents, pulling the cable opens a link incident, recovery closes it, a killed daemon leaves the incident `unknown` |

## Contracts and decisions

- **One cycle, one outcome.** A probe *cycle* is one scheduled round of one layer: all internet
  targets of that round together are a single observation. A layer is healthy when at least one
  of its targets answered, so one dead target out of three is partial loss, not an outage. The
  DNS layer is judged by the configured resolver; the public resolver is the comparison.
- **Cycle correlation is not evidence.** `event.Event` carries a `Cycle` id so the detector can
  group a round. It is never stored and never part of a verdict, so a replay from the database
  sees exactly the same events the live detector saw.
- **Suspect is immediate, an incident is not.** The first failed probe makes the layer suspect
  and speeds the scheduler up, but only the *outcome of the round* can open an incident. The
  round's outcome is timed by the probe that decided it, not by the moment the round closed.
- **State layers escalate at once.** Link, address and gateway are judged by snapshots, which are
  persistent facts rather than samples: "the cable is out" is not a packet that can be lost.
- **Only the lowest broken layer opens an incident.** When a lower layer breaks, the layers
  above it are *covered* (`IncidentCovered`) and their failure history is forgotten, so one
  physical fault stays one incident.
- **The verdict is frozen at the last failure.** The evidence window ends at the incident's own
  last failure, so a recovery snapshot cannot flip a broken incident to healthy.
- **Evidence windows are exact.** State events in `[WindowFrom, EndedAt]`, probe samples in
  `[DropStartedAt, EndedAt]`, both in the canonical order (`event.Less`) and both cut off at
  the incident's `EvidenceSeq` (the daemon's global publish sequence, hidden from JSON;
  schema v4). Millisecond timestamps tie routinely when two probes finish at once, so the
  timestamp bounds alone could admit an event published after the verdict was computed; the
  sequence cutoff keeps the live evidence set and the replayed one identical.
  `WindowFrom` is the incident start minus 10 minutes, never older than the oldest event the
  detector still holds. `store.IncidentEvidence` uses exactly the same ranges and sequence
  cutoff, which is what makes replay parity a property of the code rather than a hope.
- **A gap is never a recovery.** Suspend, clock step, coverage gap and daemon restart close open
  incidents as `unknown` with `coverage_gap: true` and extend the window to the moment of the
  gap, so the gap event itself is part of the evidence.
- **Baselines are a ratchet.** A baseline only learns while the network behaves normally, and an
  outlier is never folded in, so a sustained degradation stays flagged instead of quietly
  becoming the new normal. The cold start (30 samples) means a first connection to a new network
  never looks degraded. Baselines are keyed by network identity (gateway MAC, falling back to
  interface + gateway IP) and by layer and role, so home, campus and a phone hotspot never mix.
- **Degradation is not an outage.** A degradation incident has `kind: "degradation"`, a verdict
  with `status: "degraded"` and `broken_layer: "none"`, and wording that says the probes are
  answering but far slower than this network's own normal.
- **Incidents are written immediately.** They are rare and must survive a crash, so they are not
  part of the once-per-second batch.
- **CLI contract.** `incidents` exits 0 when the list was produced, 1 when neither a daemon nor a
  database was found. `show` exits with the verdict's code: 0 healthy, 1 degraded or unknown, 2
  broken, 3 usage error. Both accept `--json` and both fall back to the read-only database when
  the daemon is not reachable.

## The nine rules, and what is ruled out

The rule table from the build plan is implemented in `internal/diagnose/rules.go`, in the fixed
order coverage → link → address → gateway → internet → DNS → app. The first layer the evidence
breaks is the one named; the layers below it are listed in `ruled_out`. The layers above it are
*unverified*, never ruled out.

| Observation | Verdict | Confidence |
| --- | --- | --- |
| Carrier lost, or Wi-Fi disassociated | Cable, port, adapter or Wi-Fi | high |
| Link up, no lease, DHCP requests unanswered | DHCP server not answering | high |
| DHCP NAK, or address changed just before the failure | Lease problem | high / medium |
| Self-assigned 169.254.x.x address | DHCP failed | high |
| Gateway MAC changed unexpectedly | Possible IP conflict, failover or ARP spoofing | medium |
| Gateway unreachable at ARP level | Local network or router down | high |
| Gateway fine, all external targets fail | Upstream: modem, ISP or routing | high / medium |
| External IPs fine, configured resolver fails, public one works | Your DNS resolver | high |
| IP and DNS fine, one URL fails | That remote service | high / medium |
| IPv4 works, IPv6 fails (or the reverse) | Single-stack fault | high |

Every verdict says "most likely" where one viewpoint cannot prove the cause, carries a
`next_step`, and lists its evidence with a stable reference (`samples:<ms>` or
`events:<ms>:<kind>`).

## Linux CI verification

Run [`50190038045`](https://github.com/THRABDOU/lastgasp/actions/runs/50190038045) on
`ubuntu-latest` (Go 1.27.5): all three jobs green — vet/test/build in 59 s, the netns lab in
1 m 36 s, the 60-second live soak in 1 m 45 s.

- **vet, test, build**: `go test -race -count=1 ./...` is green, including the detector, the
  daemon integration tests and the replay-parity test. Both Linux builds and the Linux
  test-binary compilation of every package with platform files pass.
- **linux network-namespace lab**: the five Phase 1 faults, the Phase 2 daemon lab and the new
  incident lab pass — `TestLabDaemon` in 5.48 s, `TestLabIncidents` in 31.70 s (the 30 stable
  seconds dominate), `TestLabIncidentUnknownAfterRestart` in 1.04 s, `TestLabFaults` in 2.93 s.
  The incident lab proves, on a real kernel:
  1. a healthy run records **zero** incidents;
  2. `ip link set lgc0 down` opens a link incident with `broken_layer: "link"`,
     `status: "broken"`, `confidence: "high"`, evidence and a next step;
  3. bringing the link back closes it as `recovered` after the 30 stable seconds;
  4. a daemon killed with `SIGKILL` leaves the incident `unknown` with a coverage gap, because
     the recorder was not watching.
- **short soak (60 s live daemon)**: `scripts/soak.sh` passes its gates, and the report now
  includes the incident count:

  ```
  soak report
    samples collected     : 12 over 55s (planned 60s, warmup 15s)
    peak RSS              : 20.8 MB (limit 50)
    probes (last sample)  : ok 32, failed 0
    incidents (offline)   : 0 recorded, 0 still open
    coverage (offline)    : watching 60s, gaps 0 (0s), covered 100.00%
  soak report: PASS
  ```

  `--max-incidents N` turns "no false incidents" into a machine-checked gate.

### Replay parity, concretely

`internal/daemon/detect_test.go` starts the real daemon with failing probes, waits for an
incident to be stored, stops the daemon, then reads the incident back from SQLite:

```
stored verdict  = diagnose.EvaluateIncident(events in the incident's evidence window)
replayed verdict = detect.VerdictFor(incident, store.IncidentEvidence(incident))
```

The two are compared field by field — status, broken layer, confidence, wording, next step,
every evidence entry and every ruled-out layer. They are equal because both sides call the same
pure functions over the same events; the test exists to prove the *windows* match, which is the
part that could drift.

## How to run

```sh
go test ./...
go test -race ./...
go build -o bin/lastgasp ./cmd/lastgasp

# Live recorder, then ask what it saw
sudo ./bin/lastgasp serve --db /tmp/lastgasp.db --addr 127.0.0.1:8787
./bin/lastgasp incidents --addr 127.0.0.1:8787
./bin/lastgasp incidents --addr 127.0.0.1:8787 --json
./bin/lastgasp show inc-1766000000000-internet --addr 127.0.0.1:8787
./bin/lastgasp show inc-1766000000000-internet --addr 127.0.0.1:8787 --json

# Without a running daemon (read-only database)
./bin/lastgasp incidents --offline --db /tmp/lastgasp.db
./bin/lastgasp show <id> --offline --db /tmp/lastgasp.db

# Soak with the Phase 3 gate: no false incidents in the week
LASTGASP_BIN=./bin/lastgasp ./scripts/soak.sh --duration 7d --max-incidents 0 --out /tmp/soak-7d
```

API endpoints (loopback only, read-only): `/healthz`, `/v1/status`, `/v1/samples?limit=`,
`/v1/events?limit=`, `/v1/networks?limit=`, `/v1/coverage?since=RFC3339`,
`/v1/incidents?limit=`, `/v1/incidents/<id>`.

## Open items (need real hardware, not just CI)

- [ ] Run the formal **one-week live soak** on a Raspberry Pi and on a laptop with the default
      network and **zero false incidents** (`--max-incidents 0`). Every false incident becomes a
      golden fixture, as the plan requires.
- [ ] Exercise the lifecycle paths on real hardware: a laptop lid close (suspend), an NTP step
      while an incident is open, and a reboot with an incident open. CI proves the injectable
      path; only the hardware proves the kernel signals.
- [ ] Validate the degradation thresholds against a real congested Wi-Fi network and a real
      slow uplink — the numbers are relative to each network's own baseline, but "far above"
      needs a human eye on real networks.
- [ ] Check the baseline reset on a network identity change (home → café hotspot → home) with
      real ARP and DHCP, not a fixture.
- [ ] Verify `install` on a real systemd host still works with the new `incidents` table and
      the schema v2 migration.
