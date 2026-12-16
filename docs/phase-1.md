# Phase 1 build log — Foundations & `lastgasp doctor` (v0.1)

Status: **implemented, unit-tested, cross-compiled; Linux lab verification still open**
(needs a Linux box with root/netns; see "Open items" at the end).

## What shipped

| Deliverable | Where | Notes |
| --- | --- | --- |
| Go module, Apache-2.0, CI, GoReleaser, Makefile | root | CI: gofmt, vet, `go test -race`, linux amd64+arm64 builds, Linux test cross-compile |
| `Event`, `Layer`, bounded fan-out `Bus`, clock abstraction | `internal/event` | Non-blocking publish; slow consumers drop and the drop is counted |
| Read-only host snapshot | `internal/watch` | Linux: netlink links/addrs/route/neighbour + `/etc/resolv.conf`. Other OS: link/address only, marked `Partial` |
| ICMP echo, TCP 443, DNS (UDP→TCP on truncation), classified errors | `internal/probe` | Every probe becomes `probe.ok` / `probe.fail` with role, proto, target, class |
| Privilege boundary | `internal/priv` | The only package that opens ping/raw sockets. Everything else is socket-free |
| Rules + ladder | `internal/diagnose` | Pure `Evaluate(events) Verdict`, `Ladder(events)`; 4 rule families + gateway/DNS edge cases |
| Golden scenarios | `internal/diagnose/testdata/scenarios/` | 12 fixtures, each with expected layer, status, confidence, ruled-out list, verdict phrases |
| Doctor orchestration + rendering | `internal/doctor` | Concurrent external probes, ARP read after gateway ping, text + JSON |
| CLI | `internal/cli`, `cmd/lastgasp` | `lastgasp doctor [--json]`, `lastgasp version`; exit codes 0/1/2/3 |

## Contract decisions made here (do not drift)

- **Exit codes:** `0` healthy, `1` degraded or unknown, `2` broken, `3` usage/environment error.
- **Verdict status values:** `healthy`, `degraded`, `broken`, `unknown`. `broken_layer` is a layer
  name, `none` when nothing is broken, `unknown` when evidence is insufficient.
- **Report schema tag:** `lastgasp.report.v1`; scenario tag: `lastgasp.scenario.v1`.
- **Event vocabulary (P1):** `link.state`, `address.state`, `gateway.state`, `probe.ok`, `probe.fail`.
  Data carries `role`, `proto`, `target`, `ok`, `latency_ms`, `class`, `error`.
- **Gateway liveness** is read from the neighbour table *after* the gateway ping, because a
  fresh neighbour table has no entry until traffic forces ARP. If neither neighbour state nor a
  ping is available the gateway is `unknown` — never assumed dead or alive.
- **Selective blocking ≠ upstream outage.** If TCP targets fail but a resolver beyond the router
  answers, the verdict says so instead of claiming "everything beyond the router stopped answering".
- **Confidence rules for the upstream verdict:** `high` only when the gateway answered ICMP and
  all external targets failed; `medium` when the gateway never answered ping (ARP resolved only).

## Deviations from the README phase plan

- **Active ARP probing is deferred to Phase 2.** P1 uses the kernel neighbour entry plus ICMP
  echo; a hand-rolled ARP request belongs with the capture/socket work. The rule
  ("gateway unreachable at ARP level") is fully implemented and tested against neigh states
  `failed` / `incomplete`.
- **App layer is skipped** (row `skipped: not checked in v0.1`), as planned for P1.
- **IPv6 probes** are not in P1; the ladder works on IPv4 and skips AAAA/single-stack rules.
- On non-Linux platforms the binary builds and runs, but only link/address state is read; the
  report carries a note and the gateway row is `unknown`. Linux is the v1.0 target.

## Golden fixtures

| Fixture | Expected verdict |
| --- | --- |
| `healthy` | none / healthy / high |
| `link-down` | link / broken / high |
| `dhcp-failed` | address / broken / high (169.254.x.x) |
| `no-address` | address / broken / high |
| `gateway-arp-fail` | gateway / broken / high |
| `gateway-ping-dead` | gateway / broken / medium |
| `upstream-blackhole` | internet / broken / high — the promise sentence, next step names WAN light + time |
| `internet-tcp-blocked-dns-works` | internet / broken / medium — selective blocking, not upstream |
| `dead-resolver` | dns / broken / high |
| `both-dns-fail` | dns / broken / medium |
| `gateway-ignores-ping` | none / healthy / high |
| `partial-internet` | none / degraded / medium |

Every fixture is also replayed through a JSON round trip and must produce an identical verdict
(storage parity), and the ladder must agree with the verdict (broken layer ⇒ broken row; healthy
⇒ every row ok or skipped).

## How to run

```sh
go test ./...
go vet ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/lastgasp ./cmd/lastgasp
```

```sh
lastgasp doctor                 # text report, exit code carries the verdict
lastgasp doctor --json          # lastgasp.report.v1
lastgasp doctor --timeout 1s --target 192.0.2.1:443 --target 192.0.2.2:443
lastgasp doctor --no-icmp       # skip ICMP when raw sockets are not permitted
```

Verified on Windows 11 (Go 1.27.5): build, vet, all tests, live run (partial platform),
broken-path run (`exit 2`, honest "selective blocking" verdict), linux/amd64 and linux/arm64
cross-builds, Linux test binaries compile.

## Open items (need a Linux machine)

- [ ] Run `lastgasp doctor` live on Linux against a real default route (netlink path,
      neighbour read after ping, configured resolver probe).
- [ ] Create the five-fault network-namespace lab (`lab/`): cable down, no DHCP lease,
      dead gateway ARP, upstream blackhole, dead resolver. Scripts are not written yet.
- [ ] Verify `lastgasp doctor` names the broken layer in 5/5 lab faults in under 5 s (exit gate).
- [ ] Confirm unprivileged ping socket works (`net.ipv4.ping_group_range`) and that the
      fallback to `--no-icmp` degrades confidence as designed.
- [ ] Enable GitHub Actions once the repo is pushed.

## Carried into Phase 2

- Replace on-demand `watch.SnapshotNow` with a long-running netlink/wifi event loop.
- Turn `event.Bus` into the service backbone (probes publisher, SQLite subscriber, API subscriber).
- Capture the doctor's events as the first timeline rows.
