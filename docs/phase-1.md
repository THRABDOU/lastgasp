# Phase 1 build log — Foundations & `lastgasp doctor` (v0.1)

Status: **implemented, unit-tested, cross-compiled, and verified on a real Linux kernel by
the network-namespace lab in GitHub Actions.** The formal exit gate passes: all five faults
plus the healthy case are diagnosed correctly in about a second each. Real-hardware checks
(Pi, physical default route, long soak) remain; see "Open items".

## What shipped

| Deliverable | Where | Notes |
| --- | --- | --- |
| Go module, Apache-2.0, CI, GoReleaser, Makefile | root | CI: gofmt, vet, `go test -race`, linux amd64+arm64 builds, Linux test cross-compile, netns lab |
| `Event`, `Layer`, bounded fan-out `Bus`, clock abstraction | `internal/event` | Non-blocking publish; slow consumers drop and the drop is counted |
| Read-only host snapshot | `internal/watch` | Linux: netlink links/addrs/route/neighbour + `/etc/resolv.conf`. Other OS: link/address only, marked `Partial` |
| ICMP echo, TCP 443, DNS (UDP→TCP on truncation), classified errors | `internal/probe` | Every probe becomes `probe.ok` / `probe.fail` with role, proto, target, class |
| Privilege boundary | `internal/priv` | The only package that opens ping/raw sockets. Everything else is socket-free |
| Rules + ladder | `internal/diagnose` | Pure `Evaluate(events) Verdict`, `Ladder(events)`; 4 rule families + gateway/DNS edge cases |
| Golden scenarios | `internal/diagnose/testdata/scenarios/` | 12 fixtures, each with expected layer, status, confidence, ruled-out list, verdict phrases |
| Doctor orchestration + rendering | `internal/doctor` | Concurrent external probes, ARP read after gateway ping, text + JSON |
| CLI | `internal/cli`, `cmd/lastgasp` | `lastgasp doctor [--json]`, `lastgasp version`; exit codes 0/1/2/3 |
| Five-fault Linux lab | `lab/` | Real namespaces + veths + fake internet; runs the real binary as root in CI |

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

## Linux lab verification (the exit gate)

`lab/lab_test.go` builds a real topology out of Linux network namespaces and runs the actual
`lastgasp doctor` binary inside it:

```
client 192.168.1.42/24 ── lgc0 ⇄ lgr0 ── router 192.168.1.1 / 10.0.0.1 ── lgr1 ⇄ lgi0 ── inet 10.0.0.2
                                                                                     └── 203.0.113.0/24 on lo:
                                                                                         .10:443, .11:443 (TCP)
                                                                                         .53:53 public DNS
                                                                                         .54:53 configured DNS
```

Faults are injected with `ip` only — no iptables, no extra daemons. TCP and DNS services are the
test binary re-executed inside the namespaces as helper processes. The configured resolver is
read through `LASTGASP_RESOLV_CONF`, which exists for this lab and unusual setups.

Result on `ubuntu-latest` (kernel 6.x, iproute2 6.19, Go 1.27.5), run
[50099844766](https://github.com/THRABDOU/lastgasp/actions/runs/50099844766):

| Injected fault | Verdict | Time |
| --- | --- | --- |
| none (healthy) | `healthy` / none / high — "every layer that was tested answered" | 10 ms |
| `ip link set lgc0 down` | `broken` / link / high — "Interface lgc0 is down (administratively down)." | 7 ms |
| address flushed, 169.254.10.42/16 added | `broken` / address / high — "DHCP failed: … self-assigned address" | 7 ms |
| gateway address removed from router | `broken` / gateway / high — "did not answer on the local network (ARP resolution failed)" | 1.0 s |
| `blackhole 203.0.113.0/24` on router | `broken` / internet / high — "Everything beyond the router stopped answering" | 1.0 s |
| configured DNS helper killed | `broken` / dns / high — "configured DNS resolver … not answering, but public DNS works" | 9 ms |

The test also asserts process exit codes (0/2), report `exit_code`, confidence, and that each
run finishes in under 5 s. It skips without root/iproute2, so `go test ./...` stays portable.

A real bug this lab caught immediately: when the only interface went down, the doctor said
"No usable network interface was found" instead of naming the interface. `watch.Active` now
falls back to a down interface that still has an address, so the verdict names it.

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

```sh
# The netns lab needs root and iproute2; CI runs exactly this.
go build -o /tmp/lastgasp-lab-bin ./cmd/lastgasp
go test -c -o /tmp/lastgasp-lab.test ./lab
sudo env LASTGASP_BIN=/tmp/lastgasp-lab-bin /tmp/lastgasp-lab.test -test.v
```

Verified on Windows 11 (Go 1.27.5): build, vet, all tests, live run (partial platform),
broken-path run (`exit 2`, honest "selective blocking" verdict), linux/amd64 and linux/arm64
cross-builds, Linux test binaries compile.

Verified on GitHub Actions `ubuntu-latest` (Go 1.27.5): gofmt, vet, `go test -race`, both
cross-builds, and the six-case network-namespace lab above.

## Open items (need real hardware, not just a kernel)

- [ ] Run `lastgasp doctor` on a physical Linux box/Pi against a real ISP default route
      (netlink path, neighbour read after ping, configured resolver probe).
- [ ] Confirm unprivileged ping socket works (`net.ipv4.ping_group_range`) for a non-root
      user, and that the fallback to `--no-icmp` degrades confidence as designed.
- [x] Create the five-fault network-namespace lab (`lab/`).
- [x] Verify `lastgasp doctor` names the broken layer in 5/5 lab faults in under 5 s (exit gate).
- [x] Enable GitHub Actions (repo pushed; CI green, lab green).

## Carried into Phase 2

- Replace on-demand `watch.SnapshotNow` with a long-running netlink/wifi event loop.
- Turn `event.Bus` into the service backbone (probes publisher, SQLite subscriber, API subscriber).
- Capture the doctor's events as the first timeline rows.
