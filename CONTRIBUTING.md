# Contributing to LastGasp

Thanks for taking a look. LastGasp is a single-host Linux tool that says **what
broke, where, and when** on the network path, with the packets to prove it. The
verdict is the product; everything else is evidence.

## Build and test

You need Go (the version is in `go.mod`), Node.js 22+ only if you change the web
UI, and Linux for the privileged lab tests. Everything else builds and tests on
any OS.

```sh
go build ./cmd/lastgasp
go test ./...
go test -race ./...
go vet ./...
gofmt -l ./cmd ./internal ./lab ./web ./tools
```

The network-namespace lab needs root and Linux:

```sh
sudo go test -v ./lab/...
```

The web UI lives in `web/` (Vite + React + TypeScript + uPlot). Its built output
`web/dist` is committed and embedded into the binary with `go:embed`:

```sh
cd web
npm ci
npm run build      # rewrites web/dist
cd ..
go test ./web
```

CI fails if `npm run build` produces a diff under `web/dist`, so commit the
rebuilt assets together with any `web/src` change.

The fuzz targets run like any other test and can be fuzzed for a short time:

```sh
go test ./internal/capture -run=^$ -fuzz=FuzzParseFrame -fuzztime=10s
go test ./internal/capture -run=^$ -fuzz=FuzzReadPcapng -fuzztime=10s
go test ./internal/capture -run=^$ -fuzz=FuzzRedactorFrame -fuzztime=10s
go test ./internal/bundle  -run=^$ -fuzz=FuzzRead -fuzztime=10s
go test ./internal/diagnose -run=^$ -fuzz=FuzzEvaluate -fuzztime=10s
```

## Design rules

These are the invariants every change is held to. They are also in the README;
the tests enforce most of them.

1. **Never lie.** Unknown is a valid answer. A recording gap yields `unknown`,
   never `healthy`.
2. **Diagnosis is pure.** `internal/diagnose` is a pure function
   `[]event.Event -> Verdict`: no I/O, no `time.Now()`, no network, no store. If
   a rule needs a fact, it must arrive in an event. The egress test in
   `internal/audit` enforces this.
3. **The verdict contract is frozen.** `broken_layer`, `status`, `confidence`,
   `verdict`, `evidence[]` (each with `ref`), `ruled_out[]`, `next_step`,
   `coverage_gap`. Add fields only in a backward-compatible way; never rename
   or repurpose one.
4. **CLI exit codes are frozen.** `0` healthy/correct, `1` degraded/unknown/wrong
   answer, `2` broken, `3` usage or environment error.
5. **Every wrong verdict becomes a golden scenario.** If the rules were wrong on a
   real incident, add a fixture under `internal/diagnose/testdata/scenarios/`
   that reproduces it *before* touching the rules. The replay parity test then
   holds you to the same answer in live mode and replay mode.
6. **No network egress without user action.** The offline packages (`diagnose`,
   `bundle`, `academy`, `web`, `event`, `store`, `capture`, `service`, `stats`,
   `detect`, `schedule`) and the `open` / `lab` flows make no outbound calls at
   all. `doctor` and the daemon measure the path only through `internal/probe`.
   The CLI's HTTP client only talks to the loopback API and always sets a
   timeout. `internal/audit/egress_test.go` fails the build otherwise.
7. **Redaction happens before serialization.** A redacted bundle is built by
   redacting the capture and the data *first*, then rendering the report from the
   redacted data. Do not add a post-processing step that "cleans" output; add the
   secret to the redactor so it is covered in every entry. The leak test must
   keep passing.
8. **Packets and bundles are hostile input.** Fuzz the parser you touch. The
   bundle reader only accepts allowlisted entries and verifies sizes, ratio and
   hashes.
9. **Root only where required.** Raw sockets live in `internal/priv`. Capture
   and probes need `CAP_NET_RAW`; replay, `open`, `export`, `lab` and the web UI
   need nothing.
10. **The UI is local-only.** Loopback bind, token on UI and stream/replay/export
    routes, `Host` and `Origin` checks, no external runtime resources (CSP
    `default-src 'self'`), no telemetry.

## Adding a dependency

Dependencies must be on the license allowlist (Apache-2.0, MIT, BSD-2-Clause,
BSD-3-Clause, ISC, MPL-2.0, Unlicense, CC0-1.0). After `go get`, regenerate the
table and run the audit:

```sh
UPDATE_DEPS=1 go test ./internal/audit
go test ./internal/audit
```

`docs/dependencies.md` is generated; commit it with `go.mod` / `go.sum`.

## Adding a lab scenario

Lab scenarios live in `internal/academy/academy.go`. Each one has a story built
from the same event kinds and `data` fields the real rules read
(`internal/diagnose/rules.go`), a question with 3–4 choices and exactly one
correct `Answer`, a plain-language explanation, and a next step. `academy_test.go`
asserts the verdict the pure `diagnose.Evaluate` produces for every scenario, so
a scenario that does not actually trigger its layer fails the build. Timestamps
are fixed UTC values; nothing reads the clock.

## Seed format (events and scenarios)

An `event.Event` is `{at, iface, layer, kind, data}`; a golden scenario file is
`{"format":"lastgasp.scenario.v1","id":...,"title":...,"description":...,"events":[...],"expect":{...}}`.
Use the existing files under `internal/diagnose/testdata/scenarios/` as
templates. Prefer adding events with the real probe/netlink kinds so the fixture
would also pass in live mode.

## Pull requests

- Keep a PR to one concern: a rule, a decoder, a screen, a doc fix.
- Say what you ran: `go test ./...`, `-race`, lab, fuzz, web build.
- New behaviour needs a test; bug fixes need a test that fails before the fix.
- Do not commit `plan.md` or anything outside the repository.
- Do not add telemetry, analytics, update checks, CDN assets or a central server.
- By contributing you agree your work is licensed under Apache-2.0.

## Reporting a wrong verdict or a security issue

Open an issue with the incident's `events.jsonl` (use `--redact` if it comes
from a real network). For security problems, please do not open a public issue
with exploit details; contact the maintainer listed in `go.mod` / the repository
profile first.
