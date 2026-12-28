# LastGasp ABYSSAL implementation and verification

## Scope

The design follows the supplied concept, banner and MEDUSA vectors. The embedded web app uses a 12-column desktop layout, a stacked mobile layout, local Space Grotesk and JetBrains Mono, and semantic state colors. The live screen separates the recorder heartbeat from the current incident. A missing heartbeat for eight seconds, a stopped daemon or missing current coverage makes the live layers unknown. An isolated failed probe is marked suspect. The status API provides counters and an incident summary. It does not expose the full detector state machine.

The timeline combines loss by sample count and offers a keyboard time selector. Replay uses the recorded state response for the selected instant. The packet table pages through the returned rows, with the nearest packet highlighted, and reports server truncation. The server may lack a capture row or report an unreadable file. The historical API cannot always determine whether capture was disabled.

Lab training stays in the rootless CLI so that the existing scenario engine and question order are preserved. CLI replay remains a single render per invocation using `--at` and `--window`. Terminal prose uses `COLUMNS` when available. Automatic color honors `NO_COLOR`. Redirected server output omits the token. The interactive access URL and EventSource still use the existing query-token contract. JSON requests and bundle downloads use authorization headers.

## Skills applied

- **impeccable** informed the task-first hierarchy, evidence density, visible focus and responsive controls. Its context launcher could not install its engine, so the local design brief and craft reference supplied context.
- **design-taste-frontend** informed aligned content edges, deliberate typography and a single focal illustration.
- **animation-systems** informed slow organic movement, short control transitions and reduced-motion behavior.
- **threejs** supplied renderer lifecycle guidance for pixel ratio, frame scheduling and cleanup. The actual renderer uses the specified Canvas 2D API.
- **stitched-full-page-capture** informed the settled viewport checks in the Playwright harness. Full browser inspection remains pending.

## Local verification

The Windows amd64 baseline used Go 1.27.5 and Node 24.12. Baseline Go tests, vet, formatting, Linux amd64 and arm64 cross-builds and the Vite production build passed. The original JS and CSS were 239.07 and 16.03 kB. The production rebuild produced 245.40 and 21.32 kB respectively, plus 62.69 kB of fonts and the 19.15 kB SVG fallback.

- `npm.cmd --prefix web test` passes state, snapshot markup, weighted loss, unknown coverage, packet pagination, hostile strings, animation scheduling, device pixel ratio, reduced motion and cleanup checks. The renderer lifecycle tests use simulated browser APIs.
- `npm.cmd run build` in web passes TypeScript and Vite. The generated files are under web/dist. There is no separate lint script.
- `go test -count=1 ./...` includes the golden scenarios, replay parity, guarded imports, redaction, CSP, Host, Origin and token tests. The revised HTML report required the deterministic sample bundle to be regenerated with `UPDATE_EXAMPLES=1 go test ./internal/bundle -run TestDemoBundle`.
- `go vet ./...`, `gofmt -l ./cmd ./internal ./lab ./web ./tools` and both CGO-disabled Linux builds passed.
- The five CI fuzz targets passed eight-second smoke runs with three workers each.
- `go run tools/demogif/main.go` generated [the CLI demo](demo.gif) from the real replay. The [MEDUSA animation](medusa.gif) uses the Canvas renderer with the sample layer states at 03:12:05 UTC from `go run tools/ui-fixture/main.go`. Offscreen Canvas frames were inspected for silhouette, spacing, motion and filament contrast, then the strands were refined. The GIF shows ambient motion with fixed observations.

## Live Timeline verification on 2026-12-28

The [browser harness](../web/visual-test.cjs) passed on Windows amd64 with headless Chromium. It captured the Now, Timeline and Incident screens at all four sizes with zero horizontal overflow. The simulated clock checks passed for all four Timeline ranges. A separate live 1h check used the embedded dashboard and a local TCP endpoint. [Test conditions and remaining Linux checks](../handoff.md#live-timeline-v02)

## Pending verification

The browser harness in web/visual-test.cjs requires Playwright Core with Chromium, a local build and Go. From the repository root, `node web/visual-test.cjs` targets 1440×900, 1024×768, 768×1024 and 390×844. It intercepts requests with an offline fixture derived from the example bundle, simulates an open incident on Now and marks screenshots DEMO. The optional `--before` run expects the original built files in dist/before. Screenshot output directories are dist/visual and dist/baseline. Interactive visual refinement, zoom, print inspection and browser frame-time measurements remain open.

The local race command requires CGO and a suitable compiler. Linux network namespaces, live soak, systemd installation, release packaging, seven-day hardware validation, desktop Wireshark review, external testers and a tagged release remain unverified here.

## ABYSSAL assets and development tools

Space Grotesk and JetBrains Mono use the Latin variable WOFF2 files from Fontsource Variable 5.3.1. Both are licensed under SIL OFL 1.1. [Space Grotesk license](space-grotesk-LICENSE.txt) · [JetBrains Mono license](jetbrains-mono-LICENSE.txt)

The renderer uses Canvas 2D and a local SVG fallback. The UI state tests compile with the esbuild already installed by Vite. The optional screenshot harness uses a separately installed Playwright Core and Chromium. The README animation was encoded offline using @napi-rs/canvas. These tools run during development only.
