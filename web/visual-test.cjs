// Run from the repository root with playwright-core and its Chromium installed.
const { chromium } = require("playwright-core");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const assert = require("node:assert/strict");
const before = process.argv.includes("--before");
const root = before ? "dist/before" : "web/dist";
const folder = before ? "dist/baseline" : "dist/visual";
fs.mkdirSync(folder, { recursive: true });
const readFixture = (...args) => JSON.parse(execFileSync("go", ["run", "tools/ui-fixture/main.go", ...args]));
const fixture = readFixture();
const { incident, raw } = fixture;
const coverage = [{ started_at: incident.window_from, ended_at: incident.window_to, watching: true }];
const probes = {};
const layers = new Map();
for (const { layer, at, kind, data } of raw) {
  if (!kind.startsWith("probe.")) continue;
  const p = (probes[layer] ??= { ok: 0, probes: 0 });
  p.probes++;
  p.last_probe_at = at;
  p.last_ok = kind === "probe.ok";
  if (p.last_ok) p.ok++;
  if (!layers.has(layer)) layers.set(layer, { layer, series: [] });
  const series = layers.get(layer).series;
  let entry = series.find((s) => s.target === data.target);
  if (!entry) {
    entry = { role: data.role, proto: data.proto, target: data.target, bucket_s: 1, points: [] };
    series.push(entry);
  }
  entry.points.push({
    at,
    ok: +p.last_ok,
    total: 1,
    loss: +!p.last_ok,
    median_ms: data.latency_ms,
    p95_ms: data.latency_ms,
  });
}
const status = {
  source: "demo",
  at: incident.window_to,
  daemon_running: true,
  current_coverage: coverage[0],
  probes,
  incidents: { open: 1, latest_id: incident.id },
  network: incident.network,
};
async function run() {
  const browser = await chromium.launch({ headless: true });
  try {
    const page = await browser.newPage({ timezoneId: "UTC", reducedMotion: "reduce" });
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    page.on("console", (m) => {
      if (m.type() === "error") errors.push(m.text());
    });
    await page.clock.setFixedTime(new Date(incident.ended_at));
    await page.addInitScript(() => {
      localStorage.setItem("lastgasp.token", "fixture-only");
      window.EventSource = class extends EventTarget {
        constructor() {
          super();
          window.stream = this;
        }
        close() {}
      };
    });
    await page.route("**/*", async (route) => {
      const url = new URL(route.request().url());
      if (url.origin !== "http://127.0.0.1:8919") {
        errors.push("off-origin");
        return route.abort();
      }
      const path = url.pathname;
      if (path === "/")
        return route.fulfill({
          path: root + "/index.html",
          headers: {
            "Content-Security-Policy": "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:",
          },
        });
      if (path.startsWith("/assets/")) return route.fulfill({ path: root + path });
      if (path === "/v1/status") return route.fulfill({ json: status });
      if (path === "/v1/networks") return route.fulfill({ json: { networks: [] } });
      if (path === "/v1/coverage") return route.fulfill({ json: { coverage } });
      if (path === "/v1/timeline")
        return route.fulfill({
          json: {
            since: url.searchParams.get("since"),
            until: url.searchParams.get("until"),
            layers: [...layers.values()],
            coverage,
            coverage_gap: [],
            incidents: [incident],
          },
        });
      if (path.endsWith("/replay")) {
        const at = url.searchParams.get("at");
        return route.fulfill({ json: at ? readFixture(at) : fixture });
      }
      const row = page.url().includes("#/now")
        ? { ...incident, phase: "open", ended_at: undefined, closed_at: undefined }
        : incident;
      return route.fulfill({ json: { incidents: [row], incident: row } });
    });
    const emit = () =>
      page.evaluate(
        (status) => window.stream.dispatchEvent(new MessageEvent("status", { data: JSON.stringify({ status }) })),
        status,
      );
    for (const [width, height] of [
      [1440, 900],
      [1024, 768],
      [768, 1024],
      [390, 844],
    ]) {
      await page.setViewportSize({ width, height });
      for (const [name, hash, selector] of [
        ["now", "now", ".rung"],
        ["timeline", "timeline", ".tl-label"],
        ["incident", "incident/" + incident.id, ".table"],
      ]) {
        await page.goto("http://127.0.0.1:8919/?view=" + name + width + "#/" + hash);
        await page.waitForSelector(selector, { timeout: 6000 });
        await emit();
        await page.evaluate(() => {
          const label = document.querySelector(".brand");
          if (!label.textContent.includes("DEMO")) label.append(" · DEMO");
          scrollTo(0, 0);
        });
        await page.evaluate(()=>document.fonts.ready);
        await page.waitForTimeout(600);
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
        console.log(name, width, overflow);
        if (!before && overflow > 0) errors.push(name + " overflow " + overflow);
        await page.screenshot({ path: folder + "/" + name + "-" + width + ".png" });
        if (before) continue;
        if (name === "now") {
          assert.ok((await page.locator(".diagnosis").innerText()).includes(incident.verdict.verdict));
          await page.evaluate(() => window.stream.onerror(new Event("error")));
          await page.getByText("Network status unknown").waitFor();
          assert.equal(await page.locator(".rung.is-unknown").count(), 6);
          await page.screenshot({path:folder+"/disconnected-"+width+".png"});
          await emit();
        } else if (name === "timeline") {
          await page.getByLabel("Inspect timeline").press("ArrowLeft");
        } else {
          assert.equal(await page.locator("tbody tr").count(), fixture.packets.length);
          assert.equal(await page.locator('a[href*="token="]').count(), 0);
        }
      }
    }
    assert.deepEqual(errors, []);
  } finally {
    await browser.close();
  }
}
run().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
