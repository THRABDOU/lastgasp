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
async function checkLiveTimeline(page, emit) {
  // Drive the real screen with a changing history and a clock independent of wall time.
  await page.clock.pauseAt(new Date("2027-01-01T00:00:00Z"));
  await page.clock.setSystemTime(new Date("2027-01-01T00:00:00Z"));
  await page.evaluate(() => {
    const originalFetch = window.fetch;
    const feed = (window.feed = { requests: [], state: "healthy" });
    window.fetch = async (url, options) => {
      if (!url.startsWith("/v1/timeline?")) return originalFetch(url, options);
      const params = new URL(url, location.href).searchParams;
      const since = params.get("since");
      const until = params.get("until");
      const hours = (Date.parse(until) - Date.parse(since)) / 3600000;
      const bucket_s = hours * 5;
      const at = new Date(Date.parse(until) - bucket_s * 1000).toISOString();
      const state = feed.state;
      feed.requests.push({ hours, until });
      if (state === "offline") throw new Error("Disconnected");
      if (state === "slow") {
        // Deliberately deliver a late response even after the caller aborts.
        options.signal.addEventListener("abort", () => (feed.aborted = true));
        await new Promise((resolve) => (feed.release = resolve));
      }
      const outage = state === "broken";
      const incidents = outage ? [{ id: "outage", layer: "internet", started_at: at, phase: "open" }] : [];
      const layers = ["link", "address", "gateway", "internet", "dns", "app"].map((layer) => ({
        layer,
        series: [{ bucket_s, points: [{ at, total: 1, ok: +!outage }] }],
      }));
      const coverage = [{ started_at: outage ? at : since, watching: true }];
      return Response.json({ since, until, layers, coverage, coverage_gap: [], incidents });
    };
    location.hash = "#/timeline";
  });
  const button = (name) => page.getByRole("button", { name, exact: true });
  const inspection = page.locator(".inspection");
  const state = (value) => page.evaluate((value) => (window.feed.state = value), value);
  const requests = () => page.evaluate(() => window.feed.requests);
  const tick = async (ms) => {
    await page.clock.fastForward(ms);
    await emit();
  };
  await inspection.waitFor();
  for (const [label, hours, interval] of [
    ["1 h", 1, 10000],
    ["6 h", 6, 10000],
    ["24 h", 24, 30000],
    ["7 d", 168, 60000],
  ]) {
    await button(label).click();
    await page.getByText("bucket " + hours * 5 + " s").waitFor();
    const before = (await requests()).at(-1);
    assert.equal(before.hours, hours);
    await state("broken");
    await tick(interval);
    await button("Open outage").waitFor();
    assert.equal(await page.locator(".tl-row .tl-gap").count(), 6);
    assert.match(await inspection.innerText(), /internet broken/);
    await state("healthy");
    await tick(interval);
    await button("Open outage").waitFor({ state: "detached" });
    assert.equal(await page.locator(".tl-row .tl-gap").count(), 0);
    assert.match(await inspection.innerText(), /internet ok/);
    assert.ok((await requests()).at(-1).until > before.until);
  }

  const slider = page.getByLabel("Inspect timeline");
  await slider.press("ArrowLeft");
  await button("Resume live").waitFor();
  const selected = await slider.getAttribute("aria-valuetext");
  const count = (await requests()).length;
  await tick(60000);
  assert.equal((await requests()).length, count);
  assert.equal(await slider.getAttribute("aria-valuetext"), selected);
  assert.ok(await slider.evaluate((el) => el === document.activeElement));
  await button("Resume live").click();
  await button("Refresh").waitFor();
  assert.equal((await requests()).length, count + 1);

  await state("offline");
  await tick(60000);
  await page.getByText(/Stale · Last updated/).waitFor();
  assert.match(await inspection.innerText(), /internet ok/);
  await state("healthy");
  await tick(60000);
  await page.getByText(/Live · Last updated/).waitFor();
  await state("offline");
  await tick(60000);
  await button("Retry").waitFor();
  await state("healthy");
  await button("Retry").click();
  await page.getByText(/Live · Last updated/).waitFor();

  const hide = (hidden) => page.evaluate((hidden) => {
    Object.defineProperty(document, "hidden", { value: hidden, configurable: true });
    document.dispatchEvent(new Event("visibilitychange"));
  }, hidden);
  await hide(true);
  const hiddenCount = (await requests()).length;
  await tick(60000);
  assert.equal((await requests()).length, hiddenCount);
  await hide(false);
  await button("Refresh").waitFor();
  assert.equal((await requests()).length, hiddenCount + 1);

  await state("slow");
  await tick(60000);
  await button("Refreshing…").waitFor();
  const pending = (await requests()).length;
  await tick(10000);
  assert.equal((await requests()).length, pending);
  await state("healthy");
  await button("1 h").click();
  await page.getByText("bucket 5 s").waitFor();
  assert.ok(await page.evaluate(() => window.feed.aborted));
  await page.evaluate(() => window.feed.release());
  await tick(1000);
  assert.match(await page.locator(".page-head").innerText(), /bucket 5 s/);
  await page.getByRole("link", { name: "Now" }).click();
  await inspection.waitFor({ state: "detached" });
  await tick(60000);
  assert.equal((await requests()).length, pending + 1);
  console.log("Passed live Timeline updates, inspection, reconnect, visibility, stale responses and cleanup.");
}

async function run() {
  const browser = await chromium.launch({ headless: true, executablePath: process.env.CHROMIUM_PATH });
  try {
    const page = await browser.newPage({ timezoneId: "UTC", reducedMotion: "reduce" });
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    page.on("console", (m) => {
      if (m.type() === "error") errors.push(m.text());
    });
    await page.clock.install({ time: new Date(incident.ended_at) });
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
    if (!before) await checkLiveTimeline(page, emit);
    assert.deepEqual(errors, []);
  } finally {
    await browser.close();
  }
}
run().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
