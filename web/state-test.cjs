// Run with Node after npm ci. Compile the same components Vite consumes.
const { buildSync } = require("esbuild");
const assert = require("node:assert/strict");
const React = require("react");
const { renderToStaticMarkup } = require("react-dom/server");
const fs = require("node:fs");
const path = require("node:path");
const entry = path.join(__dirname, "node_modules", ".abyssal-test-" + process.pid + ".cjs");
buildSync({
  stdin: {
    contents: `
    export {buildRungs} from "./src/components/LayerLadder";
    export {coverageSegments} from "./src/components/CoverageBar";
    export {layerBands} from "./src/screens/Timeline";
    export {default as Medusa,observeMedusa} from "./src/components/Medusa";
    export {default as PacketList} from "./src/components/PacketList";
    export {default as ExportButtons} from "./src/components/ExportButtons";
    export {default as Now} from "./src/screens/Now";
    export {LAYERS} from "./src/api";
  `,
    resolveDir: __dirname,
  },
  bundle: true,
  platform: "node",
  external: ["react", "react/*"],
  loader: { ".css": "empty", ".svg": "text" },
  jsx: "automatic",
  outfile: entry,
});
const {
  buildRungs,
  coverageSegments,
  layerBands,
  Now,
  Medusa,
  observeMedusa,
  PacketList,
  ExportButtons,
  LAYERS,
} = require(entry);
fs.unlinkSync(entry);
const render = (component, props) => renderToStaticMarkup(React.createElement(component, props));
const unknown = buildRungs(null);
assert.equal(unknown.filter((r) => r.state === "unknown").length, 6);
for (const layer of LAYERS) {
  for (const [status, expected] of Object.entries({
    broken: "down",
    degraded: "degraded",
    unknown: "unknown",
    recovering: "recovering",
    suspect: "suspect",
  })) {
    const rungs = buildRungs({ broken_layer: layer, status });
    assert.equal(rungs.find((r) => r.layer === layer).state, expected);
    assert.ok(rungs.every((r) => r.layer === layer || r.state === "unknown"));
    assert.ok(render(Medusa, { states: rungs.map((r) => r.state), active: true }).includes(layer + " " + expected));
  }
}
for (const last_ok of [true, false]) {
  const [link] = buildRungs(null, { link: { probes: 1, ok: +last_ok, last_ok } });
  assert.equal(link.state, last_ok ? "up" : "suspect");
}
const point = (at, ok, total) => ({ at: new Date(at).toISOString(), ok, total });
const bands = layerBands(
  { series: [{ bucket_s: 1, points: [point(0, 1, 2), point(1000, 1, 6), point(3000, 0, 0)] }] },
  0,
  4000,
);
assert.equal(bands.length, 2);
assert.equal(bands[0].width, 50);
assert.match(bands[0].detail, /75%/);
assert.equal(bands[1].kind, "unknown");
assert.equal(coverageSegments([], [], 0, 100).gaps[0].to, 100);
assert.ok(!render(ExportButtons, { incidentID: "id" }).includes("token="));
assert.ok(render(PacketList, { packets: [], selected: 0 }).includes("No matching"));
const hostile = { at: new Date(0).toISOString(), length: 42, kept: 36, note: "<script>test</script>" };
const table = render(PacketList, { packets: Array(101).fill(hostile), selected: 0 });
assert.ok(table.includes("&lt;script&gt;") && table.includes("Page 1 / 2"));
assert.equal(table.match(/<td class="mono">42 B/g).length, 100);
console.log("Passed layer states, MEDUSA labels, loss, gaps, exports, empty and hostile packet fixtures.");

const status = {
  at: new Date(0).toISOString(),
  daemon_running: false,
  probes: { link: { probes: 2, ok: 2, last_ok: true } },
};
const stale = render(Now, { status, watching: false });
assert.match(stale, /Network status unknown/);
assert.equal(stale.match(/rung is-unknown/g).length, 6);
assert.ok(!stale.includes("Everything looks healthy"));

let visibility;
let frames = 0;
let cleaned = 0;
const motion = new EventTarget();
global.document = Object.assign(new EventTarget(), { hidden: false });
global.innerWidth = 1000;
global.devicePixelRatio = 3;
global.matchMedia = () => motion;
global.IntersectionObserver = class {
  constructor(callback) {
    visibility = callback;
  }
  observe() {}
  disconnect() {
    cleaned++;
  }
};
global.ResizeObserver = class {
  observe() {}
  disconnect() {
    cleaned++;
  }
};

const scheduled = new Set();
global.requestAnimationFrame = () => {
  scheduled.add(++frames);
  return frames;
};
global.cancelAnimationFrame = (id) => scheduled.delete(id);
const canvas = { clientWidth: 500, clientHeight: 420 };
const noop = () => {};
const ctx = new Proxy(
  { canvas, createRadialGradient: () => ({ addColorStop: noop }) },
  { get: (target, key) => target[key] ?? noop },
);
const stop = observeMedusa(
  canvas,
  ctx,
  LAYERS.map(() => "up"),
  true,
  false,
  false,
);
visibility([{ isIntersecting: true }]);
assert.equal(canvas.width, 1000);
assert.equal(scheduled.size, 1);
document.hidden = true;
document.dispatchEvent(new Event("visibilitychange"));
assert.equal(scheduled.size, 0);
document.hidden = false;
document.dispatchEvent(new Event("visibilitychange"));
assert.equal(scheduled.size, 1);
visibility([{ isIntersecting: false }]);
assert.equal(scheduled.size, 0);
motion.matches = true;
visibility([{ isIntersecting: true }]);
assert.equal(scheduled.size, 0);
motion.matches = false;
motion.dispatchEvent(new Event("change"));
assert.equal(scheduled.size, 1);
stop();
assert.equal(scheduled.size, 0);
assert.equal(cleaned, 2);
document.dispatchEvent(new Event("visibilitychange"));
assert.equal(scheduled.size, 0);
console.log("Passed disconnected Now, DPR cap, visibility, reduced motion and observer cleanup.");
