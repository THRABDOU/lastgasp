import { useEffect, useMemo, useRef, useState } from "react";
import {
  LAYERS,
  UnauthorizedError,
  fmtClock,
  fmtDuration,
  fmtTime,
  getTimeline,
  type Incident,
  type LayerName,
  type Timeline,
  type TimelineLayer,
} from "../api";
import CoverageBar from "../components/CoverageBar";
import IncidentBadge, { incidentTone } from "../components/IncidentBadge";

interface Props {
  connected: boolean;
  onUnauthorized: () => void;
  navigate: (hash: string) => void;
}

type BandKind = "ok" | "degraded" | "broken" | "unknown";

interface Band {
  kind: BandKind;
  left: number;
  width: number;
  detail: string;
}

const REQUEST_TIMEOUT_MS = 30_000;

// Longer windows scan more samples and use coarser buckets.
const RANGES = [
  { label: "1 h", hours: 1, refreshMs: 10_000 },
  { label: "6 h", hours: 6, refreshMs: 10_000 },
  { label: "24 h", hours: 24, refreshMs: 30_000 },
  { label: "7 d", hours: 168, refreshMs: 60_000 },
];

const BAND_COLORS: Record<BandKind, string> = {
  ok: "rgba(76, 222, 154, 0.62)",
  degraded: "rgba(232, 189, 101, 0.72)",
  broken: "rgba(255, 66, 108, 0.78)",
  unknown: "rgba(145, 132, 159, 0.34)",
};

// layerBands turns one layer's bucketed points into coloured spans across the
// window. Samples of a layer are aggregated per bucket; a bucket is healthy
// when nothing failed, degraded when some probes failed, broken when all did.
export function layerBands(layer: TimelineLayer, startMs: number, endMs: number): Band[] {
  const span = Math.max(1, endMs - startMs);
  const buckets = new Map<number, { ok: number; total: number; bucketS: number; bucketMs: number }>();
  for (const s of layer.series) {
    for (const p of s.points) {
      const t = new Date(p.at).getTime();
      const cur = buckets.get(t) ?? { ok: 0, total: 0, bucketS: s.bucket_s, bucketMs: s.bucket_s * 1000 };
      cur.ok += p.ok;
      cur.total += p.total;
      cur.bucketS = s.bucket_s;
      cur.bucketMs = s.bucket_s * 1000;
      buckets.set(t, cur);
    }
  }
  const times = [...buckets.keys()].sort((a, b) => a - b);
  const raw: { kind: BandKind; from: number; to: number; loss: number; total: number }[] = [];
  for (const t of times) {
    const b = buckets.get(t)!;
    const from = Math.max(startMs, t);
    const to = Math.min(endMs, t + b.bucketMs);
    if (to <= from) continue;
    const loss = b.total > 0 ? (b.total - b.ok) / b.total : 0;
    const kind: BandKind = !b.total ? "unknown" : loss === 0 ? "ok" : b.ok > 0 ? "degraded" : "broken";
    const prev = raw[raw.length - 1];
    if (prev && prev.kind === kind && Math.abs(prev.to - from) < 1) {
      prev.to = to;
      prev.loss = (prev.loss * prev.total + loss * b.total) / (prev.total + b.total);
      prev.total += b.total;
    } else {
      raw.push({ kind, from, to, loss, total: b.total });
    }
  }
  return raw.map((r) => ({
    kind: r.kind,
    left: ((r.from - startMs) / span) * 100,
    width: ((r.to - r.from) / span) * 100,
    detail: `${Math.round(r.loss * 100)}% loss over ${fmtClock(new Date(r.from).toISOString())}`,
  }));
}

function incidentSpan(inc: Incident, endMs: number): { from: number; to: number; open: boolean } {
  const from = new Date(inc.started_at).getTime();
  const endRow = inc.ended_at || inc.closed_at;
  const open = inc.phase === "open" || !endRow;
  const to = endRow ? new Date(endRow).getTime() : endMs;
  return { from, to: Math.max(to, from), open };
}

function gapsFor(tl: Timeline, startMs: number, endMs: number) {
  const span = Math.max(1, endMs - startMs);
  const clamp = (t: number) => Math.max(startMs, Math.min(endMs, t));
  const rows = tl.coverage
    .map((c) => ({
      ...c,
      from: new Date(c.started_at).getTime(),
      to: c.ended_at ? new Date(c.ended_at).getTime() : endMs,
    }))
    .filter((c) => c.to > startMs && c.from < endMs)
    .sort((a, b) => a.from - b.from);
  const gaps: { from: number; to: number; label: string; explicit: boolean }[] = [];
  let cursor = startMs;
  const add = (from: number, to: number, label: string, explicit: boolean) => {
    from = clamp(from);
    to = clamp(to);
    if (to <= from) return;
    gaps.push({ from, to, label, explicit });
  };
  for (const c of rows) {
    const from = clamp(c.from);
    const to = clamp(c.to);
    if (from > cursor) add(cursor, from, "no coverage recorded", false);
    if (!c.watching) add(from, to, c.reason || "not watching", true);
    if (to > cursor) cursor = to;
  }
  if (cursor < endMs) add(cursor, endMs, "no coverage recorded", false);
  return gaps.map((g) => ({
    ...g,
    left: ((g.from - startMs) / span) * 100,
    width: ((g.to - g.from) / span) * 100,
  }));
}

interface TooltipState {
  x: number;
  y: number;
  title: string;
  lines: string[];
}

export default function TimelineScreen({ connected, onUnauthorized }: Props) {
  const [range, setRange] = useState(RANGES[2]);
  const { hours, refreshMs } = range;
  const [tl, setTl] = useState<Timeline | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [tip, setTip] = useState<TooltipState | null>(null);
  const [selectedAt, setSelectedAt] = useState<number | null>(null);
  const [updatedAt, setUpdatedAt] = useState("");
  const reqSeq = useRef(0);
  const refresh = useRef<() => void>();
  const pinnedUntil = selectedAt === null ? undefined : tl?.until;

  useEffect(() => {
    let timer: number | undefined;
    let request: AbortController | undefined;

    const cancel = () => {
      clearTimeout(timer);
      ++reqSeq.current;
      request?.abort();
    };

    const load = async () => {
      if (document.hidden) return;
      cancel();
      const seq = reqSeq.current;
      const controller = new AbortController();
      request = controller;
      const timeout = window.setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
      setLoading(true);
      try {
        const end = pinnedUntil ? new Date(pinnedUntil) : new Date();
        const start = new Date(end.getTime() - hours * 3600 * 1000);
        const doc = await getTimeline(start, end, controller.signal);
        if (seq !== reqSeq.current) return;
        setTl(doc);
        setTip(null);
        setUpdatedAt(new Date().toISOString());
        setError("");
      } catch (err) {
        if (seq !== reqSeq.current) return;
        if (err instanceof UnauthorizedError) {
          onUnauthorized();
          return;
        }
        const message = err instanceof Error ? err.message : String(err);
        setError(controller.signal.aborted ? "Request timed out" : message);
      } finally {
        clearTimeout(timeout);
        if (seq === reqSeq.current) {
          request = undefined;
          setLoading(false);
          // Schedule after completion so a slow query never overlaps the next poll.
          if (!pinnedUntil) timer = window.setTimeout(load, refreshMs);
        }
      }
    };

    const sync = () => {
      if (document.hidden || pinnedUntil) {
        cancel();
        setLoading(false);
      } else {
        void load();
      }
    };
    refresh.current = load;
    document.addEventListener("visibilitychange", sync);
    window.addEventListener("online", sync);
    sync();
    return () => {
      document.removeEventListener("visibilitychange", sync);
      window.removeEventListener("online", sync);
      cancel();
    };
  }, [hours, refreshMs, pinnedUntil, onUnauthorized]);

  const startMs = tl ? new Date(tl.since).getTime() : 0;
  const endMs = tl ? new Date(tl.until).getTime() : 0;
  const inspectionTime = selectedAt ?? endMs;
  const cursor = ((inspectionTime - startMs) / Math.max(1, endMs - startMs)) * 100;
  // The visible window ends at the right edge of its last half-open bucket.
  const inspect = Math.min(cursor, 100 - 1e-9);
  const byLayer = useMemo(() => {
    const m = new Map<string, TimelineLayer>();
    for (const l of tl?.layers || []) m.set(l.layer, l);
    return m;
  }, [tl]);
  const tracks = useMemo(
    () => new Map([...byLayer].map(([name, layer]) => [name, layerBands(layer, startMs, endMs)])),
    [byLayer, startMs, endMs],
  );
  const gaps = useMemo(() => (tl ? gapsFor(tl, startMs, endMs) : []), [tl, startMs, endMs]);
  const incidents = tl?.incidents || [];

  const tickLabels = useMemo(() => {
    if (!tl) return [] as string[];
    const n = 4;
    const out: string[] = [];
    for (let i = 0; i <= n; i++) {
      const t = startMs + ((endMs - startMs) * i) / n;
      const d = new Date(t);
      const label =
        hours > 48
          ? `${d.toLocaleDateString(undefined, { month: "short", day: "numeric" })} ${d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" })}`
          : d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
      out.push(label);
    }
    return out;
  }, [tl, startMs, endMs, hours]);

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Timeline</h1>
          <p>
            {tl ? (
              <>
                Local time · {fmtTime(tl.since)} → {fmtTime(tl.until)}
                {" · "}
                {tl.layers.some((l) => l.series.some((s) => s.points.length > 0))
                  ? `bucket ${tl.layers.flatMap((l) => l.series).find((s) => s.points.length > 0)?.bucket_s ?? "—"} s`
                  : "no samples"}
              </>
            ) : (
              error ? "Timeline unavailable" : "Loading…"
            )}
          </p>
          {tl && (
            <p className="small">
              {error || !connected ? "Stale" : pinnedUntil ? "Inspecting history" : "Live"}
              {" · Last updated "}
              {fmtClock(updatedAt)}
            </p>
          )}
        </div>
        <div className="row">
          <div className="seg" role="group" aria-label="Time range">
            {RANGES.map((r) => (
              <button
                aria-pressed={hours === r.hours}
                key={r.hours}
                className={hours === r.hours ? "on" : ""}
                onClick={() => {
                  setSelectedAt(null);
                  setTip(null);
                  setRange(r);
                }}
              >
                {r.label}
              </button>
            ))}
          </div>
          {pinnedUntil && (
            <button className="btn small" onClick={() => setSelectedAt(null)}>
              Resume live
            </button>
          )}
          <button className="btn small" onClick={() => refresh.current?.()} disabled={loading}>
            {loading ? "Refreshing…" : "Refresh"}
          </button>
        </div>
      </div>

      {error && (
        <div className="error-box">
          Could not load the timeline: {error}
          <div style={{ marginTop: 10 }}>
            <button className="btn small" onClick={() => refresh.current?.()} disabled={loading}>
              Retry
            </button>
          </div>
        </div>
      )}

      {!tl && loading && <div className="loading">Loading the timeline…</div>}

      {tl && (
        <>
          <section className="card">
            <h2>Network ladder over time</h2>
            {(!tl.layers || tl.layers.length === 0) && tl.coverage.length === 0 && gaps.length === 0 && (
              <div className="empty">No samples were recorded in this window.</div>
            )}
            <div className="tl-wrap" onMouseLeave={() => setTip(null)}>
              <div className="tl-axis">
                <span />
                <div className="tl-ticks">
                  {tickLabels.map((t, i) => (
                    <span key={i}>{t}</span>
                  ))}
                </div>
              </div>
              {LAYERS.map((name) => {
                const layer = byLayer.get(name);
                const bands = tracks.get(name) ?? [];
                const layerIncidents = incidents
                  .map((inc) => ({ inc, span: incidentSpan(inc, endMs) }))
                  .filter(({ span }) => span.to >= startMs && span.from <= endMs);
                const span = Math.max(1, endMs - startMs);
                return (
                  <div className="tl-row" key={name}>
                    <div className="tl-label">
                      {name}
                      <small>{layer ? `${layer.series.length} series` : "no data"}</small>
                    </div>
                    <div
                      className="tl-track"
                      onClick={(e) => {
                        if (e.target instanceof HTMLButtonElement) return;
                        const rect = e.currentTarget.getBoundingClientRect();
                        const ratio = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
                        setSelectedAt(startMs + ratio * span);
                      }}
                      onMouseMove={(e) => {
                        const rect = e.currentTarget.getBoundingClientRect();
                        const ratio = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
                        const at = startMs + ratio * span;
                        const iso = new Date(at).toISOString();
                        const band = bands.find((b) => ratio * 100 >= b.left && ratio * 100 <= b.left + b.width);
                        const gap = gaps.find((g) => ratio * 100 >= g.left && ratio * 100 <= g.left + g.width);
                        const lines: string[] = [];
                        if (!gap) lines.push(band ? band.detail : "no probe data at this moment");
                        if (gap) lines.push(`not watching: ${gap.label}`);
                        for (const { inc, span: sp } of layerIncidents) {
                          if (inc.layer === name && at >= sp.from && at <= sp.to) {
                            lines.push(`${inc.verdict?.status || inc.kind} · ${inc.verdict?.verdict || inc.layer}`);
                          }
                        }
                        setTip({
                          x: Math.max(4, Math.min(innerWidth - 290, e.clientX + 14)),
                          y: Math.max(4, Math.min(innerHeight - 175, e.clientY + 14)),
                          title: `${name} · ${fmtTime(iso)}`,
                          lines,
                        });
                      }}
                    >
                      <i className="cursor" style={{ left: cursor === 100 ? "calc(100% - 2px)" : cursor + "%" }} />
                      {/* base unknown */}
                      <div className="tl-band" style={{ left: "0%", width: "100%", background: BAND_COLORS.unknown }} />
                      {bands.map((b, i) => (
                        <div
                          key={i}
                          className="tl-band"
                          style={{ left: `${b.left}%`, width: `${b.width}%`, background: BAND_COLORS[b.kind] }}
                        />
                      ))}
                      {/* incidents on this layer: a solid marker at the start and a tinted span */}
                      {layerIncidents
                        .filter(({ inc }) => inc.layer === name)
                        .map(({ inc, span: sp }) => {
                          const left = ((Math.max(startMs, sp.from) - startMs) / span) * 100;
                          const width = Math.max(
                            0.4,
                            ((Math.min(endMs, sp.to) - Math.max(startMs, sp.from)) / span) * 100,
                          );
                          const tone = incidentTone(inc);
                          return (
                            <button
                              aria-label={"Open " + inc.id}
                              key={inc.id}
                              className="tl-band"
                              style={{
                                left: `${left}%`,
                                width: `${width}%`,
                                background: tone === "warn" ? "rgba(232, 189, 101, 0.3)" : "rgba(255, 66, 108, 0.3)",
                                borderLeft: `2px solid ${tone === "warn" ? "var(--warn)" : "var(--bad)"}`,
                                zIndex: 2,
                                cursor: "pointer",
                              }}
                              title={`${inc.verdict?.verdict || inc.id} — click to open`}
                              onClick={() => {
                                window.location.hash = `#/incident/${encodeURIComponent(inc.id)}`;
                              }}
                            />
                          );
                        })}
                      {/* not-watching gaps, above the bands */}
                      {gaps.map((g, i) => (
                        <div
                          key={i}
                          className="tl-gap"
                          style={{ left: `${g.left}%`, width: `${g.width}%`, zIndex: 4 }}
                          title={g.label}
                        >
                          <span className="tl-gap-label">{g.explicit ? "not watching" : "no coverage"}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                );
              })}
            </div>
            <div className="tl-axis">
              <span>Inspect</span>
              <input
                type="range"
                min="0"
                max="100"
                step="0.01"
                aria-label="Inspect timeline"
                aria-valuetext={fmtTime(new Date(inspectionTime).toISOString())}
                value={cursor}
                onChange={(e) => setSelectedAt(startMs + ((endMs - startMs) * +e.target.value) / 100)}
              />
            </div>
            <output className="inspection">
              {fmtTime(new Date(inspectionTime).toISOString())} ·{" "}
              {gaps.some((g) => inspect >= g.left && inspect < g.left + g.width)
                ? "No coverage"
                : LAYERS.map((name) => {
                    const band = tracks.get(name)?.find((b) => inspect >= b.left && inspect < b.left + b.width);
                    return name + " " + (band?.kind ?? "unknown");
                  }).join(" · ")}
            </output>
            <div className="tl-legend">
              <span>
                <span className="swatch" style={{ background: BAND_COLORS.ok }} /> healthy
              </span>
              <span>
                <span className="swatch" style={{ background: BAND_COLORS.degraded }} /> degraded (some probes failed)
              </span>
              <span>
                <span className="swatch" style={{ background: BAND_COLORS.broken }} /> broken (all probes failed)
              </span>
              <span>
                <span className="swatch" style={{ background: BAND_COLORS.unknown }} /> unknown / no data
              </span>
              <span>
                <span className="swatch gap" /> not watching
              </span>
            </div>
          </section>

          {tl.coverage_gap && tl.coverage_gap.length > 0 && (
            <section className="card">
              <h2>Not watching</h2>
              <p className="muted small" style={{ marginTop: 0 }}>
                These stretches have no evidence either way. An incident that overlaps one is marked as possibly
                incomplete.
              </p>
              <ul style={{ margin: 0, paddingLeft: 18 }}>
                {tl.coverage_gap.map((g, i) => (
                  <li key={i} className="small">
                    {g}
                  </li>
                ))}
              </ul>
            </section>
          )}

          <section className="card">
            <h2>Coverage strip</h2>
            <CoverageBar
              since={tl.since}
              until={tl.until}
              coverage={tl.coverage}
              incidents={incidents}
              onIncidentClick={(id) => {
                window.location.hash = `#/incident/${encodeURIComponent(id)}`;
              }}
            />
            <p className="muted small" style={{ marginBottom: 0 }}>
              Red marks are incidents; hatched stretches are time LastGasp was not watching.
            </p>
          </section>

          <section className="card">
            <h2>Incidents in this window · {incidents.length}</h2>
            {incidents.length === 0 ? (
              <div className="empty">No incidents in this window.</div>
            ) : (
              <div className="inc-list">
                {incidents.map((inc) => {
                  const endRow = inc.ended_at || inc.closed_at;
                  const durS = endRow
                    ? (new Date(endRow).getTime() - new Date(inc.started_at).getTime()) / 1000
                    : inc.verdict?.duration_s;
                  return (
                    <a key={inc.id} className="inc-row" href={`#/incident/${encodeURIComponent(inc.id)}`}>
                      <span className="inc-when">{fmtClock(inc.started_at)}</span>
                      <IncidentBadge tone={incidentTone(inc)}>{inc.layer || "network"}</IncidentBadge>
                      <span className="muted small">
                        {inc.kind || "outage"} · {inc.phase}
                        {inc.coverage_gap ? " · coverage gap" : ""}
                      </span>
                      <span className="inc-sentence">{inc.verdict?.verdict || inc.id}</span>
                      <span className="inc-dur">{inc.phase === "open" ? "open" : fmtDuration(durS)}</span>
                    </a>
                  );
                })}
              </div>
            )}
          </section>
        </>
      )}

      {tip && (
        <div className="tl-tooltip" style={{ left: tip.x, top: tip.y }}>
          <div style={{ color: "var(--text)", fontWeight: 600 }}>{tip.title}</div>
          {tip.lines.map((l, i) => (
            <div key={i}>{l}</div>
          ))}
        </div>
      )}
    </div>
  );
}

export type { LayerName };
