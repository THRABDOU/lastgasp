// CoverageBar draws a compact horizontal coverage strip: watched stretches,
// not-watching gaps (explicit rows and uncovered time) and incident marks.

import type { Coverage, Incident } from "../api";

export interface CoverageBarProps {
  since: string;
  until: string;
  coverage: Coverage[];
  incidents?: Incident[];
  height?: number;
  onIncidentClick?: (id: string) => void;
}

export interface Segment {
  kind: "watching" | "gap";
  from: number;
  to: number;
  label: string;
}

// coverageSegments turns coverage rows + incidents into positioned segments
// over [startMs, endMs]. Gaps include both explicit Watching=false rows and
// stretches with no coverage row at all.
export function coverageSegments(
  coverage: Coverage[],
  incidents: Incident[],
  startMs: number,
  endMs: number,
): { gaps: Segment[]; incidents: { inc: Incident; left: number; width: number }[] } {
  const span = Math.max(1, endMs - startMs);
  const clamp = (t: number) => Math.max(startMs, Math.min(endMs, t));
  const rows = coverage
    .map((c) => ({
      ...c,
      from: new Date(c.started_at).getTime(),
      to: c.ended_at ? new Date(c.ended_at).getTime() : endMs,
    }))
    .filter((c) => c.to > startMs && c.from < endMs)
    .sort((a, b) => a.from - b.from);

  const gaps: Segment[] = [];
  let cursor = startMs;
  let lastGapFrom = -1;
  let lastGapTo = -1;
  const pushGap = (from: number, to: number, label: string) => {
    from = clamp(from);
    to = clamp(to);
    if (to <= from) return;
    if (from === lastGapFrom && to === lastGapTo) return;
    if (to - from < 1) return;
    lastGapFrom = from;
    lastGapTo = to;
    gaps.push({ kind: "gap", from, to, label });
  };
  for (const c of rows) {
    const from = clamp(c.from);
    const to = clamp(c.to);
    if (from > cursor) pushGap(cursor, from, "no coverage recorded");
    if (!c.watching) pushGap(from, to, c.reason || "not watching");
    if (to > cursor) cursor = to;
  }
  if (cursor < endMs) pushGap(cursor, endMs, "no coverage recorded");

  const incs = incidents
    .filter(
      (inc) =>
        Date.parse(inc.started_at) <= endMs &&
        Date.parse(inc.ended_at || inc.closed_at || new Date(endMs).toISOString()) >= startMs,
    )
    .map((inc) => {
      const s = clamp(new Date(inc.started_at).getTime());
      const eRow = inc.ended_at || inc.closed_at;
      const e = clamp(eRow ? new Date(eRow).getTime() : endMs);
      return {
        inc,
        left: ((s - startMs) / span) * 100,
        width: Math.max(0.35, ((Math.max(e, s) - s) / span) * 100),
      };
    })
    .filter((x) => x.left >= 0 && x.left <= 100);

  return {
    gaps: gaps.map((g) => ({
      ...g,
      from: ((g.from - startMs) / span) * 100,
      to: ((g.to - startMs) / span) * 100,
    })) as Segment[],
    incidents: incs,
  };
}

export default function CoverageBar({ since, until, coverage, incidents = [], onIncidentClick }: CoverageBarProps) {
  const startMs = new Date(since).getTime();
  const endMs = new Date(until).getTime();
  const { gaps, incidents: marks } = coverageSegments(coverage, incidents, startMs, endMs);
  return (
    <div className="tl-track coverage" style={{ height: 26 }} title="Coverage: watched time and gaps">
      {marks.map(({ inc, left, width }) => (
        <button
          aria-label={"Open incident " + inc.id}
          key={inc.id}
          className={`tl-marker${inc.kind === "degradation" ? " degraded" : ""}${inc.phase === "open" ? " open" : ""}`}
          style={{ left: `${left}%`, width: `${Math.max(width, 0.35)}%` }}
          title={inc.verdict?.verdict || inc.id}
          onClick={() => onIncidentClick?.(inc.id)}
        />
      ))}
      {gaps.map((g, i) => (
        <div
          key={i}
          className="tl-gap"
          style={{ left: `${g.from}%`, width: `${Math.max(0.2, g.to - g.from)}%` }}
          title={g.label}
        />
      ))}
    </div>
  );
}
