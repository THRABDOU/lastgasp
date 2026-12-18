// LatencyChart renders one timeline series with uPlot: latency percentiles
// for successful probes and loss as a second axis.

import { useEffect, useRef } from "react";
import uPlot from "uplot";
import "uplot/dist/uPlot.min.css";
import { protoColor, type TimelineSeries } from "../api";

interface Props {
  title: string;
  subtitle?: string;
  series: TimelineSeries;
  height?: number;
}

export default function LatencyChart({ title, subtitle, series, height = 170 }: Props) {
  const host = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const el = host.current;
    if (!el || series.points.length === 0) return;

    const xs = series.points.map((p) => new Date(p.at).getTime() / 1000);
    const median = series.points.map((p) => (p.ok > 0 ? p.median_ms : null));
    const p95 = series.points.map((p) => (p.ok > 0 ? p.p95_ms : null));
    const loss = series.points.map((p) => p.loss * 100);
    const color = protoColor(series.role.split("-")[0] || "");
    const data: uPlot.AlignedData = [xs, median, p95, loss];
    const width = Math.max(220, el.clientWidth || 300);
    const opts: uPlot.Options = {
      width,
      height,
      padding: [10, 10, 4, 4],
      legend: { show: false },
      cursor: { drag: { x: false, y: false }, points: { size: 5 } },
      scales: { x: { time: true }, y: { auto: true }, loss: { auto: true, range: [0, 100] } },
      axes: [
        {
          stroke: "#5d6a7c",
          grid: { stroke: "#1b222c", width: 1 },
          ticks: { stroke: "#1b222c", width: 1 },
          font: "11px system-ui, sans-serif",
          space: 56,
        },
        {
          stroke: "#5d6a7c",
          grid: { stroke: "#1b222c", width: 1 },
          ticks: { stroke: "#1b222c", width: 1 },
          font: "11px system-ui, sans-serif",
          size: 48,
          label: "ms",
        },
        {
          stroke: "#e06c75",
          grid: { show: false },
          ticks: { show: false },
          font: "11px system-ui, sans-serif",
          size: 44,
          scale: "loss",
          side: 1,
          label: "% loss",
        },
      ],
      series: [
        { label: "time", value: (_u, v) => (v == null ? "—" : new Date(v * 1000).toLocaleTimeString()) },
        { label: "median", stroke: color, width: 1.6, points: { show: false }, spanGaps: false },
        { label: "p95", stroke: color, width: 1.2, dash: [5, 4], points: { show: false }, spanGaps: false },
        {
          label: "loss",
          stroke: "#e06c75",
          width: 0,
          fill: "rgba(224, 108, 117, 0.28)",
          points: { show: true, size: 4, fill: "#e06c75" },
          scale: "loss",
          spanGaps: false,
        },
      ],
    };
    const u = new uPlot(opts, data, el);

    const ro = new ResizeObserver(() => {
      const w = Math.max(220, el.clientWidth || 300);
      if (w !== u.width) u.setSize({ width: w, height });
    });
    ro.observe(el);
    return () => {
      ro.disconnect();
      u.destroy();
    };
  }, [series, height]);

  return (
    <div className="chart-card">
      <div className="chart-title">
        <span style={{ color: "var(--text)" }}>{title}</span>
        <span>{subtitle || series.target || series.role}</span>
      </div>
      {series.points.length === 0 ? <div className="empty small">No samples in this window.</div> : <div ref={host} />}
    </div>
  );
}
