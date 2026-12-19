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
  selected: number;
}

export default function LatencyChart({ title, subtitle, series, selected, height = 170 }: Props) {
  const chart = useRef<uPlot | null>(null);
  const host = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const el = host.current;
    if (!el || series.points.length === 0) return;

    // Explicit nulls prevent uPlot from bridging missing buckets.
    const points = series.points.flatMap((p, i) => {
      const prev = series.points[i - 1];
      if (!prev || Date.parse(p.at) - Date.parse(prev.at) <= series.bucket_s * 1000) return [p];
      return [{ ...p, at: new Date(Date.parse(prev.at) + series.bucket_s * 1000).toISOString(), total: 0, ok: 0 }, p];
    });
    const xs = points.map((p) => new Date(p.at).getTime() / 1000);
    const median = points.map((p) => (p.ok > 0 ? p.median_ms : null));
    const p95 = points.map((p) => (p.ok > 0 ? p.p95_ms : null));
    const loss = points.map((p) => (p.total ? p.loss * 100 : null));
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
          stroke: "#bca9ce",
          grid: { stroke: "#362044", width: 1 },
          ticks: { stroke: "#362044", width: 1 },
          font: "11px system-ui, sans-serif",
          space: 56,
        },
        {
          stroke: "#bca9ce",
          grid: { stroke: "#362044", width: 1 },
          ticks: { stroke: "#362044", width: 1 },
          font: "11px system-ui, sans-serif",
          size: 48,
          label: "ms",
        },
        {
          stroke: "#ff426c",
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
          stroke: "#ff426c",
          width: 0,
          fill: "rgba(224, 108, 117, 0.28)",
          points: { show: true, size: 4, fill: "#ff426c" },
          scale: "loss",
          spanGaps: false,
        },
      ],
    };
    const u = new uPlot(opts, data, el);

    chart.current = u;
    const ro = new ResizeObserver(() => {
      const w = Math.max(220, el.clientWidth || 300);
      if (w !== u.width) u.setSize({ width: w, height });
    });
    ro.observe(el);
    return () => {
      ro.disconnect();
      chart.current = null;
      u.destroy();
    };
  }, [series, height]);

  useEffect(() => {
    const plot = chart.current;
    if (plot) plot.setCursor({ left: plot.valToPos(selected / 1000, "x"), top: 0 });
  }, [selected, series]);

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
