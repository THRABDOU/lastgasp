// LayerLadder shows the six rungs of the network ladder and what is known
// about each one right now. States come from the latest incident verdict
// (broken_layer + ruled_out) and from the live probe counters.

import { LAYERS, fmtTime, type ProbeCounters, type Verdict } from "../api";

export type RungState = "up" | "down" | "degraded" | "unknown";

export interface Rung {
  layer: string;
  state: RungState;
  ruledOut: boolean;
  detail: string;
}

export function buildRungs(verdict: Verdict | null | undefined, probes: Record<string, ProbeCounters> | undefined): Rung[] {
  const broken = verdict?.broken_layer || "";
  const status = (verdict?.status || "").toLowerCase();
  const ruledOut = new Set((verdict?.ruled_out || []).map((l) => l.toLowerCase()));
  return LAYERS.map((layer) => {
    const p = probes?.[layer];
    let state: RungState = "unknown";
    let detail = "no probes recorded yet";
    if (p && p.probes > 0) {
      const okPct = Math.round((p.ok / p.probes) * 100);
      state = p.last_ok ? "up" : "down";
      detail = `${p.ok}/${p.probes} probes ok (${okPct}%)` + (p.last_probe_at ? ` · last ${fmtTime(p.last_probe_at)}` : "");
    }
    if (broken === layer) {
      if (status === "degraded") state = "degraded";
      else state = "down";
      if (p && p.probes > 0) {
        detail = `${p.ok}/${p.probes} probes ok · this is where it broke`;
      } else {
        detail = "the evidence points at this layer";
      }
    } else if (ruledOut.has(layer)) {
      detail = `${detail} · ruled out`;
    }
    return { layer, state, ruledOut: ruledOut.has(layer), detail };
  });
}

export default function LayerLadder({ rungs }: { rungs: Rung[] }) {
  return (
    <div className="ladder">
      {rungs.map((r) => (
        <div key={r.layer} className={`rung is-${r.state}${r.ruledOut ? " is-ruled-out" : ""}`}>
          <span className="rung-name">{r.layer}</span>
          <span className="rung-state">
            <span className={`chip ${r.state === "up" ? "ok" : r.state === "unknown" ? "unknown" : r.state === "degraded" ? "warn" : "bad"}`}>
              {r.state === "up" ? "up" : r.state === "down" ? "down" : r.state === "degraded" ? "degraded" : "unknown"}
            </span>
          </span>
          <span className="rung-detail">{r.detail}</span>
        </div>
      ))}
    </div>
  );
}
